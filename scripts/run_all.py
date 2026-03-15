import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

SCHEMA_VERSION = "1.0.0"

ROOT = Path(__file__).resolve().parent.parent
DB_INIT_SCRIPT = ROOT / "app" / "db_init.py"
SERVER_SCRIPT = ROOT / "app" / "main.py"
RED_SCRIPT = ROOT / "red_agent" / "sql_attack.py"
BLUE_SCRIPT = ROOT / "blue_agent" / "log_scanner.py"
REPORTS_DIR = ROOT / "reports"
LOGS_DIR = ROOT / "logs"
REPORT_SCHEMA_PATH = ROOT / "schemas" / "report.schema.json"
SERVICES_CONFIG_PATH = ROOT / "configs" / "services.json"
COMPOSE_FILE_CANDIDATES = (
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
)
DEFAULT_SERVICE_BASE_URLS = {
    "site1": "http://localhost:5001",
    "site2": "http://localhost:5002",
    "site3": "http://localhost:5003",
}
COMPOSE_SITE1_SERVER_LOG = ROOT / "logs" / "server.jsonl"


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_iso(ts: str | None):
    if not ts:
        return None
    normalized = ts.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        return None


def tail(text: str, max_lines: int = 20) -> str:
    lines = [line for line in text.splitlines() if line.strip()]
    return "\n".join(lines[-max_lines:])


def parse_last_json_line(raw: str) -> dict:
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload
    return {}


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    result: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            result.append(payload)
    return result


def emit_event(events_path: Path, payload: dict[str, Any]):
    event_payload = dict(payload)
    event_payload.setdefault("ts", iso_now())

    events_path.parent.mkdir(parents=True, exist_ok=True)
    with events_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event_payload, ensure_ascii=False) + "\n")
        handle.flush()

    phase = str(event_payload.get("phase") or "EVENT")
    message = str(event_payload.get("msg") or phase)
    print(f"[{phase}] {message}", flush=True)


def resolve_compose_file() -> Path | None:
    for filename in COMPOSE_FILE_CANDIDATES:
        candidate = ROOT / filename
        if candidate.exists():
            return candidate
    return None


def compose_command(compose_file: Path, *args: str) -> list[str]:
    return ["docker", "compose", "-f", str(compose_file), *args]


def resolve_service_base_urls() -> dict[str, str]:
    base_urls = dict(DEFAULT_SERVICE_BASE_URLS)
    if not SERVICES_CONFIG_PATH.exists():
        return base_urls

    try:
        payload = json.loads(SERVICES_CONFIG_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return base_urls

    if not isinstance(payload, dict):
        return base_urls

    for site_name in ("site1", "site2", "site3"):
        site_payload = payload.get(site_name)
        if not isinstance(site_payload, dict):
            continue
        configured_base = site_payload.get("base_url")
        if isinstance(configured_base, str) and configured_base.strip():
            base_urls[site_name] = configured_base.rstrip("/")
    return base_urls


def load_health_targets(*, compose_mode: bool, host: str, port: int) -> list[tuple[str, str]]:
    if not compose_mode:
        return [("site1", f"http://{host}:{port}/health")]

    base_urls = resolve_service_base_urls()
    return [(site_name, f"{base_urls[site_name]}/health") for site_name in ("site1", "site2", "site3")]


def probe_health_once(url: str) -> tuple[bool, int, str]:
    started = time.perf_counter()
    try:
        response = requests.get(url, timeout=2)
    except requests.RequestException as exc:
        return False, int((time.perf_counter() - started) * 1000), str(exc)

    latency_ms = int((time.perf_counter() - started) * 1000)
    if response.status_code == 200:
        return True, latency_ms, ""
    return False, latency_ms, f"HTTP_{response.status_code}"


def validate_report_payload(payload: dict, schema_path: Path):
    required = ["schema_version", "run_id", "step_times", "outcomes", "mttd_ms", "mttr_ms"]
    missing = [key for key in required if key not in payload]
    if missing:
        raise ValueError(f"Missing required report keys: {', '.join(missing)}")

    try:
        import jsonschema  # type: ignore
    except ImportError:
        print("[WARN] jsonschema is not installed; skipping JSON Schema validation for report.", file=sys.stderr)
        return

    if not schema_path.exists():
        raise FileNotFoundError(f"Schema file not found: {schema_path}")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=payload, schema=schema)


def stop_server_gracefully(server_proc: subprocess.Popen | None):
    if server_proc is None:
        return
    if server_proc.poll() is None:
        server_proc.terminate()
        try:
            server_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server_proc.kill()


def run_command(cmd: list[str], env: dict[str, str], timeout: int | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        return {
            "ok": False,
            "returncode": None,
            "duration_ms": duration_ms,
            "stdout_tail": tail(exc.stdout or ""),
            "stderr_tail": tail(exc.stderr or ""),
            "error": "TIMEOUT",
        }

    duration_ms = int((time.perf_counter() - started) * 1000)
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "duration_ms": duration_ms,
        "stdout_tail": tail(proc.stdout),
        "stderr_tail": tail(proc.stderr),
        "stdout_raw": proc.stdout,
    }


def is_port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def find_free_port(host: str, start: int = 5100, end: int = 5199) -> int:
    for candidate in range(start, end + 1):
        if not is_port_in_use(host, candidate):
            return candidate
    raise RuntimeError(f"No free port found in range {start}-{end}")


def run_compose_command(compose_file: Path, args: list[str], timeout: int | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    cmd = compose_command(compose_file, *args)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        return {
            "ok": False,
            "returncode": None,
            "duration_ms": duration_ms,
            "stdout_tail": "",
            "stderr_tail": "",
            "stdout_raw": "",
            "stderr_raw": "",
            "error": f"EXEC_NOT_FOUND:{exc}",
            "command": " ".join(cmd),
        }
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        return {
            "ok": False,
            "returncode": None,
            "duration_ms": duration_ms,
            "stdout_tail": tail(exc.stdout or "", max_lines=80),
            "stderr_tail": tail(exc.stderr or "", max_lines=80),
            "error": "TIMEOUT",
            "command": " ".join(cmd),
        }

    duration_ms = int((time.perf_counter() - started) * 1000)
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "duration_ms": duration_ms,
        "stdout_tail": tail(proc.stdout, max_lines=80),
        "stderr_tail": tail(proc.stderr, max_lines=80),
        "stdout_raw": proc.stdout,
        "stderr_raw": proc.stderr,
        "error": "",
        "command": " ".join(cmd),
    }


def safe_compose_down(compose_file: Path | None) -> dict[str, Any]:
    if compose_file is None:
        return {
            "ok": True,
            "returncode": 0,
            "duration_ms": 0,
            "stdout_tail": "",
            "stderr_tail": "",
            "error": "SKIPPED_NO_COMPOSE_FILE",
            "command": "docker compose down -v",
        }
    return run_compose_command(compose_file, ["down", "-v"], timeout=120)


def dump_compose_debug(compose_file: Path | None, log_path: Path):
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if compose_file is None:
        log_path.write_text("No compose file found; compose diagnostics skipped.\n", encoding="utf-8")
        return

    sections: list[tuple[str, list[str]]] = [
        ("compose ps", ["ps"]),
        ("compose logs --no-color --tail=200", ["logs", "--no-color", "--tail=200"]),
    ]

    chunks: list[str] = []
    for title, args in sections:
        result = run_compose_command(compose_file, args, timeout=120)
        chunks.append(f"===== {title} =====\n")
        chunks.append(f"command: {result.get('command')}\n")
        chunks.append(f"returncode: {result.get('returncode')}\n")
        stdout_raw = str(result.get("stdout_raw", "")).strip()
        stderr_raw = str(result.get("stderr_raw", "")).strip()
        if stdout_raw:
            chunks.append("\n--- stdout ---\n")
            chunks.append(stdout_raw + "\n")
        if stderr_raw:
            chunks.append("\n--- stderr ---\n")
            chunks.append(stderr_raw + "\n")
        if not stdout_raw and not stderr_raw:
            chunks.append("\n(no output)\n")
        chunks.append("\n")

    log_path.write_text("".join(chunks), encoding="utf-8")


def wait_health(health_url: str, timeout_sec: int, server_proc: subprocess.Popen | None = None) -> tuple[bool, int, str]:
    started = time.perf_counter()
    while time.perf_counter() - started < timeout_sec:
        if server_proc is not None and server_proc.poll() is not None:
            return False, int((time.perf_counter() - started) * 1000), "SERVER_EXITED_BEFORE_HEALTHY"
        try:
            response = requests.get(health_url, timeout=1)
        except requests.RequestException:
            time.sleep(0.2)
            continue
        if response.status_code == 200:
            return True, int((time.perf_counter() - started) * 1000), ""
        time.sleep(0.2)
    return False, int((time.perf_counter() - started) * 1000), "HEALTH_TIMEOUT"


def derive_mttd_ms(server_log_path: Path, blue_log_path: Path) -> int | None:
    server_events = read_jsonl(server_log_path)
    blue_events = read_jsonl(blue_log_path)

    attack_ts = None
    detection_ts = None

    for event in server_events:
        if event.get("event") == "AUTH_LOGIN_ATTEMPT" and event.get("has_sqli_signals"):
            attack_ts = parse_iso(event.get("ts"))
            if attack_ts:
                break

    for event in blue_events:
        if event.get("event") == "BLUE_SQLI_FINDING":
            detection_ts = parse_iso(event.get("ts"))
            if detection_ts:
                break

    if attack_ts is None or detection_ts is None:
        return None

    delta = int((detection_ts - attack_ts).total_seconds() * 1000)
    if delta < 0:
        return None
    return delta


def build_run_context(run_id: str) -> dict[str, Path]:
    run_dir = LOGS_DIR / f"run_{run_id}"
    run_dir.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    return {
        "run_dir": run_dir,
        "db_path": run_dir / "users.db",
        "server_log": run_dir / "server.jsonl",
        "server_site1_log": run_dir / "server_site1.log",
        "server_site2_log": run_dir / "server_site2.log",
        "server_site3_log": run_dir / "server_site3.log",
        "red_log": run_dir / "red.jsonl",
        "blue_log": run_dir / "blue.jsonl",
        "events_file": run_dir / "events.jsonl",
        "server_stdout": run_dir / "server_stdout.log",
        "compose_tail": run_dir / "compose_tail.log",
        "report_path": REPORTS_DIR / f"run_{run_id}.json",
    }


def run_pipeline(run_id: str, host: str, port: int, health_timeout: int, pytest_args: list[str]) -> tuple[int, dict]:
    started_at = iso_now()
    started_perf = time.perf_counter()
    context = build_run_context(run_id)
    events_path = context["events_file"]
    compose_file = resolve_compose_file()
    compose_mode = compose_file is not None
    requested_port = port if port and port > 0 else 0
    effective_legacy_port = requested_port if requested_port else 5000
    service_base_urls = resolve_service_base_urls()

    base_url = service_base_urls["site1"] if compose_mode else f"http://{host}:{effective_legacy_port}"
    health_targets = load_health_targets(compose_mode=compose_mode, host=host, port=effective_legacy_port)

    env = os.environ.copy()
    env.update(
        {
            "RUN_ID": run_id,
            "DB_PATH": str(context["db_path"]),
            "SERVER_LOG": str(context["server_log"]),
            "RED_LOG": str(context["red_log"]),
            "BLUE_LOG": str(context["blue_log"]),
            "BASE_URL": base_url,
            "HOST": host,
            "PORT": str(effective_legacy_port),
        }
    )

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "status": "FAIL",
        "started_at": started_at,
        "finished_at": None,
        "step_times": {},
        "steps": {},
        "outcomes": {
            "red_success": None,
            "blue_findings_count": None,
            "pytest_pass": None,
        },
        "mttd_ms": None,
        "mttr_ms": None,
        "paths": {
            "run_dir": str(context["run_dir"]),
            "db_path": str(context["db_path"]),
            "server_log": str(context["server_log"]),
            "server_site1_log": str(context["server_site1_log"]),
            "server_site2_log": str(context["server_site2_log"]),
            "server_site3_log": str(context["server_site3_log"]),
            "red_log": str(context["red_log"]),
            "blue_log": str(context["blue_log"]),
            "events": str(context["events_file"]),
            "compose_tail": str(context["compose_tail"]),
            "report": str(context["report_path"]),
        },
        "mode": "compose" if compose_mode else "legacy",
    }

    emit_event(
        events_path,
        {
            "phase": "RUN_START",
            "msg": f"run_id={run_id}",
            "run_id": run_id,
            "log_dir": str(context["run_dir"]),
            "events_path": str(events_path),
            "report_path_expected": str(context["report_path"]),
            "mode": report["mode"],
            "compose_file": str(compose_file) if compose_file else None,
        },
    )

    server_proc: subprocess.Popen | None = None
    server_stdout_handle = None
    success = True
    compose_phase_done = False

    def record_step(step_name: str, payload: dict[str, Any]):
        report["step_times"][step_name] = payload.get("duration_ms")
        report["steps"][step_name] = payload

    def finish_compose_phase(outcome: str, error: str = ""):
        nonlocal compose_phase_done
        if compose_phase_done:
            return
        emit_event(
            events_path,
            {
                "phase": "COMPOSE_UP",
                "msg": f"end ({outcome})",
                "state": "end",
                "outcome": outcome,
                "error": error,
            },
        )
        compose_phase_done = True

    try:
        if compose_mode:
            if requested_port and is_port_in_use(host, requested_port):
                emit_event(
                    events_path,
                    {
                        "phase": "PORT_IN_USE",
                        "msg": f"{host}:{requested_port} is occupied",
                        "host": host,
                        "port": requested_port,
                    },
                )
                fallback_port = find_free_port(host)
                effective_legacy_port = fallback_port
                emit_event(
                    events_path,
                    {
                        "phase": "PORT_FALLBACK",
                        "msg": f"fallback {fallback_port} (compose mode keeps service ports 5001/5002/5003)",
                        "requested_port": requested_port,
                        "fallback_port": fallback_port,
                        "mode": "compose",
                    },
                )
            elif requested_port:
                effective_legacy_port = requested_port

            env["PORT"] = str(effective_legacy_port)
            env["BASE_URL"] = service_base_urls["site1"]
            record_step(
                "port_resolution",
                {
                    "ok": True,
                    "returncode": 0,
                    "duration_ms": 0,
                    "requested_port": requested_port or None,
                    "effective_port": effective_legacy_port,
                    "compose_mode": True,
                },
            )

            emit_event(events_path, {"phase": "COMPOSE_DOWN", "msg": "startup cleanup", "state": "start"})
            compose_down_pre = safe_compose_down(compose_file)
            record_step("compose_down_pre", compose_down_pre)
            emit_event(
                events_path,
                {
                    "phase": "COMPOSE_DOWN",
                    "msg": "startup cleanup done",
                    "state": "end",
                    "outcome": "ok" if compose_down_pre.get("ok") else "warning",
                    "returncode": compose_down_pre.get("returncode"),
                },
            )

            COMPOSE_SITE1_SERVER_LOG.parent.mkdir(parents=True, exist_ok=True)
            COMPOSE_SITE1_SERVER_LOG.write_text("", encoding="utf-8")

            emit_event(events_path, {"phase": "COMPOSE_UP", "msg": "start", "state": "start"})
            compose_up = run_compose_command(compose_file, ["up", "-d", "--build"], timeout=600)
            record_step("compose_up", compose_up)
            if not compose_up["ok"]:
                success = False
                dump_compose_debug(compose_file, context["compose_tail"])
                record_step(
                    "compose_debug_dump",
                    {
                        "ok": True,
                        "returncode": 0,
                        "duration_ms": 0,
                        "path": str(context["compose_tail"]),
                    },
                )
                emit_event(
                    events_path,
                    {
                        "phase": "COMPOSE_DEBUG",
                        "msg": "dumped compose diagnostics",
                        "path": str(context["compose_tail"]),
                    },
                )
                finish_compose_phase("error", "COMPOSE_UP_FAILED")
                return 1, report

            health_checks: list[dict[str, Any]] = []
            for site_name, site_health_url in health_targets:
                emit_event(
                    events_path,
                    {
                        "phase": "HEALTH_CHECK",
                        "msg": f"{site_name} start",
                        "site": site_name,
                        "url": site_health_url,
                        "state": "start",
                    },
                )
                site_ok, site_latency_ms, site_error = wait_health(site_health_url, timeout_sec=health_timeout, server_proc=None)
                check_payload = {
                    "site": site_name,
                    "url": site_health_url,
                    "ok": site_ok,
                    "latency_ms": site_latency_ms,
                    "error": site_error,
                }
                health_checks.append(check_payload)
                emit_event(
                    events_path,
                    {
                        "phase": "HEALTH_CHECK",
                        "msg": f"{site_name} ok" if site_ok else f"{site_name} error",
                        "site": site_name,
                        "url": site_health_url,
                        "state": "end",
                        "ok": site_ok,
                        "latency_ms": site_latency_ms,
                        "error": site_error,
                    },
                )

                if not site_ok:
                    success = False
                    dump_compose_debug(compose_file, context["compose_tail"])
                    record_step(
                        "compose_debug_dump",
                        {
                            "ok": True,
                            "returncode": 0,
                            "duration_ms": 0,
                            "path": str(context["compose_tail"]),
                        },
                    )
                    emit_event(
                        events_path,
                        {
                            "phase": "COMPOSE_DEBUG",
                            "msg": "dumped compose diagnostics",
                            "path": str(context["compose_tail"]),
                        },
                    )
                    record_step(
                        "health_checks",
                        {
                            "ok": False,
                            "returncode": 1,
                            "duration_ms": sum(int(item.get("latency_ms", 0)) for item in health_checks),
                            "checks": health_checks,
                        },
                    )
                    finish_compose_phase("error", site_error or "HEALTH_CHECK_FAILED")
                    return 1, report

            record_step(
                "health_checks",
                {
                    "ok": True,
                    "returncode": 0,
                    "duration_ms": sum(int(item.get("latency_ms", 0)) for item in health_checks),
                    "checks": health_checks,
                },
            )
            finish_compose_phase("ok")
        else:
            runtime_port = effective_legacy_port
            if is_port_in_use(host, runtime_port):
                emit_event(
                    events_path,
                    {
                        "phase": "PORT_IN_USE",
                        "msg": f"{host}:{runtime_port} is occupied",
                        "host": host,
                        "port": runtime_port,
                    },
                )
                fallback_port = find_free_port(host)
                runtime_port = fallback_port
                emit_event(
                    events_path,
                    {
                        "phase": "PORT_FALLBACK",
                        "msg": f"fallback {fallback_port}",
                        "requested_port": effective_legacy_port,
                        "fallback_port": fallback_port,
                        "mode": "legacy",
                    },
                )
            effective_legacy_port = runtime_port
            base_url = f"http://{host}:{effective_legacy_port}"
            health_url = f"{base_url}/health"
            env["BASE_URL"] = base_url
            env["PORT"] = str(effective_legacy_port)

            record_step(
                "port_resolution",
                {
                    "ok": True,
                    "returncode": 0,
                    "duration_ms": 0,
                    "requested_port": requested_port or None,
                    "effective_port": effective_legacy_port,
                    "compose_mode": False,
                },
            )

            emit_event(events_path, {"phase": "COMPOSE_UP", "msg": "legacy app start", "state": "start"})

            init_result = run_command([sys.executable, str(DB_INIT_SCRIPT)], env=env)
            record_step("init_db", init_result)
            if not init_result["ok"]:
                success = False
                finish_compose_phase("error", "INIT_DB_FAILED")
                return 1, report

            started = time.perf_counter()
            server_stdout_handle = context["server_stdout"].open("a", encoding="utf-8")
            server_proc = subprocess.Popen(
                [sys.executable, str(SERVER_SCRIPT)],
                cwd=str(ROOT),
                env=env,
                stdout=server_stdout_handle,
                stderr=subprocess.STDOUT,
                text=True,
            )
            record_step(
                "start_server",
                {
                    "ok": True,
                    "returncode": None,
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                    "pid": server_proc.pid,
                },
            )

            emit_event(
                events_path,
                {
                    "phase": "HEALTH_CHECK",
                    "msg": "site1 start",
                    "site": "site1",
                    "url": health_url,
                    "state": "start",
                },
            )
            health_ok, health_ms, health_error = wait_health(health_url, timeout_sec=health_timeout, server_proc=server_proc)
            record_step(
                "health_checks",
                {
                    "ok": health_ok,
                    "returncode": 0 if health_ok else 1,
                    "duration_ms": health_ms,
                    "checks": [
                        {
                            "site": "site1",
                            "url": health_url,
                            "ok": health_ok,
                            "latency_ms": health_ms,
                            "error": health_error,
                        }
                    ],
                },
            )
            emit_event(
                events_path,
                {
                    "phase": "HEALTH_CHECK",
                    "msg": "site1 ok" if health_ok else "site1 error",
                    "site": "site1",
                    "url": health_url,
                    "state": "end",
                    "ok": health_ok,
                    "latency_ms": health_ms,
                    "error": health_error,
                },
            )
            if not health_ok:
                success = False
                finish_compose_phase("error", health_error or "HEALTH_CHECK_FAILED")
                return 1, report
            finish_compose_phase("ok")

        emit_event(
            events_path,
            {
                "phase": "RED",
                "msg": "start",
                "state": "start",
                "scenario_id": "SQLI_LOGIN_BYPASS",
            },
        )
        red_result = run_command([sys.executable, str(RED_SCRIPT)], env=env)
        red_json = parse_last_json_line(red_result.get("stdout_raw", ""))
        red_result["result"] = red_json
        record_step("run_red", red_result)
        emit_event(
            events_path,
            {
                "phase": "RED",
                "msg": "end",
                "state": "end",
                "scenario_id": "SQLI_LOGIN_BYPASS",
                "outcome": red_json.get("result") or ("OK" if red_result["ok"] else "ERROR"),
            },
        )
        if not red_result["ok"]:
            success = False
            return 1, report
        report["outcomes"]["red_success"] = bool(red_json.get("attack_blocked"))

        if compose_mode:
            if COMPOSE_SITE1_SERVER_LOG.exists():
                shutil.copyfile(COMPOSE_SITE1_SERVER_LOG, context["server_log"])
                shutil.copyfile(COMPOSE_SITE1_SERVER_LOG, context["server_site1_log"])
        elif context["server_log"].exists():
            shutil.copyfile(context["server_log"], context["server_site1_log"])

        log_sources = [
            context["server_site1_log"],
            context["server_site2_log"],
            context["server_site3_log"],
        ]
        if not context["server_site1_log"].exists() and context["server_log"].exists():
            log_sources.append(context["server_log"])
        env["BLUE_LOG_SOURCES"] = ";".join(str(path) for path in log_sources)

        emit_event(
            events_path,
            {
                "phase": "BLUE_DETECT",
                "msg": "start",
                "state": "start",
                "sources": [str(path) for path in log_sources],
            },
        )
        blue_result = run_command([sys.executable, str(BLUE_SCRIPT)], env=env)
        blue_json = parse_last_json_line(blue_result.get("stdout_raw", ""))
        blue_result["result"] = blue_json
        record_step("run_blue", blue_result)
        emit_event(
            events_path,
            {
                "phase": "BLUE_DETECT",
                "msg": "end",
                "state": "end",
                "outcome": "ok" if blue_result["ok"] else "error",
                "findings_count": blue_json.get("findings_count"),
            },
        )
        if not blue_result["ok"]:
            success = False
            return 1, report
        report["outcomes"]["blue_findings_count"] = blue_json.get("findings_count", 0)
        report["mttd_ms"] = derive_mttd_ms(context["server_site1_log"], context["blue_log"])

        emit_event(
            events_path,
            {
                "phase": "BLUE_PATCH",
                "msg": "start",
                "state": "start",
            },
        )
        emit_event(
            events_path,
            {
                "phase": "BLUE_PATCH",
                "msg": "end",
                "state": "end",
                "outcome": "noop",
            },
        )
        emit_event(
            events_path,
            {
                "phase": "BLUE_VERIFY",
                "msg": "start",
                "state": "start",
            },
        )
        emit_event(
            events_path,
            {
                "phase": "BLUE_VERIFY",
                "msg": "end",
                "state": "end",
                "outcome": "findings_present" if report["outcomes"]["blue_findings_count"] else "no_findings",
            },
        )

        pytest_cmd = [sys.executable, "-m", "pytest", *pytest_args]
        emit_event(
            events_path,
            {
                "phase": "TESTS",
                "msg": "start",
                "state": "start",
                "command": " ".join(pytest_cmd),
            },
        )
        pytest_result = run_command(pytest_cmd, env=env)
        record_step("run_pytest", pytest_result)
        report["outcomes"]["pytest_pass"] = bool(pytest_result["ok"])
        emit_event(
            events_path,
            {
                "phase": "TESTS",
                "msg": "end",
                "state": "end",
                "outcome": "pass" if pytest_result["ok"] else "fail",
                "returncode": pytest_result.get("returncode"),
            },
        )
        if not pytest_result["ok"]:
            success = False
            return 1, report

        report["status"] = "PASS"
        return 0, report

    except Exception as exc:
        success = False
        record_step(
            "pipeline_exception",
            {
                "ok": False,
                "returncode": 1,
                "duration_ms": 0,
                "error": str(exc),
            },
        )
        emit_event(
            events_path,
            {
                "phase": "PIPELINE_EXCEPTION",
                "msg": str(exc),
                "error": str(exc),
            },
        )
        return 1, report

    finally:
        if not compose_phase_done:
            finish_compose_phase("error", "ABORTED")

        stop_started = time.perf_counter()
        if compose_mode:
            emit_event(events_path, {"phase": "COMPOSE_DOWN", "msg": "final cleanup", "state": "start"})
            compose_down_post = safe_compose_down(compose_file)
            compose_down_post["duration_ms"] = int((time.perf_counter() - stop_started) * 1000)
            record_step("compose_down_post", compose_down_post)
            emit_event(
                events_path,
                {
                    "phase": "COMPOSE_DOWN",
                    "msg": "final cleanup done",
                    "state": "end",
                    "outcome": "ok" if compose_down_post.get("ok") else "warning",
                    "returncode": compose_down_post.get("returncode"),
                },
            )
        else:
            stop_server_gracefully(server_proc)
            if server_stdout_handle:
                server_stdout_handle.close()
            stop_payload = {
                "ok": True,
                "returncode": 0,
                "duration_ms": int((time.perf_counter() - stop_started) * 1000),
            }
            record_step("stop_server", stop_payload)

        report["step_times"]["total"] = int((time.perf_counter() - started_perf) * 1000)
        report["finished_at"] = iso_now()
        if success and report.get("status") != "PASS":
            report["status"] = "FAIL"


def main():
    parser = argparse.ArgumentParser(description="Run Red vs Blue pipeline in headless mode.")
    parser.add_argument("--run-id", default=None, help="Override RUN_ID. Defaults to timestamp.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0, help="Legacy app port. Ignored in compose mode.")
    parser.add_argument("--health-timeout", type=int, default=15, help="Timeout in seconds for /health readiness.")
    parser.add_argument(
        "--pytest-args",
        nargs=argparse.REMAINDER,
        default=[],
        help="Additional pytest args, e.g. --pytest-args -q -k health",
    )
    args = parser.parse_args()

    run_id = args.run_id or datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    exit_code, report = run_pipeline(
        run_id=run_id,
        host=args.host,
        port=args.port,
        health_timeout=args.health_timeout,
        pytest_args=args.pytest_args,
    )

    report_path = Path(report["paths"]["report"])

    try:
        validate_report_payload(report, REPORT_SCHEMA_PATH)
    except Exception as exc:
        report["status"] = "FAIL"
        report["validation_error"] = str(exc)
        exit_code = 1

    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    events_path = Path(report["paths"].get("events", LOGS_DIR / f"run_{run_id}" / "events.jsonl"))
    emit_event(
        events_path,
        {
            "phase": "REPORT",
            "msg": "written",
            "path": str(report_path),
            "status": report.get("status"),
        },
    )
    emit_event(
        events_path,
        {
            "phase": "RUN_END",
            "msg": "finished",
            "run_id": run_id,
            "status": report.get("status"),
            "exit_code": exit_code,
        },
    )

    summary = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "status": report.get("status"),
        "report_path": str(report_path),
        "exit_code": exit_code,
    }
    print(json.dumps(summary, ensure_ascii=False))
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
