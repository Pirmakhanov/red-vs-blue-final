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


def load_health_targets(host: str, port: int) -> list[tuple[str, str]]:
    targets: list[tuple[str, str]] = [("site1", f"http://{host}:{port}/health")]

    default_sites = {
        "site2": "http://localhost:5002/health",
        "site3": "http://localhost:5003/health",
    }

    payload: dict[str, Any] = {}
    if SERVICES_CONFIG_PATH.exists():
        try:
            loaded = json.loads(SERVICES_CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                payload = loaded
        except json.JSONDecodeError:
            payload = {}

    for site_name in ("site2", "site3"):
        configured_url = None
        site_item = payload.get(site_name)
        if isinstance(site_item, dict):
            base_url = site_item.get("base_url")
            if isinstance(base_url, str) and base_url.strip():
                configured_url = base_url.rstrip("/") + "/health"
        targets.append((site_name, configured_url or default_sites[site_name]))
    return targets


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


def is_port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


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
        "report_path": REPORTS_DIR / f"run_{run_id}.json",
    }


def run_pipeline(run_id: str, host: str, port: int, health_timeout: int, pytest_args: list[str]) -> tuple[int, dict]:
    started_at = iso_now()
    started_perf = time.perf_counter()
    context = build_run_context(run_id)
    events_path = context["events_file"]
    base_url = f"http://{host}:{port}"
    health_url = f"{base_url}/health"
    health_targets = load_health_targets(host, port)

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
            "PORT": str(port),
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
            "report": str(context["report_path"]),
        },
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
        emit_event(
            events_path,
            {
                "phase": "COMPOSE_UP",
                "msg": "start",
                "state": "start",
            },
        )

        port_precheck = {
            "ok": not is_port_open(host, port),
            "returncode": 0,
            "duration_ms": 0,
            "host": host,
            "port": port,
            "error": "",
        }
        if not port_precheck["ok"]:
            port_precheck["returncode"] = 1
            port_precheck["error"] = f"PORT_IN_USE:{host}:{port}"
        record_step("precheck_port", port_precheck)
        if not port_precheck["ok"]:
            success = False
            finish_compose_phase("error", port_precheck["error"])
            return 1, report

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
        health_payload = {
            "ok": health_ok,
            "returncode": 0 if health_ok else 1,
            "duration_ms": health_ms,
            "health_url": health_url,
            "error": health_error,
        }
        record_step("wait_health", health_payload)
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

        health_checks: list[dict[str, Any]] = [
            {
                "site": "site1",
                "url": health_url,
                "ok": health_ok,
                "latency_ms": health_ms,
                "error": health_error,
            }
        ]
        for site_name, site_health_url in health_targets:
            if site_name == "site1":
                continue
            site_ok, site_latency_ms, site_error = probe_health_once(site_health_url)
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

        if context["server_log"].exists():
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
        report["mttd_ms"] = derive_mttd_ms(context["server_log"], context["blue_log"])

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
    parser.add_argument("--port", type=int, default=5000)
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
