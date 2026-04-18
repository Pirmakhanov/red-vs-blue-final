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
from urllib.parse import urlparse

import requests

from red_agent.agent import RedAgent

SCHEMA_VERSION = "1.0.0"

ROOT = Path(__file__).resolve().parent.parent
DB_INIT_SCRIPT = ROOT / "app" / "db_init.py"
SERVER_SCRIPT = ROOT / "app" / "main.py"
RED_SCRIPT = ROOT / "red_agent" / "sql_attack.py"
BLUE_LEGACY_SCRIPT = ROOT / "blue_agent" / "log_scanner.py"
BLUE_AGENT_MODULE = "blue_agent.agent"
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
RUN_MODES = {"breach", "defended"}
SCENARIO_IDS = ["SQLI_LOGIN_BYPASS", "IDOR_PROFILE_CROSS_USER", "BUSINESS_COUPON_REUSE"]
SCENARIO_LABELS = {
    "SQLI_LOGIN_BYPASS": "SQLI_LOGIN_BYPASS",
    "IDOR_PROFILE_CROSS_USER": "IDOR_PROFILE_CROSS_USER",
    "BUSINESS_COUPON_REUSE": "BUSINESS_COUPON_REUSE",
}


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_run_mode(value: str | None) -> str:
    mode = str(value or "").strip().lower()
    if mode in {"breach", "breached"}:
        return "breach"
    if mode in {"defended", "defense", "defence", "protected"}:
        return "defended"
    return "defended"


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
    except FileNotFoundError as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        return {
            "ok": False,
            "returncode": None,
            "duration_ms": duration_ms,
            "stdout_tail": "",
            "stderr_tail": "",
            "error": f"EXEC_NOT_FOUND:{exc}",
            "stdout_raw": "",
            "stderr_raw": "",
            "command": " ".join(cmd),
        }
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        return {
            "ok": False,
            "returncode": None,
            "duration_ms": duration_ms,
            "stdout_tail": tail(exc.stdout or ""),
            "stderr_tail": tail(exc.stderr or ""),
            "error": "TIMEOUT",
            "stdout_raw": exc.stdout or "",
            "stderr_raw": exc.stderr or "",
            "command": " ".join(cmd),
        }

    duration_ms = int((time.perf_counter() - started) * 1000)
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "duration_ms": duration_ms,
        "stdout_tail": tail(proc.stdout),
        "stderr_tail": tail(proc.stderr),
        "stdout_raw": proc.stdout,
        "stderr_raw": proc.stderr,
        "error": "",
        "command": " ".join(cmd),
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


def run_compose_command(
    compose_file: Path,
    args: list[str],
    timeout: int | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    cmd = compose_command(compose_file, *args)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT),
            env=env,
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


def safe_compose_down(compose_file: Path | None, env: dict[str, str] | None = None) -> dict[str, Any]:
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
    return run_compose_command(compose_file, ["down", "-v"], timeout=120, env=env)


def dump_compose_debug(compose_file: Path | None, log_path: Path, env: dict[str, str] | None = None):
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
        result = run_compose_command(compose_file, args, timeout=120, env=env)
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
        "red_plan": run_dir / "red_plan.json",
        "red_memory": run_dir / "red_memory.json",
        "blue_log": run_dir / "blue.jsonl",
        "events_file": run_dir / "events.jsonl",
        "server_stdout": run_dir / "server_stdout.log",
        "compose_tail": run_dir / "compose_tail.log",
        "compose_up_error": run_dir / "compose_up_error.log",
        "docker_info": run_dir / "docker_info.log",
        "blue_report": run_dir / "blue_report.json",
        "heal_report": run_dir / "heal_report.json",
        "blue_metrics": run_dir / "metrics.jsonl",
        "blue_patch_diff": run_dir / "patch.diff",
        "blocks_path": run_dir / "blocks.json",
        "attack_memory": run_dir / "attack_memory.json",
        "blue_offsets": run_dir / "blue_offsets.json",
        "blue_live_stdout": run_dir / "blue_live_stdout.log",
        "blue_live_report": run_dir / "blue_live" / "blue_report.json",
        "report_path": REPORTS_DIR / f"run_{run_id}.json",
    }


def append_jsonl(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return payload if isinstance(payload, dict) else {}


def parse_last_json_payload(raw: str) -> dict[str, Any]:
    payload = parse_last_json_line(raw)
    if payload:
        return payload

    decoder = json.JSONDecoder()
    text = raw.strip()
    for idx in range(len(text) - 1, -1, -1):
        if text[idx] != "{":
            continue
        candidate = text[idx:]
        try:
            parsed, end_idx = decoder.raw_decode(candidate)
        except Exception:
            continue
        if not isinstance(parsed, dict):
            continue
        if candidate[end_idx:].strip():
            continue
        return parsed
    return {}


def _safe_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _mask_value(value: Any, keep: int = 2) -> str:
    text = str(value or "")
    if not text:
        return ""
    if len(text) <= keep:
        return "*" * len(text)
    return text[:keep] + ("*" * (len(text) - keep))


def _rate(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


def _parse_blocks(blocks_path: Path) -> list[dict[str, Any]]:
    if not blocks_path.exists() or blocks_path.is_dir():
        return []
    raw = read_json(blocks_path)
    blocks = raw.get("blocks", []) if isinstance(raw, dict) else []
    return [entry for entry in blocks if isinstance(entry, dict)]


def _block_active(entry: dict[str, Any], as_of_epoch: int) -> bool:
    epoch = entry.get("expires_at_epoch")
    if epoch is not None:
        try:
            return int(epoch) > as_of_epoch
        except Exception:
            return False
    raw_iso = entry.get("expires_at")
    ts = parse_iso(str(raw_iso)) if raw_iso else None
    if ts:
        return ts.timestamp() > as_of_epoch
    return True


def _read_metrics_events(metrics_path: Path, run_id: str) -> list[dict[str, Any]]:
    if not metrics_path.exists() or metrics_path.is_dir():
        return []
    records = read_jsonl(metrics_path)
    return [rec for rec in records if str(rec.get("run_id") or "") == run_id and isinstance(rec, dict)]


def _metrics_event_ts(records: list[dict[str, Any]], events: set[str]) -> datetime | None:
    for rec in records:
        event = str(rec.get("event") or "")
        if event in events:
            ts = parse_iso(str(rec.get("ts") or ""))
            if ts:
                return ts
    return None


def _scenario_from_red_event(event: dict[str, Any]) -> str | None:
    ev = str(event.get("event") or "")
    if ev == "RED_ATTACK_IDOR":
        return "IDOR_PROFILE_CROSS_USER"
    if ev == "RED_ATTACK_BUSINESS":
        return "BUSINESS_COUPON_REUSE"
    if ev == "RED_ATTACK_RESULT":
        return "SQLI_LOGIN_BYPASS"
    return None


def _is_exploit_attempt(event: dict[str, Any], scenario_id: str) -> bool:
    if scenario_id == "BUSINESS_COUPON_REUSE":
        attempt = _safe_int(event.get("attempt"))
        return bool(attempt and attempt > 1)
    return True


def _is_exploit_success(event: dict[str, Any], scenario_id: str) -> bool:
    status_code = _safe_int(event.get("status_code"))
    result = str(event.get("result") or "").upper()
    attack_blocked = event.get("attack_blocked")
    contains_secret = bool(event.get("contains_secret"))

    if scenario_id == "SQLI_LOGIN_BYPASS":
        sqli_bypass = bool(event.get("sqli_bypass"))
        protected_records = str(event.get("protected_records") or "").lower()
        protected_access = bool(event.get("protected_records_accessed")) or protected_records == "accessible"
        if status_code == 200 and (sqli_bypass or protected_access or result == "SUCCESS"):
            return True
        return False

    if scenario_id == "IDOR_PROFILE_CROSS_USER":
        return contains_secret or status_code == 200

    if scenario_id == "BUSINESS_COUPON_REUSE":
        attempt = _safe_int(event.get("attempt"))
        if not attempt or attempt <= 1:
            return False
        if result == "BUSINESS_ABUSE_SUCCESS":
            return True
        return status_code == 200

    return False


def _resource_from_event(event: dict[str, Any], scenario_id: str) -> dict[str, Any] | None:
    target = str(event.get("target") or "")
    if scenario_id == "SQLI_LOGIN_BYPASS":
        username = event.get("username") or event.get("user") or "account"
        protected_resource = event.get("protected_resource") or "protected_records"
        records_count = event.get("records_count")
        return {
            "resource": str(protected_resource),
            "resource_id": str(username),
            "masked_sample": (
                f"records_count:{_mask_value(records_count)}"
                if records_count is not None
                else f"user:{_mask_value(username)}"
            ),
            "records_count": records_count,
        }

    if scenario_id == "IDOR_PROFILE_CROSS_USER":
        resource = "profile"
        resource_id = ""
        if target:
            try:
                parsed = urlparse(target)
                path_parts = [part for part in parsed.path.split("/") if part]
                if len(path_parts) >= 2:
                    resource = path_parts[0]
                    resource_id = path_parts[1]
            except Exception:
                resource_id = ""
        return {
            "resource": resource,
            "resource_id": resource_id,
            "masked_sample": "secret:***" if event.get("contains_secret") else "data:***",
        }

    if scenario_id == "BUSINESS_COUPON_REUSE":
        coupon_id = event.get("coupon_id") or "coupon"
        return {
            "resource": "coupon",
            "resource_id": str(coupon_id),
            "masked_sample": f"coupon:{_mask_value(coupon_id)}",
        }

    return None


def _collect_red_events(red_log_path: Path) -> list[dict[str, Any]]:
    if not red_log_path.exists() or red_log_path.is_dir():
        return []
    return read_jsonl(red_log_path)


def _first_attack_ts(red_events: list[dict[str, Any]]) -> datetime | None:
    earliest: datetime | None = None
    for event in red_events:
        ev = str(event.get("event") or "")
        if not ev.startswith("RED_ATTACK"):
            continue
        ts = parse_iso(str(event.get("ts") or ""))
        if ts is None:
            continue
        if earliest is None or ts < earliest:
            earliest = ts
    return earliest


def _scenario_metrics(red_events: list[dict[str, Any]]) -> dict[str, Any]:
    scenario_events: dict[str, list[dict[str, Any]]] = {key: [] for key in SCENARIO_IDS}
    for event in red_events:
        scenario_id = _scenario_from_red_event(event)
        if scenario_id:
            scenario_events[scenario_id].append(event)

    scenarios: dict[str, Any] = {}
    exposures: list[dict[str, Any]] = []
    for scenario_id in SCENARIO_IDS:
        events = scenario_events.get(scenario_id, [])
        attempts = 0
        successful = 0
        status_codes: list[int | None] = []
        initial_status: int | None = None
        replay_status: int | None = None

        for event in events:
            status_code = _safe_int(event.get("status_code"))
            status_codes.append(status_code)
            if initial_status is None:
                initial_status = status_code
            if scenario_id == "IDOR_PROFILE_CROSS_USER":
                if str(event.get("attempt") or "") == "replay":
                    replay_status = status_code
            elif scenario_id == "BUSINESS_COUPON_REUSE":
                attempt_idx = _safe_int(event.get("attempt"))
                if attempt_idx and attempt_idx > 1 and replay_status is None:
                    replay_status = status_code

            if _is_exploit_attempt(event, scenario_id):
                attempts += 1
                if _is_exploit_success(event, scenario_id):
                    successful += 1
                    resource = _resource_from_event(event, scenario_id)
                    if resource:
                        resource["scenario"] = scenario_id
                        exposures.append(resource)

        best_status = None
        filtered_status = [code for code in status_codes if code is not None]
        if filtered_status:
            best_status = next((code for code in filtered_status if code == 200), None)
            if best_status is None:
                best_status = filtered_status[-1]
        if scenario_id == "BUSINESS_COUPON_REUSE" and replay_status is not None:
            best_status = replay_status

        scenarios[scenario_id] = {
            "attempts": attempts,
            "successful": successful,
            "attack_success_rate": _rate(successful, attempts),
            "status_codes": status_codes,
            "initial_status": initial_status,
            "replay_status": replay_status,
            "best_status": best_status,
        }

    exposure_map: dict[tuple[str, str], dict[str, Any]] = {}
    for item in exposures:
        key = (str(item.get("resource") or ""), str(item.get("resource_id") or ""))
        entry = exposure_map.get(key)
        if not entry:
            entry = dict(item)
            entry["count"] = 0
            exposure_map[key] = entry
        entry["count"] += 1

    return {
        "scenarios": scenarios,
        "exposures": list(exposure_map.values()),
    }


def _compute_pass_rate(outcomes: dict[str, Any]) -> dict[str, Any]:
    total = 0
    passed = 0
    details: dict[str, Any] = {}

    pytest_pass = outcomes.get("pytest_pass")
    if pytest_pass is not None:
        total += 1
        passed += 1 if pytest_pass else 0
        details["pytest"] = bool(pytest_pass)

    blue_verify_state = str(outcomes.get("blue_verify_state") or "")
    blue_verify_pass = outcomes.get("blue_verify_pass")
    if blue_verify_state and blue_verify_state not in {"skipped", "not_required"}:
        total += 1
        passed += 1 if blue_verify_pass else 0
        details["blue_verify_state"] = blue_verify_state
        details["blue_verify_pass"] = blue_verify_pass

    return {"passed": passed, "total": total, "rate": _rate(passed, total), "details": details}


def _compute_memory_growth(memory_path: Path, started_at: str | None) -> dict[str, Any]:
    if not memory_path.exists() or memory_path.is_dir():
        return {"start_count": 0, "end_count": 0, "delta": 0}
    payload = read_json(memory_path)
    incidents = payload.get("incidents", []) if isinstance(payload, dict) else []
    end_count = len([row for row in incidents if isinstance(row, dict)])
    start_count = 0
    started_dt = parse_iso(started_at) if started_at else None

    if started_dt:
        for row in incidents:
            if not isinstance(row, dict):
                continue
            first_seen = parse_iso(str(row.get("first_seen") or ""))
            if first_seen and first_seen < started_dt:
                start_count += 1
    else:
        start_count = 0

    return {
        "start_count": start_count,
        "end_count": end_count,
        "delta": end_count - start_count,
    }


def _compute_active_blocks(blocks_path: Path, finished_at: str | None) -> dict[str, Any]:
    if not blocks_path.exists() or blocks_path.is_dir():
        return {"count": 0}
    blocks = _parse_blocks(blocks_path)
    as_of = parse_iso(finished_at) if finished_at else None
    as_of_epoch = int(as_of.timestamp()) if as_of else int(time.time())
    active_blocks = [entry for entry in blocks if _block_active(entry, as_of_epoch)]
    return {"count": len(active_blocks)}


def _compute_ttd_ttb(
    *,
    red_events: list[dict[str, Any]],
    metrics_path: Path,
    run_id: str,
    blocks_path: Path,
) -> tuple[int | None, int | None, list[str]]:
    notes: list[str] = []
    attack_ts = _first_attack_ts(red_events)
    metrics_events = _read_metrics_events(metrics_path, run_id)
    detect_ts = _metrics_event_ts(metrics_events, {"DETECT_DONE", "DETECT_START"})
    block_ts = _metrics_event_ts(metrics_events, {"BLOCK_DONE", "BLOCK_START"})

    ttd_ms: int | None = None
    if attack_ts and detect_ts:
        delta = int((detect_ts - attack_ts).total_seconds() * 1000)
        if delta >= 0:
            ttd_ms = delta
        else:
            notes.append("TTD negative; timestamps out of order.")
    else:
        notes.append("TTD unavailable; missing attack or detection timestamp.")

    ttb_ms: int | None = None
    if detect_ts and block_ts:
        delta = int((block_ts - detect_ts).total_seconds() * 1000)
        if delta >= 0:
            ttb_ms = delta
        else:
            notes.append("TTB negative; timestamps out of order.")
    else:
        if not detect_ts:
            notes.append("TTB unavailable; missing detection timestamp.")
        if not block_ts:
            notes.append("TTB unavailable; missing block timestamp.")

    if block_ts is None:
        blocks = _parse_blocks(blocks_path)
        created_times = [parse_iso(str(b.get("created_at") or "")) for b in blocks]
        created_times = [ts for ts in created_times if ts is not None]
        if created_times and detect_ts:
            earliest = min(created_times)
            delta = int((earliest - detect_ts).total_seconds() * 1000)
            if delta >= 0:
                ttb_ms = delta

    return ttd_ms, ttb_ms, notes


def build_run_metrics(report: dict[str, Any], run_mode: str) -> dict[str, Any]:
    paths = report.get("paths") or {}
    run_id = str(report.get("run_id") or "")
    started_at = str(report.get("started_at") or "")
    finished_at = str(report.get("finished_at") or "")
    red_log = Path(str(paths.get("red_log") or ""))
    metrics_path = Path(str(paths.get("blue_metrics") or ""))
    blocks_path = Path(str(paths.get("blocks_path") or ""))
    memory_path = Path(str(paths.get("attack_memory") or ""))

    red_events = _collect_red_events(red_log) if red_log.exists() else []
    scenario_payload = _scenario_metrics(red_events)
    scenarios = scenario_payload["scenarios"]
    exposures = scenario_payload["exposures"]

    total_attempts = sum(int(data.get("attempts", 0) or 0) for data in scenarios.values())
    total_success = sum(int(data.get("successful", 0) or 0) for data in scenarios.values())

    ttd_ms = None
    ttb_ms = None
    ttd_notes: list[str] = []
    if run_mode == "defended":
        ttd_ms, ttb_ms, ttd_notes = _compute_ttd_ttb(
            red_events=red_events,
            metrics_path=metrics_path,
            run_id=run_id,
            blocks_path=blocks_path,
        )
    else:
        ttd_notes.append("TTD/TTB not applicable in breach mode.")

    pass_rate = _compute_pass_rate(report.get("outcomes") or {})
    memory_growth = _compute_memory_growth(memory_path, started_at if started_at else None)
    active_blocks = _compute_active_blocks(blocks_path, finished_at if finished_at else None)

    metrics = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": iso_now(),
        "run_id": run_id,
        "run_mode": run_mode,
        "paths": {
            "report": str(paths.get("report") or ""),
            "run_dir": str(paths.get("run_dir") or ""),
            "red_log": str(red_log),
            "blue_metrics": str(metrics_path),
            "blocks_path": str(blocks_path),
            "attack_memory": str(memory_path),
        },
        "metrics": {
            "attack_success_rate": {
                "successful": total_success,
                "attempts": total_attempts,
                "rate": _rate(total_success, total_attempts),
            },
            "data_exposure": {
                "count": len(exposures),
                "resources": exposures,
            },
            "ttd_ms": ttd_ms,
            "ttb_ms": ttb_ms,
            "memory_growth": memory_growth,
            "active_blocks": active_blocks,
            "pass_rate": pass_rate,
        },
        "scenarios": scenarios,
        "notes": ttd_notes,
    }

    return metrics


def build_comparison_summary(
    breach_metrics: dict[str, Any] | None,
    defended_metrics: dict[str, Any] | None,
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": iso_now(),
        "breach": breach_metrics or {},
        "defended": defended_metrics or {},
        "outcome_shift": {"by_scenario": {}, "summary": ""},
    }

    shift_lines: list[str] = []
    for scenario_id in SCENARIO_IDS:
        breach_s = ((breach_metrics or {}).get("scenarios") or {}).get(scenario_id, {})
        defend_s = ((defended_metrics or {}).get("scenarios") or {}).get(scenario_id, {})
        breach_status = breach_s.get("best_status")
        defend_status = defend_s.get("best_status")
        initial_breach = breach_s.get("initial_status")
        replay_breach = breach_s.get("replay_status")
        initial_def = defend_s.get("initial_status")
        replay_def = defend_s.get("replay_status")

        if scenario_id == "BUSINESS_COUPON_REUSE":
            if replay_breach is not None:
                breach_status = replay_breach
            if replay_def is not None:
                defend_status = replay_def
        shift_summary = f"{breach_status} -> {defend_status}"
        if scenario_id == "BUSINESS_COUPON_REUSE" and (replay_breach is not None or replay_def is not None):
            shift_summary = f"reuse {shift_summary}"
        shift_lines.append(f"{scenario_id}: {shift_summary}")

        initial_replay = {
            "breach": {"initial_status": initial_breach, "replay_status": replay_breach},
            "defended": {"initial_status": initial_def, "replay_status": replay_def},
            "summary": {
                "breach": (
                    f"{initial_breach} -> {replay_breach}"
                    if replay_breach is not None
                    else "no replay"
                ),
                "defended": (
                    f"{initial_def} -> {replay_def}" if replay_def is not None else "no replay"
                ),
            },
        }

        summary["outcome_shift"]["by_scenario"][scenario_id] = {
            "breach_status": breach_status,
            "defended_status": defend_status,
            "summary": shift_summary,
            "initial_vs_replay": initial_replay,
        }

    summary["outcome_shift"]["summary"] = " | ".join(shift_lines)
    return summary


def _format_pair(breach_value: Any, defended_value: Any) -> str:
    return f"b={breach_value} d={defended_value}"


def _format_rate_payload(payload: dict[str, Any] | None) -> str:
    if not payload:
        return "n/a"
    rate = payload.get("rate")
    attempts = payload.get("attempts")
    successful = payload.get("successful")
    if attempts in {0, None}:
        return "n/a"
    return f"{rate} ({successful}/{attempts})"


def _format_pass_rate(payload: dict[str, Any] | None) -> str:
    if not payload:
        return "n/a"
    rate = payload.get("rate")
    total = payload.get("total")
    passed = payload.get("passed")
    if total in {0, None}:
        return "n/a"
    return f"{rate} ({passed}/{total})"


def _print_summary_table(summary: dict[str, Any]) -> None:
    breach = summary.get("breach") or {}
    defended = summary.get("defended") or {}

    breach_metrics = breach.get("metrics") or {}
    def_metrics = defended.get("metrics") or {}

    headers = [
        "scenario",
        "breach result",
        "defended result",
        "attack success",
        "data exposure",
        "TTD",
        "TTB",
        "outcome shift",
        "memory growth",
        "active blocks",
        "PASS rate",
    ]

    rows: list[list[str]] = []
    for scenario_id in SCENARIO_IDS:
        scenario_label = SCENARIO_LABELS.get(scenario_id, scenario_id)
        breach_s = (breach.get("scenarios") or {}).get(scenario_id, {})
        def_s = (defended.get("scenarios") or {}).get(scenario_id, {})
        outcome = (summary.get("outcome_shift") or {}).get("by_scenario", {}).get(scenario_id, {})

        rows.append(
            [
                scenario_label,
                str(breach_s.get("best_status", "n/a")),
                str(def_s.get("best_status", "n/a")),
                _format_pair(
                    _format_rate_payload(breach_metrics.get("attack_success_rate")),
                    _format_rate_payload(def_metrics.get("attack_success_rate")),
                ),
                _format_pair(
                    str((breach_metrics.get("data_exposure") or {}).get("count", "n/a")),
                    str((def_metrics.get("data_exposure") or {}).get("count", "n/a")),
                ),
                _format_pair(
                    str(breach_metrics.get("ttd_ms", "n/a")),
                    str(def_metrics.get("ttd_ms", "n/a")),
                ),
                _format_pair(
                    str(breach_metrics.get("ttb_ms", "n/a")),
                    str(def_metrics.get("ttb_ms", "n/a")),
                ),
                str(outcome.get("summary", "n/a")),
                _format_pair(
                    str((breach_metrics.get("memory_growth") or {}).get("delta", "n/a")),
                    str((def_metrics.get("memory_growth") or {}).get("delta", "n/a")),
                ),
                _format_pair(
                    str((breach_metrics.get("active_blocks") or {}).get("count", "n/a")),
                    str((def_metrics.get("active_blocks") or {}).get("count", "n/a")),
                ),
                _format_pair(
                    _format_pass_rate(breach_metrics.get("pass_rate")),
                    _format_pass_rate(def_metrics.get("pass_rate")),
                ),
            ]
        )

    widths = [len(header) for header in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(str(cell)))

    def _render_row(values: list[str]) -> str:
        padded = [str(value).ljust(widths[idx]) for idx, value in enumerate(values)]
        return " | ".join(padded)

    print("\n[SUMMARY] Breach vs Defended Metrics")
    print(_render_row(headers))
    print("-+-".join("-" * width for width in widths))
    for row in rows:
        print(_render_row(row))


def service_host_ports(base_urls: dict[str, str]) -> dict[str, int]:
    ports: dict[str, int] = {}
    for site_name, base_url in base_urls.items():
        try:
            parsed = urlparse(base_url)
        except Exception:
            continue
        if parsed.scheme not in {"http", "https"}:
            continue
        if parsed.hostname not in {"127.0.0.1", "localhost"}:
            continue
        if parsed.port is None:
            continue
        ports[site_name] = int(parsed.port)
    return ports


def collect_service_port_checks(host: str, base_urls: dict[str, str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    checks: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    for site_name, host_port in service_host_ports(base_urls).items():
        in_use = is_port_in_use(host, host_port)
        item = {"site": site_name, "host": host, "port": host_port, "in_use": in_use}
        checks.append(item)
        if in_use:
            conflicts.append(item)
    return checks, conflicts


def write_command_capture(path: Path, title: str, result: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    chunks = [
        f"# {title}\n",
        f"command: {result.get('command', '')}\n",
        f"returncode: {result.get('returncode')}\n",
        "\n--- stdout ---\n",
        str(result.get("stdout_raw", "")).strip() + "\n",
        "\n--- stderr ---\n",
        str(result.get("stderr_raw", "")).strip() + "\n",
    ]
    path.write_text("".join(chunks), encoding="utf-8")


def run_idor_probe(
    base_url: str,
    run_id: str,
    red_log_path: Path,
    *,
    user_id: str = "1",
    profile_id: int = 2,
    session_id: str | None = None,
    ip: str = "203.0.113.77",
    attempt: str = "initial",
) -> dict[str, Any]:
    target = f"{base_url.rstrip('/')}/profile/{profile_id}"
    headers = {
        "X-User-Id": str(user_id),
        "X-Session-Id": session_id or f"red-idor-{run_id}",
        "X-Forwarded-For": ip,
    }
    payload: dict[str, Any] = {
        "event": "RED_ATTACK_IDOR",
        "ts": iso_now(),
        "run_id": run_id,
        "target": target,
        "attempt": attempt,
        "headers": {key: value for key, value in headers.items() if key != "X-Forwarded-For"},
    }

    try:
        response = requests.get(target, headers=headers, timeout=5)
        payload.update(
            {
                "status_code": response.status_code,
                "contains_secret": "secret" in (response.text or "").lower(),
                "result": "SUCCESS" if response.status_code == 200 else "BLOCKED_OR_FIXED",
            }
        )
    except requests.RequestException as exc:
        payload.update(
            {
                "status_code": None,
                "contains_secret": False,
                "result": "ERROR",
                "error": str(exc),
            }
        )

    append_jsonl(red_log_path, payload)
    return payload


def run_business_abuse_probe(
    base_url: str,
    run_id: str,
    red_log_path: Path,
    *,
    user_id: str = "promo-user-1",
    coupon_id: str = "SAVE10",
    session_id: str | None = None,
    ip: str = "203.0.113.88",
) -> dict[str, Any]:
    target = f"{base_url.rstrip('/')}/apply-coupon"
    headers = {
        "X-User-Id": str(user_id),
        "X-Session-Id": session_id or f"red-business-{run_id}",
        "X-Forwarded-For": ip,
    }
    attempts: list[dict[str, Any]] = []
    for index in range(1, 4):
        payload: dict[str, Any] = {
            "event": "RED_ATTACK_BUSINESS",
            "ts": iso_now(),
            "run_id": run_id,
            "target": target,
            "attempt": index,
            "coupon_id": coupon_id,
            "user_id": user_id,
        }
        try:
            response = requests.post(
                target,
                headers=headers,
                data={"user_id": user_id, "coupon_id": coupon_id},
                timeout=5,
            )
            payload.update(
                {
                    "status_code": response.status_code,
                    "result": (
                        "BUSINESS_ABUSE_SUCCESS"
                        if response.status_code == 200 and index > 1
                        else "BLOCKED_OR_FIXED"
                        if response.status_code in {403, 409, 429}
                        else "OK"
                    ),
                }
            )
        except requests.RequestException as exc:
            payload.update({"status_code": None, "result": "ERROR", "error": str(exc)})
        append_jsonl(red_log_path, payload)
        attempts.append(payload)
        time.sleep(0.2)

    return {
        "attempts": attempts,
        "session_id": headers["X-Session-Id"],
        "user_id": user_id,
        "coupon_id": coupon_id,
        "blocked": any(item.get("status_code") in {403, 409, 429} for item in attempts[1:]),
        "replay_blocked": attempts[-1].get("status_code") in {403, 409, 429},
    }


def start_blue_live_watch(
    run_id: str,
    context: dict[str, Path],
    env: dict[str, str],
    *,
    log_path: Path,
) -> tuple[subprocess.Popen[str], Any]:
    stdout_handle = context["blue_live_stdout"].open("a", encoding="utf-8")
    cmd = [
        sys.executable,
        "-u",
        "-m",
        BLUE_AGENT_MODULE,
        "watch",
        "--log",
        str(log_path),
        "--out",
        str(context["run_dir"] / "blue_live"),
        "--run-id",
        f"{run_id}_live",
        "--interval",
        "0.5",
        "--max-iterations",
        "12",
    ]
    proc = subprocess.Popen(
        cmd,
        cwd=str(ROOT),
        env=env,
        stdout=stdout_handle,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc, stdout_handle


def stop_blue_live_watch(proc: subprocess.Popen[str] | None, stdout_handle: Any) -> dict[str, Any]:
    if proc is None:
        if stdout_handle:
            stdout_handle.close()
        return {"ok": True, "returncode": 0, "duration_ms": 0}
    started = time.perf_counter()
    if proc.poll() is None:
        try:
            proc.wait(timeout=7)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    if stdout_handle:
        stdout_handle.close()
    return {
        "ok": True,
        "returncode": proc.returncode,
        "duration_ms": int((time.perf_counter() - started) * 1000),
    }


def read_blue_metrics_summary(metrics_path: Path) -> dict[str, Any]:
    records = read_jsonl(metrics_path)
    for record in reversed(records):
        if "time_to_detect_ms" in record and "findings_count" in record:
            return record
    return {}


def idor_status_from_proof(entries: list[Any]) -> int | None:
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("type") or "") != "idor_context":
            continue
        status = entry.get("status")
        if isinstance(status, int):
            return status
    return None


def run_pipeline(
    run_id: str,
    host: str,
    port: int,
    health_timeout: int,
    pytest_args: list[str],
    run_mode: str,
    no_build: bool = False,
) -> tuple[int, dict]:
    started_at = iso_now()
    started_perf = time.perf_counter()
    context = build_run_context(run_id)
    events_path = context["events_file"]
    compose_file = resolve_compose_file()
    compose_mode = compose_file is not None
    requested_port = port if port and port > 0 else 0
    effective_legacy_port = requested_port if requested_port else 5000
    service_base_urls = resolve_service_base_urls()
    run_mode = normalize_run_mode(run_mode)
    defended_mode = run_mode == "defended"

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
            "BLUE_RUN_ID": run_id,
            "BLUE_LOG_DIR": str(context["run_dir"]),
            "BLUE_BLOCKS_PATH": str(context["blocks_path"]),
            "BLUE_MEMORY_PATH": str(context["attack_memory"]),
            "BLUE_OFFSET_PATH": str(context["blue_offsets"]),
        }
    )
    env["BLUE_GUARD_ENABLE"] = "1" if defended_mode else "0"
    env["BLUE_IDOR_ENFORCE"] = "1" if defended_mode else "0"
    env["RED_PROVIDER"] = "pentagi"
    env["BLUE_AI_PROVIDER"] = "ollama"
    env.setdefault("BLUE_AI_PROFILE", "balanced")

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
            "red_plan": str(context["red_plan"]),
            "red_memory": str(context["red_memory"]),
            "blue_log": str(context["blue_log"]),
            "events": str(context["events_file"]),
            "compose_tail": str(context["compose_tail"]),
            "compose_up_error": str(context["compose_up_error"]),
            "docker_info": str(context["docker_info"]),
            "blue_report": str(context["blue_report"]),
            "heal_report": str(context["heal_report"]),
            "blue_metrics": str(context["blue_metrics"]),
            "blue_patch_diff": str(context["blue_patch_diff"]),
            "blocks_path": str(context["blocks_path"]),
            "attack_memory": str(context["attack_memory"]),
            "blue_live_stdout": str(context["blue_live_stdout"]),
            "blue_live_report": str(context["blue_live_report"]),
            "report": str(context["report_path"]),
        },
        "run_mode": run_mode,
        "mode": "compose" if compose_mode else "legacy",
    }
    mode_report_path = REPORTS_DIR / ("breach_report.json" if run_mode == "breach" else "defense_report.json")
    report["paths"]["mode_report"] = str(mode_report_path)

    emit_event(
        events_path,
        {
            "phase": "RUN_START",
            "msg": f"run_id={run_id}",
            "run_id": run_id,
            "log_dir": str(context["run_dir"]),
            "events_path": str(events_path),
            "report_path_expected": str(context["report_path"]),
            "run_mode": run_mode,
            "mode": report["mode"],
            "compose_file": str(compose_file) if compose_file else None,
            "no_build": bool(no_build),
        },
    )

    server_proc: subprocess.Popen | None = None
    server_stdout_handle = None
    blue_live_proc: subprocess.Popen[str] | None = None
    blue_live_stdout_handle = None
    success = True
    breach_success = False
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

            emit_event(events_path, {"phase": "DOCKER_PRECHECK", "msg": "start", "state": "start"})
            docker_info = run_command(["docker", "info"], env=env, timeout=45)
            record_step("docker_info", docker_info)
            write_command_capture(context["docker_info"], "docker info", docker_info)
            if not docker_info.get("ok"):
                success = False
                emit_event(
                    events_path,
                    {
                        "phase": "DOCKER_NOT_RUNNING",
                        "msg": "docker info failed",
                        "error_code": "DOCKER_NOT_RUNNING",
                        "path": str(context["docker_info"]),
                    },
                )
                finish_compose_phase("error", "DOCKER_NOT_RUNNING")
                return 1, report
            emit_event(events_path, {"phase": "DOCKER_PRECHECK", "msg": "ok", "state": "end", "outcome": "ok"})

            emit_event(events_path, {"phase": "COMPOSE_DOWN", "msg": "startup cleanup", "state": "start"})
            compose_down_pre = safe_compose_down(compose_file, env=env)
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

            # Run port precheck after startup cleanup to avoid false failures on stale project containers.
            port_checks, conflicts = collect_service_port_checks(host, service_base_urls)
            for conflict in conflicts:
                emit_event(
                    events_path,
                    {
                        "phase": "PORT_IN_USE",
                        "msg": f"{conflict['site']}:{conflict['host']}:{conflict['port']} occupied",
                        "site": conflict["site"],
                        "host": conflict["host"],
                        "port": conflict["port"],
                        "error_code": f"PORT_IN_USE:{conflict['port']}",
                    },
                )
            record_step(
                "service_port_precheck",
                {
                    "ok": not conflicts,
                    "returncode": 0 if not conflicts else 1,
                    "duration_ms": 0,
                    "checks": port_checks,
                },
            )
            if conflicts:
                success = False
                finish_compose_phase("error", f"PORT_IN_USE:{conflicts[0]['port']}")
                return 1, report

            compose_up_args = ["up", "-d", "--no-build"] if no_build else ["up", "-d", "--build"]
            emit_event(
                events_path,
                {
                    "phase": "COMPOSE_UP",
                    "msg": "start",
                    "state": "start",
                    "build_mode": "reuse" if no_build else "rebuild",
                },
            )
            compose_up = run_compose_command(compose_file, compose_up_args, timeout=600, env=env)
            record_step("compose_up", compose_up)
            if not compose_up["ok"]:
                success = False
                write_command_capture(
                    context["compose_up_error"],
                    compose_up.get("command", f"docker compose {' '.join(compose_up_args)}"),
                    compose_up,
                )
                dump_compose_debug(compose_file, context["compose_tail"], env=env)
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
                emit_event(
                    events_path,
                    {
                        "phase": "COMPOSE_UP_FAILED",
                        "msg": "compose up failed",
                        "error_code": "COMPOSE_UP_FAILED",
                        "path": str(context["compose_up_error"]),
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
                    dump_compose_debug(compose_file, context["compose_tail"], env=env)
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

        if compose_mode:
            log_sources = [
                context["server_site1_log"],
                context["server_site2_log"],
                context["server_site3_log"],
            ]
        else:
            log_sources = [context["server_log"]]

        log_sources_used = [str(path) for path in log_sources if path.exists()]
        log_sources_missing = [str(path) for path in log_sources if not path.exists()]
        env["BLUE_LOG_SOURCES"] = ";".join([str(path) for path in log_sources])
        report["outcomes"]["blue_log_sources_used"] = log_sources_used
        report["outcomes"]["blue_log_sources_missing"] = log_sources_missing
        if defended_mode:
            blue_env = env.copy()
            blue_env.setdefault("BLUE_PATCH_ENABLE", "1")
            blue_env.setdefault("BLUE_IDOR_ENFORCE", "1")
            blue_env.setdefault("BLUE_AI_ALLOW_STUB_FALLBACK", "1")
            blue_env["BLUE_LOG_SOURCES"] = ";".join([str(path) for path in log_sources])

            ai_provider = str(blue_env.get("BLUE_AI_PROVIDER", "ollama")).strip().lower() or "ollama"
            ai_profile = str(blue_env.get("BLUE_AI_PROFILE", "balanced")).strip().lower() or "balanced"
            if ai_provider == "openai" and not os.getenv("OPENAI_API_KEY", "").strip():
                emit_event(
                    events_path,
                    {
                        "phase": "AI_DISABLED_NO_KEY",
                        "msg": "OPENAI_API_KEY missing, using stub fallback",
                    },
                )

            emit_event(
                events_path,
                {
                    "phase": "BLUE_CONFIG",
                    "msg": "log sources configured",
                    "status": "ok",
                    "log_sources": [str(path) for path in log_sources],
                    "existing": log_sources_used,
                    "missing": log_sources_missing,
                },
            )
            emit_event(
                events_path,
                {
                    "phase": "BLUE_ENV",
                    "msg": "env defaults applied",
                    "flags": {
                        "BLUE_AI_PROVIDER": ai_provider,
                        "BLUE_AI_PROFILE": ai_profile,
                        "BLUE_PATCH_ENABLE": blue_env.get("BLUE_PATCH_ENABLE"),
                        "BLUE_IDOR_ENFORCE": blue_env.get("BLUE_IDOR_ENFORCE"),
                        "BLUE_AI_ALLOW_STUB_FALLBACK": blue_env.get("BLUE_AI_ALLOW_STUB_FALLBACK"),
                        "BLUE_AI_ENABLE": blue_env.get("BLUE_AI_ENABLE", "1"),
                        "BLUE_MEMORY_PATH": blue_env.get("BLUE_MEMORY_PATH"),
                    },
                },
            )

            emit_event(events_path, {"phase": "BLUE_LIVE", "msg": "start", "state": "start"})
            blue_live_proc, blue_live_stdout_handle = start_blue_live_watch(
                run_id,
                context,
                blue_env,
                log_path=log_sources[0],
            )
            record_step(
                "blue_live_start",
                {
                    "ok": True,
                    "returncode": None,
                    "duration_ms": 0,
                    "pid": blue_live_proc.pid,
                },
            )
            time.sleep(1.0)
        else:
            emit_event(
                events_path,
                {
                    "phase": "BLUE_DISABLED",
                    "msg": "breach mode enabled; blue pipeline skipped",
                    "state": "skipped",
                },
            )
            report["outcomes"]["blue_findings_count"] = 0
            report["outcomes"]["blue_live_findings"] = 0
            report["outcomes"]["blue_verify_state"] = "skipped"
            report["outcomes"]["blue_verify_pass"] = None
            report["outcomes"]["blue_status"] = "skipped"
            report["outcomes"]["blue_block_applied"] = False
            report["outcomes"]["blue_decisions_applied"] = False
        red_targets = (
            {
                "site1": service_base_urls.get("site1"),
                "site2": service_base_urls.get("site2"),
                "site3": service_base_urls.get("site3"),
            }
            if compose_mode
            else {"site1": base_url}
        )
        red_agent = RedAgent(
            run_id=run_id,
            targets=red_targets,
            plan_path=context["red_plan"],
            memory_path=context["red_memory"],
            red_log_path=context["red_log"],
        )
        red_plan = red_agent.plan(run_mode=run_mode)
        report["outcomes"]["red_plan_steps"] = len(red_plan.get("steps", []))
        report["outcomes"]["red_plan_path"] = str(context["red_plan"])

        for step in red_plan.get("steps", []):
            scenario_id = str(step.get("scenario_id") or "UNKNOWN")
            emit_event(
                events_path,
                {
                    "phase": "RED",
                    "msg": "start",
                    "state": "start",
                    "scenario_id": scenario_id,
                },
            )
            red_step_result = red_agent.execute_step(step)
            summary = red_step_result.get("summary", {}) or {}
            outcome = summary.get("result") or "UNKNOWN"
            emit_event(
                events_path,
                {
                    "phase": "RED",
                    "msg": "end",
                    "state": "end",
                    "scenario_id": scenario_id,
                    "outcome": outcome,
                    "status_code": summary.get("status_code"),
                },
            )

            if not red_step_result.get("ok", False):
                success = False
                return 1, report

            if scenario_id == "SQLI_LOGIN_BYPASS":
                primary = red_step_result.get("primary", {}) or {}
                record_step(
                    "run_red",
                    {
                        "ok": primary.get("status_code") is not None,
                        "returncode": 0 if primary.get("status_code") is not None else 1,
                        "duration_ms": 0,
                        "result": primary,
                    },
                )
                protected_records = str(primary.get("protected_records") or "").lower()
                protected_access = bool(primary.get("protected_records_accessed")) or protected_records == "accessible"
                sqli_success = primary.get("status_code") == 200 and (
                    bool(primary.get("sqli_bypass")) or protected_access or str(primary.get("result") or "").upper() == "SUCCESS"
                )
                report["outcomes"]["red_sqli_success"] = bool(sqli_success)
                if defended_mode:
                    report["outcomes"]["red_success"] = bool(sqli_success)
                else:
                    breach_success = breach_success or bool(sqli_success)

            if scenario_id == "IDOR_PROFILE_CROSS_USER":
                primary = red_step_result.get("primary", {}) or {}
                record_step(
                    "run_red_idor",
                    {
                        "ok": primary.get("status_code") is not None,
                        "returncode": 0 if primary.get("status_code") is not None else 1,
                        "duration_ms": 0,
                        "result": primary,
                    },
                )
                report["outcomes"]["idor_before_fix_status"] = primary.get("status_code")
                idor_success = bool(primary.get("contains_secret")) or primary.get("status_code") == 200
                report["outcomes"]["red_idor_success"] = bool(idor_success)
                if not defended_mode:
                    breach_success = breach_success or bool(idor_success)

                replay_payload = red_step_result.get("replay")
                if isinstance(replay_payload, dict):
                    record_step(
                        "run_red_idor_replay",
                        {
                            "ok": replay_payload.get("status_code") is not None,
                            "returncode": 0 if replay_payload.get("status_code") is not None else 1,
                            "duration_ms": 0,
                            "result": replay_payload,
                        },
                    )
                    report["outcomes"]["idor_replay_status"] = replay_payload.get("status_code")
                    emit_event(
                        events_path,
                        {
                            "phase": "RED_REPLAY",
                            "msg": "end",
                            "state": "end",
                            "scenario_id": scenario_id,
                            "outcome": replay_payload.get("result"),
                            "status_code": replay_payload.get("status_code"),
                        },
                    )

            if scenario_id == "BUSINESS_COUPON_REUSE":
                primary = red_step_result.get("primary", {}) or {}
                record_step(
                    "run_red_business",
                    {
                        "ok": True,
                        "returncode": 0,
                        "duration_ms": 0,
                        "result": primary,
                    },
                )
                report["outcomes"]["business_replay_blocked"] = bool(primary.get("replay_blocked"))
                business_success = not bool(primary.get("replay_blocked"))
                report["outcomes"]["red_business_success"] = bool(business_success)
                if not defended_mode:
                    breach_success = breach_success or bool(business_success)

        if not defended_mode:
            report["outcomes"]["red_success"] = bool(breach_success)

        if defended_mode:
            time.sleep(2.0)
            blue_live_stop = stop_blue_live_watch(blue_live_proc, blue_live_stdout_handle)
            blue_live_proc = None
            blue_live_stdout_handle = None
            record_step("blue_live_stop", blue_live_stop)
            blue_live_report = read_json(context["blue_live_report"])
            if int(((blue_live_report.get("summary") or {}).get("findings_count", 0) or 0)) == 0:
                blue_live_sync_cmd = [
                    sys.executable,
                    "-u",
                    "-m",
                    BLUE_AGENT_MODULE,
                    "watch",
                    "--log",
                    str(log_sources[0]),
                    "--out",
                    str(context["run_dir"] / "blue_live"),
                    "--run-id",
                    f"{run_id}_live_sync",
                    "--interval",
                    "0.1",
                    "--max-iterations",
                    "1",
                ]
                blue_live_sync = run_command(blue_live_sync_cmd, env=blue_env, timeout=180)
                record_step("blue_live_sync", blue_live_sync)
                blue_live_report = read_json(context["blue_live_report"])
            emit_event(
                events_path,
                {
                    "phase": "BLUE_LIVE",
                    "msg": "end",
                    "state": "end",
                    "outcome": "ok",
                    "report_path": str(context["blue_live_report"]),
                    "findings": int(((blue_live_report.get("summary") or {}).get("findings_count", 0) or 0)),
                },
            )
            report["outcomes"]["blue_live_findings"] = int(
                ((blue_live_report.get("summary") or {}).get("findings_count", 0) or 0)
            )

            blue_cmd = [
                sys.executable,
                "-u",
                "-m",
                BLUE_AGENT_MODULE,
                "defend",
                "--log",
                str(log_sources[0]),
                "--out",
                str(context["run_dir"]),
                "--run-id",
                run_id,
                "--target",
                service_base_urls["site1"] if compose_mode else base_url,
                "--targets",
                f"site_a_sqli={service_base_urls.get('site1', base_url)}",
                f"site_b_idor={service_base_urls.get('site2', base_url)}",
                f"site_c_business={service_base_urls.get('site3', base_url)}",
                "--top",
                "6",
                "--watch-iterations",
                "1",
                "--watch-interval",
                "0.5",
                "--unblock-on-fix",
            ]

            emit_event(events_path, {"phase": "BLUE_DETECT", "msg": "start", "state": "start"})
            emit_event(events_path, {"phase": "BLUE_PATCH", "msg": "start", "state": "start"})
            emit_event(events_path, {"phase": "BLUE_VERIFY", "msg": "start", "state": "start"})
            blue_result = run_command(blue_cmd, env=blue_env, timeout=600)
            blue_json = parse_last_json_payload(blue_result.get("stdout_raw", ""))
            blue_result["result"] = blue_json
            record_step("run_blue_defend", blue_result)
            emit_event(
                events_path,
                {
                    "phase": "BLUE_DETECT",
                    "msg": "end",
                    "state": "end",
                    "outcome": "ok" if blue_result["ok"] else "error",
                },
            )
            if not blue_result["ok"]:
                emit_event(
                    events_path,
                    {"phase": "BLUE_PATCH", "msg": "end", "state": "end", "outcome": "error"},
                )
                emit_event(
                    events_path,
                    {"phase": "BLUE_VERIFY", "msg": "end", "state": "end", "outcome": "error"},
                )
                success = False
                return 1, report

            blue_report = read_json(context["blue_report"])
            heal_report = read_json(context["heal_report"])
            blue_metrics = read_blue_metrics_summary(context["blue_metrics"])
            findings_count = int((blue_report.get("summary") or {}).get("findings_count", 0) or 0)
            memory_count = int((((blue_report.get("summary") or {}).get("memory") or {}).get("incidents_count", 0) or 0))
            report["outcomes"]["blue_findings_count"] = findings_count
            report["outcomes"]["blue_memory_count"] = memory_count

            detect_ms = blue_metrics.get("time_to_detect_ms")
            if isinstance(detect_ms, int):
                report["mttd_ms"] = detect_ms
            fix_ms = blue_metrics.get("time_to_fix_ms")
            if isinstance(fix_ms, int):
                report["mttr_ms"] = fix_ms

            heal_section = heal_report.get("heal", {}) if isinstance(heal_report, dict) else {}
            if not isinstance(heal_section, dict):
                heal_section = {}
            proof_section = heal_report.get("proof", {}) if isinstance(heal_report, dict) else {}
            if not isinstance(proof_section, dict):
                proof_section = {}
            proof_before = proof_section.get("before", [])
            proof_after = proof_section.get("after", [])
            before_block_status = idor_status_from_proof(proof_before if isinstance(proof_before, list) else [])
            after_fix_status = idor_status_from_proof(proof_after if isinstance(proof_after, list) else [])

            report["outcomes"]["idor_after_block_status"] = before_block_status
            report["outcomes"]["idor_after_fix_status"] = after_fix_status

            verify_section = heal_section.get("verify")
            if not isinstance(verify_section, dict):
                verify_section = {}
            verify_tests_passed = bool(verify_section.get("tests_passed", False))
            proposal_count = int(heal_section.get("proposal_count", 0) or 0)
            patched_files_count = int(heal_section.get("patched_files_count", 0) or 0)
            verify_required = proposal_count > 0 or patched_files_count > 0
            if verify_required:
                blue_verify_state = "pass" if verify_tests_passed else "fail"
                blue_verify_pass = verify_tests_passed
            else:
                blue_verify_state = "not_required"
                blue_verify_pass = True

            report["outcomes"]["blue_verify_state"] = blue_verify_state
            report["outcomes"]["blue_verify_pass"] = blue_verify_pass

            emit_event(
                events_path,
                {
                    "phase": "BLUE_BLOCK",
                    "msg": "end",
                    "state": "end",
                    "outcome": "blocked" if before_block_status in {403, 429} else "unknown",
                    "status_code": before_block_status,
                },
            )
            emit_event(
                events_path,
                {
                    "phase": "BLUE_PATCH",
                    "msg": "end",
                    "state": "end",
                    "outcome": "applied" if patched_files_count > 0 else "noop",
                    "proposal_count": proposal_count,
                    "patched_files_count": patched_files_count,
                },
            )
            emit_event(
                events_path,
                {
                    "phase": "BLUE_VERIFY",
                    "msg": "end",
                    "state": "end",
                    "outcome": blue_verify_state,
                    "idor_status_after_fix": after_fix_status,
                    "verify_required": verify_required,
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

        return 0, report

    except KeyboardInterrupt:
        success = False
        record_step(
            "pipeline_interrupted",
            {
                "ok": False,
                "returncode": 130,
                "duration_ms": 0,
                "error": "Interrupted by user",
            },
        )
        emit_event(
            events_path,
            {
                "phase": "PIPELINE_INTERRUPTED",
                "msg": "Interrupted by user",
                "error_code": "INTERRUPTED",
            },
        )
        return 130, report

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
        if blue_live_proc is not None or blue_live_stdout_handle is not None:
            blue_live_stop = stop_blue_live_watch(blue_live_proc, blue_live_stdout_handle)
            record_step("blue_live_stop", blue_live_stop)
            blue_live_proc = None
            blue_live_stdout_handle = None

        if not compose_phase_done:
            finish_compose_phase("error", "ABORTED")

        stop_started = time.perf_counter()
        if compose_mode:
            emit_event(events_path, {"phase": "COMPOSE_DOWN", "msg": "final cleanup", "state": "start"})
            compose_down_post = safe_compose_down(compose_file, env=env)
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
        report["status"] = "PASS" if success else "FAIL"


def resolve_unique_run_id(base_run_id: str) -> str:
    candidate = str(base_run_id or "").strip()
    if not candidate:
        candidate = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    def in_use(run_id: str) -> bool:
        run_dir = LOGS_DIR / f"run_{run_id}"
        report_file = REPORTS_DIR / f"run_{run_id}.json"
        return run_dir.exists() or report_file.exists()

    if not in_use(candidate):
        return candidate

    suffix = 1
    while True:
        alt = f"{candidate}_r{suffix:02d}"
        if not in_use(alt):
            return alt
        suffix += 1


def main():
    parser = argparse.ArgumentParser(description="Run Red vs Blue pipeline in headless mode.")
    parser.add_argument("--run-id", default=None, help="Override RUN_ID. Defaults to timestamp.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0, help="Legacy app port. Ignored in compose mode.")
    parser.add_argument("--health-timeout", type=int, default=15, help="Timeout in seconds for /health readiness.")
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Reuse existing Docker images without docker compose --build.",
    )
    parser.add_argument(
        "--pytest-args",
        nargs=argparse.REMAINDER,
        default=[],
        help="Additional pytest args, e.g. --pytest-args -q -k health",
    )
    parser.add_argument(
        "--run-mode",
        default="defended",
        help="Pipeline mode: breach (Blue off) or defended (Blue on).",
    )
    args = parser.parse_args()

    requested_run_id = args.run_id or datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    run_id = resolve_unique_run_id(requested_run_id)
    if run_id != requested_run_id:
        print(f"[RUN_ID_REMAP] requested={requested_run_id} resolved={run_id}", flush=True)
    run_mode = normalize_run_mode(args.run_mode)
    exit_code, report = run_pipeline(
        run_id=run_id,
        host=args.host,
        port=args.port,
        health_timeout=args.health_timeout,
        pytest_args=args.pytest_args,
        run_mode=run_mode,
        no_build=args.no_build,
    )

    report_path = Path(report["paths"]["report"])

    try:
        validate_report_payload(report, REPORT_SCHEMA_PATH)
    except Exception as exc:
        report["status"] = "FAIL"
        report["validation_error"] = str(exc)
        exit_code = 1

    report_json = json.dumps(report, ensure_ascii=False, indent=2)
    report_path.write_text(report_json, encoding="utf-8")
    mode_report_value = str(report.get("paths", {}).get("mode_report") or "").strip()
    if mode_report_value:
        Path(mode_report_value).write_text(report_json, encoding="utf-8")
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

    metrics_payload = build_run_metrics(report, run_mode)
    metrics_filename = "breach_metrics.json" if run_mode == "breach" else "defense_metrics.json"
    metrics_path = REPORTS_DIR / metrics_filename
    metrics_path.write_text(json.dumps(metrics_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    breach_metrics = read_json(REPORTS_DIR / "breach_metrics.json")
    defended_metrics = read_json(REPORTS_DIR / "defense_metrics.json")
    comparison_summary = build_comparison_summary(
        breach_metrics if breach_metrics else None,
        defended_metrics if defended_metrics else None,
    )
    comparison_path = REPORTS_DIR / "breach_vs_defended_summary.json"
    comparison_path.write_text(json.dumps(comparison_summary, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_summary_table(comparison_summary)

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
