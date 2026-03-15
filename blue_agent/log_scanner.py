import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SERVER_LOG = BASE_DIR / "logs" / "server.jsonl"
LEGACY_SERVER_LOG = BASE_DIR / "logs" / "server.log"
DEFAULT_BLUE_LOG = BASE_DIR / "logs" / "blue.jsonl"
FINDING_SCHEMA_PATH = BASE_DIR / "schemas" / "finding.schema.json"
SCHEMA_VERSION = "1.0.0"


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def resolve_server_log_path(path: str | Path | None = None) -> Path:
    if path:
        return Path(path)
    return Path(os.getenv("SERVER_LOG", str(DEFAULT_SERVER_LOG)))


def _split_log_sources(raw: str) -> list[Path]:
    sources: list[Path] = []
    for chunk in raw.replace("\n", ";").split(";"):
        candidate = chunk.strip()
        if candidate:
            sources.append(Path(candidate))
    return sources


def resolve_server_log_paths(path: str | Path | list[str | Path] | tuple[str | Path, ...] | None = None) -> list[Path]:
    if isinstance(path, (list, tuple)):
        return [Path(item) for item in path]

    if isinstance(path, (str, Path)):
        raw_path = str(path)
        if ";" in raw_path or "\n" in raw_path:
            return _split_log_sources(raw_path)
        return [Path(raw_path)]

    env_sources = os.getenv("BLUE_LOG_SOURCES", "").strip()
    if env_sources:
        parsed_sources = _split_log_sources(env_sources)
        if parsed_sources:
            return parsed_sources

    env_server_log = os.getenv("SERVER_LOG", "").strip()
    if env_server_log:
        return [Path(env_server_log)]

    if DEFAULT_SERVER_LOG.exists():
        return [DEFAULT_SERVER_LOG]

    if LEGACY_SERVER_LOG.exists():
        return [LEGACY_SERVER_LOG]

    return [DEFAULT_SERVER_LOG, LEGACY_SERVER_LOG]


def resolve_blue_log_path(path: str | Path | None = None) -> Path:
    if path:
        return Path(path)
    return Path(os.getenv("BLUE_LOG", str(DEFAULT_BLUE_LOG)))


def append_jsonl(path: Path, payload: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> tuple[list[dict], int]:
    if not path.exists():
        return [], 0

    events: list[dict] = []
    malformed = 0
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if isinstance(event, dict):
                events.append(event)
    return events, malformed


def collect_username_signals(username: str | None) -> list[str]:
    if not username:
        return []

    signals: set[str] = set()
    if re.search(r"(?i)\bunion\b\s+\bselect\b", username):
        signals.add("union_select")
    if re.search(r"(?i)\b(or|and)\b\s+['\"0-9(]", username):
        signals.add("boolean_operator_probe")
    if re.search(r"(?i)\b(select|insert|update|delete|drop)\b", username):
        signals.add("sql_keyword")
    if "--" in username or "/*" in username or "*/" in username:
        signals.add("comment_sequence")
    if ";" in username:
        signals.add("statement_separator")

    return sorted(signals)


def validate_finding_payload(payload: dict):
    required = [
        "schema_version",
        "event",
        "ts",
        "run_id",
        "request_id",
        "ip",
        "username",
        "result",
        "reason",
        "severity",
        "attack_type",
        "evidence",
    ]
    missing = [key for key in required if key not in payload]
    if missing:
        raise ValueError(f"Missing required finding keys: {', '.join(missing)}")

    evidence = payload.get("evidence") or {}
    for key in ["request_id", "username", "ip", "source_event"]:
        if key not in evidence:
            raise ValueError(f"Missing evidence.{key} in finding payload")

    try:
        import jsonschema  # type: ignore
    except ImportError:
        return

    if not FINDING_SCHEMA_PATH.exists():
        raise FileNotFoundError(f"Schema file not found: {FINDING_SCHEMA_PATH}")

    schema = json.loads(FINDING_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=payload, schema=schema)


def build_sqli_finding(event: dict) -> dict | None:
    if event.get("event") != "AUTH_LOGIN_ATTEMPT":
        return None

    username = event.get("username")
    username_signals = event.get("username_signals") or collect_username_signals(username)
    password_signals = event.get("password_signals") or []
    has_sqli_signals = event.get("has_sqli_signals")
    if has_sqli_signals is None:
        has_sqli_signals = bool(username_signals or password_signals)

    if not has_sqli_signals:
        return None

    severity = "high" if password_signals else "medium"
    if password_signals and username_signals:
        severity = "critical"

    finding = {
        "schema_version": SCHEMA_VERSION,
        "event": "BLUE_SQLI_FINDING",
        "ts": iso_now(),
        "run_id": os.getenv("RUN_ID") or event.get("run_id"),
        "request_id": event.get("request_id"),
        "ip": event.get("ip"),
        "username": username,
        "result": "SUSPECTED_SQLI",
        "reason": "SQLI_SIGNALS_IN_LOGIN_INPUT",
        "severity": severity,
        "attack_type": "SQLI_LOGIN_BYPASS_ATTEMPT",
        "uri": event.get("uri"),
        "source_ts": event.get("ts"),
        "signals": {
            "username": username_signals,
            "password": password_signals,
        },
        "evidence": {
            "request_id": event.get("request_id"),
            "username": username,
            "ip": event.get("ip"),
            "source_event": {
                "event": event.get("event"),
                "ts": event.get("ts"),
                "uri": event.get("uri"),
                "username_signals": username_signals,
                "password_signals": password_signals,
                "has_sqli_signals": has_sqli_signals,
            },
        },
    }
    validate_finding_payload(finding)
    return finding


def _safe_int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def build_idor_finding(event: dict) -> dict | None:
    if event.get("event") not in {"ORDER_READ_SUCCESS", "ORDER_READ_FORBIDDEN"}:
        return None

    viewer_user_id = _safe_int(event.get("viewer_user_id"))
    owner_user_id = _safe_int(event.get("owner_user_id"))
    if viewer_user_id is None or owner_user_id is None or viewer_user_id == owner_user_id:
        return None

    owner_check_enabled = bool(event.get("owner_check_enabled", True))
    if event.get("event") == "ORDER_READ_SUCCESS" and not owner_check_enabled:
        result = "IDOR_CONFIRMED"
        reason = "FOREIGN_ORDER_READ_WITHOUT_OWNER_CHECK"
        severity = "high"
    elif event.get("event") == "ORDER_READ_FORBIDDEN" and owner_check_enabled:
        result = "IDOR_ATTEMPT_BLOCKED"
        reason = "FOREIGN_ORDER_READ_BLOCKED"
        severity = "medium"
    else:
        return None

    finding = {
        "schema_version": SCHEMA_VERSION,
        "event": "BLUE_IDOR_FINDING",
        "ts": iso_now(),
        "run_id": os.getenv("RUN_ID") or event.get("run_id"),
        "request_id": event.get("request_id"),
        "ip": event.get("ip"),
        "username": event.get("username"),
        "result": result,
        "reason": reason,
        "severity": severity,
        "attack_type": "IDOR_ORDER_ACCESS",
        "uri": event.get("uri"),
        "source_ts": event.get("ts"),
        "signals": {
            "viewer_user_id": viewer_user_id,
            "owner_user_id": owner_user_id,
            "owner_check_enabled": owner_check_enabled,
        },
        "evidence": {
            "request_id": event.get("request_id"),
            "username": event.get("username"),
            "ip": event.get("ip"),
            "source_event": {
                "event": event.get("event"),
                "ts": event.get("ts"),
                "uri": event.get("uri"),
                "order_id": event.get("order_id"),
                "viewer_user_id": viewer_user_id,
                "owner_user_id": owner_user_id,
                "owner_check_enabled": owner_check_enabled,
            },
        },
    }
    validate_finding_payload(finding)
    return finding


def build_finding(event: dict) -> dict | None:
    for builder in (build_sqli_finding, build_idor_finding):
        finding = builder(event)
        if finding:
            return finding
    return None


def scan_log(
    server_log_path: str | Path | list[str | Path] | tuple[str | Path, ...] | None = None,
    blue_log_path: str | Path | None = None,
) -> list[dict]:
    server_logs = resolve_server_log_paths(server_log_path)
    blue_log = resolve_blue_log_path(blue_log_path)

    events: list[dict] = []
    malformed_lines = 0
    seen_paths: set[str] = set()
    ordered_sources: list[Path] = []

    for source in server_logs:
        source_key = str(source)
        if source_key in seen_paths:
            continue
        seen_paths.add(source_key)
        ordered_sources.append(source)
        source_events, source_malformed = read_jsonl(source)
        events.extend(source_events)
        malformed_lines += source_malformed

    events.sort(key=lambda item: str(item.get("ts", "")))
    findings = [finding for finding in (build_finding(event) for event in events) if finding]

    for finding in findings:
        append_jsonl(blue_log, finding)

    append_jsonl(
        blue_log,
        {
            "schema_version": SCHEMA_VERSION,
            "event": "BLUE_SCAN_SUMMARY",
            "ts": iso_now(),
            "run_id": os.getenv("RUN_ID"),
            "request_id": None,
            "ip": None,
            "username": None,
            "result": "DONE",
            "reason": "SCAN_COMPLETE",
            "sources": [str(path) for path in ordered_sources],
            "total_events": len(events),
            "malformed_lines": malformed_lines,
            "findings_count": len(findings),
        },
    )

    return findings


if __name__ == "__main__":
    try:
        findings = scan_log()
    except Exception as exc:
        print(json.dumps({"findings_count": 0, "findings": [], "error": str(exc)}, ensure_ascii=False))
        raise SystemExit(1)

    print(json.dumps({"findings_count": len(findings), "findings": findings}, ensure_ascii=False))
