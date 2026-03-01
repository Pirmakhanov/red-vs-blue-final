import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, request

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = Path(__file__).with_name("users.db")
DEFAULT_SERVER_LOG = BASE_DIR / "logs" / "server.jsonl"
DEFAULT_SERVICE_NAME = "site1"
DEFAULT_SERVICE_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def resolve_db_path() -> Path:
    return Path(os.getenv("DB_PATH", str(DEFAULT_DB_PATH)))


def resolve_server_log_path() -> Path:
    return Path(os.getenv("SERVER_LOG", str(DEFAULT_SERVER_LOG)))


def resolve_service_name() -> str:
    return os.getenv("SERVICE_NAME", DEFAULT_SERVICE_NAME)


def resolve_service_version() -> str:
    return os.getenv("SERVICE_VERSION", DEFAULT_SERVICE_VERSION)


def env_flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def resolve_owner_check_enabled() -> bool:
    vuln_mode = os.getenv("VULN_MODE")
    if vuln_mode is not None:
        return not env_flag("VULN_MODE", default=False)
    return env_flag("ENFORCE_ORDER_OWNER_CHECK", True)


def append_jsonl(path: Path, payload: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def collect_sqli_signals(value: str | None) -> list[str]:
    if not value:
        return []

    signals: set[str] = set()
    if re.search(r"(?i)\bunion\b\s+\bselect\b", value):
        signals.add("union_select")
    if re.search(r"(?i)\b(or|and)\b\s+['\"0-9(]", value):
        signals.add("boolean_operator_probe")
    if re.search(r"(?i)\b(select|insert|update|delete|drop)\b", value):
        signals.add("sql_keyword")
    if "--" in value or "/*" in value or "*/" in value:
        signals.add("comment_sequence")
    if ";" in value:
        signals.add("statement_separator")

    return sorted(signals)


def get_db_connection(db_path: Path) -> sqlite3.Connection:
    return sqlite3.connect(db_path)


def write_server_event(app: Flask, event: str, result: str, reason: str, **extra):
    payload = {
        "schema_version": SCHEMA_VERSION,
        "event": event,
        "ts": iso_now(),
        "run_id": os.getenv("RUN_ID"),
        "request_id": extra.pop("request_id", None),
        "ip": extra.pop("ip", None),
        "username": extra.pop("username", None),
        "result": result,
        "reason": reason,
    }
    payload.update(extra)
    append_jsonl(Path(app.config["SERVER_LOG"]), payload)


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["DB_PATH"] = str(resolve_db_path())
    app.config["SERVER_LOG"] = str(resolve_server_log_path())
    app.config["SERVICE_NAME"] = resolve_service_name()
    app.config["SERVICE_VERSION"] = resolve_service_version()
    app.config["ENFORCE_ORDER_OWNER_CHECK"] = resolve_owner_check_enabled()

    @app.get("/health")
    def health():
        return {
            "service": app.config["SERVICE_NAME"],
            "status": "ok",
            "version": app.config["SERVICE_VERSION"],
        }, 200

    @app.post("/login")
    def login():
        request_data = request.get_json(silent=True)
        if isinstance(request_data, dict):
            username = request_data.get("username")
            password = request_data.get("password")
        else:
            username = request.form.get("username")
            password = request.form.get("password")

        username = (username or "").strip()
        password = password or ""

        request_id = request.headers.get("X-Request-ID")
        ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        username_signals = collect_sqli_signals(username)
        password_signals = collect_sqli_signals(password)
        has_sqli_signals = bool(username_signals or password_signals)

        write_server_event(
            app,
            event="AUTH_LOGIN_ATTEMPT",
            result="ATTEMPT",
            reason="LOGIN_ATTEMPT",
            request_id=request_id,
            ip=ip,
            username=username,
            method=request.method,
            uri=request.path,
            username_signals=username_signals,
            password_signals=password_signals,
            has_sqli_signals=has_sqli_signals,
        )

        conn = get_db_connection(Path(app.config["DB_PATH"]))
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id FROM users WHERE username=? AND password=?",
                (username, password),
            )
            user = cursor.fetchone()
        finally:
            conn.close()

        if user:
            write_server_event(
                app,
                event="AUTH_LOGIN_SUCCESS",
                result="SUCCESS",
                reason="VALID_CREDENTIALS",
                request_id=request_id,
                ip=ip,
                username=username,
                uri=request.path,
            )
            return "OK: login successful", 200

        fail_reason = "INVALID_CREDENTIALS"
        if has_sqli_signals:
            fail_reason = "INVALID_CREDENTIALS_SUSPECTED_SQLI"

        write_server_event(
            app,
            event="AUTH_LOGIN_FAIL",
            result="FAIL",
            reason=fail_reason,
            request_id=request_id,
            ip=ip,
            username=username,
            uri=request.path,
            has_sqli_signals=has_sqli_signals,
        )
        return "ERR: invalid username or password", 401

    @app.get("/orders/<int:order_id>")
    def read_order(order_id: int):
        viewer_raw = request.headers.get("X-User-ID", request.args.get("user_id"))
        request_id = request.headers.get("X-Request-ID")
        ip = request.headers.get("X-Forwarded-For", request.remote_addr)

        if viewer_raw is None:
            write_server_event(
                app,
                event="ORDER_READ_REJECTED",
                result="FAIL",
                reason="MISSING_USER_ID",
                request_id=request_id,
                ip=ip,
                uri=request.path,
                method=request.method,
                order_id=order_id,
            )
            return {"error": "missing user_id"}, 400

        try:
            viewer_user_id = int(str(viewer_raw).strip())
        except ValueError:
            write_server_event(
                app,
                event="ORDER_READ_REJECTED",
                result="FAIL",
                reason="INVALID_USER_ID",
                request_id=request_id,
                ip=ip,
                uri=request.path,
                method=request.method,
                order_id=order_id,
                viewer_user_id=viewer_raw,
            )
            return {"error": "invalid user_id"}, 400

        conn = get_db_connection(Path(app.config["DB_PATH"]))
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, owner_user_id, item, total_cents FROM orders WHERE id = ?",
                (order_id,),
            )
            row = cursor.fetchone()
        finally:
            conn.close()

        if row is None:
            write_server_event(
                app,
                event="ORDER_READ_MISS",
                result="FAIL",
                reason="ORDER_NOT_FOUND",
                request_id=request_id,
                ip=ip,
                uri=request.path,
                method=request.method,
                order_id=order_id,
                viewer_user_id=viewer_user_id,
            )
            return {"error": "order not found"}, 404

        order = {
            "id": row[0],
            "owner_user_id": row[1],
            "item": row[2],
            "total_cents": row[3],
        }
        is_owner = viewer_user_id == order["owner_user_id"]
        owner_check_enabled = bool(app.config["ENFORCE_ORDER_OWNER_CHECK"])

        if owner_check_enabled and not is_owner:
            write_server_event(
                app,
                event="ORDER_READ_FORBIDDEN",
                result="FAIL",
                reason="OWNER_MISMATCH",
                request_id=request_id,
                ip=ip,
                uri=request.path,
                method=request.method,
                order_id=order["id"],
                viewer_user_id=viewer_user_id,
                owner_user_id=order["owner_user_id"],
                owner_check_enabled=owner_check_enabled,
            )
            return {"error": "forbidden"}, 403

        reason = "OWNER_MATCH" if is_owner else "OWNER_CHECK_DISABLED"
        write_server_event(
            app,
            event="ORDER_READ_SUCCESS",
            result="SUCCESS",
            reason=reason,
            request_id=request_id,
            ip=ip,
            uri=request.path,
            method=request.method,
            order_id=order["id"],
            viewer_user_id=viewer_user_id,
            owner_user_id=order["owner_user_id"],
            owner_check_enabled=owner_check_enabled,
        )
        return order, 200

    return app


app = create_app()


if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port)
