from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from common.blue_guard import is_blocked  # noqa: E402

try:
    from .db import get_connection, init_db
except ImportError:
    from db import get_connection, init_db


SITE_NAME = "site_a_sqli"
SQLI_MARKER = "BLUE_FIX:SQLI_V1"
LOG_PATH = Path(os.getenv("SITE_LOG_PATH", str(REPO_ROOT / "logs" / "server.log")))
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)


def _request_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return str(request.remote_addr or "")


def log_event(event: str, status: int, **fields: Any) -> None:
    rec = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "site": SITE_NAME,
        "event": event,
        "ip": _request_ip(),
        "method": request.method,
        "path": request.path,
        "status": status,
        **fields,
    }
    with LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


@app.before_request
def blue_guard_hook():
    session_id = request.cookies.get("session_id") or request.headers.get("X-Session-Id")
    user_id = request.headers.get("X-User-Id")
    blocked, info = is_blocked(request, user_id=user_id, session_id=session_id)
    if not blocked:
        return None
    log_event(
        "blocked",
        429,
        session_id=session_id,
        user_id=user_id,
        marker=SQLI_MARKER,
        scope=info.get("scope"),
        reason=info.get("reason"),
        expires_at=info.get("expires_at"),
    )
    return jsonify({"ok": False, "blocked": True, "reason": info.get("reason")}), 429


@app.get("/health")
def health():
    log_event("health_check", 200)
    return jsonify({"ok": True, "site": SITE_NAME})


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    conn = get_connection()
    try:
        cur = conn.cursor()
        # BLUE_FIX:SQLI_V1
        query = "SELECT id FROM users WHERE username=? AND password=?"
        params = (username, password)
        cur.execute(query, params)
        user = cur.fetchone()
    finally:
        conn.close()

    status = 200 if user else 401
    log_event(
        "login",
        status,
        marker=SQLI_MARKER,
        username=username,
        body=f"username={username}&password={password}",
        query=query,
    )
    if user:
        return jsonify({"ok": True, "msg": "login successful"}), 200
    return jsonify({"ok": False, "error": "invalid_credentials"}), 401


def main() -> None:
    init_db()
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=False)


init_db()

if __name__ == "__main__":
    main()
