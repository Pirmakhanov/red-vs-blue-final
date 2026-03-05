import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, request

app = Flask(__name__)

REPO_ROOT = Path(__file__).resolve().parents[1]
DB_PATH = Path(__file__).with_name("users.db")
LOG_PATH = REPO_ROOT / "logs" / "server.log"
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from common.blue_guard import is_blocked  # noqa: E402

SITE_NAME = "site_app_template"


def log_event(event: str, **fields):
    rec = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": event,
        "ip": request.remote_addr,
        "method": request.method,
        "path": request.path,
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
        site=SITE_NAME,
        scope=info.get("scope"),
        value=info.get("value"),
        reason=info.get("reason"),
        severity=info.get("severity"),
        expires_at=info.get("expires_at"),
        user_id=user_id,
        session_id=session_id,
    )
    return jsonify({"ok": False, "blocked": True, "reason": info.get("reason")}), 429


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    query = "SELECT id FROM users WHERE username=? AND password=?"
    params = (username, password)

    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute(query, params)
        user = cur.fetchone()
    finally:
        conn.close()

    log_event(
        "login",
        username=username,
        query=query,
        query_params=[username, password],
        result="success" if user else "invalid_credentials",
    )

    if user:
        return "OK: login successful", 200
    return "ERR: invalid username or password", 401

@app.get("/health")
def health():
    log_event("health_check")
    return jsonify({"ok": True})

@app.get("/")
def index():
    log_event("index")
    return "Server is running"

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
