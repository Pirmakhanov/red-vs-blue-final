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
    from .db import get_profile, init_db
except ImportError:
    from db import get_profile, init_db


SITE_NAME = "site_b_idor"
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

    object_id = None
    if request.view_args:
        object_id = request.view_args.get("pid")
    log_event(
        "blocked",
        429,
        user_id=user_id,
        object_id=object_id,
        owner_match=None,
        session_id=session_id,
        scope=info.get("scope"),
        reason=info.get("reason"),
        expires_at=info.get("expires_at"),
    )
    return jsonify({"ok": False, "blocked": True, "reason": info.get("reason")}), 429


@app.get("/health")
def health():
    user_id = request.headers.get("X-User-Id")
    log_event("health_check", 200, user_id=user_id, object_id=None, owner_match=None)
    return jsonify({"ok": True, "site": SITE_NAME})


@app.get("/profile/<int:pid>")
def profile_view(pid: int):
    user_id = request.headers.get("X-User-Id")
    session_id = request.cookies.get("session_id") or request.headers.get("X-Session-Id")
    profile = get_profile(pid)
    if profile is None:
        log_event("profile_view", 404, user_id=user_id, object_id=pid, owner_match=None, session_id=session_id)
        return jsonify({"ok": False, "error": "not_found"}), 404

    # BLUE_FIX:IDOR_V1
    owner_match = str(user_id) == str(profile.owner_id)
    if os.getenv("BLUE_IDOR_ENFORCE", "0") == "1":
        if owner_match is False:
            log_event("profile_view", 403, user_id=user_id, object_id=pid, owner_match=owner_match, session_id=session_id)
            return jsonify({"ok": False, "error": "forbidden"}), 403
    # Intentionally vulnerable: owner_match is computed and logged, but not enforced.
    log_event("profile_view", 200, user_id=user_id, object_id=pid, owner_match=owner_match, session_id=session_id)
    return (
        jsonify(
            {
                "id": profile.id,
                "owner_id": profile.owner_id,
                "name": profile.name,
                "secret": profile.secret,
            }
        ),
        200,
    )


def main() -> None:
    init_db()
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=False)


init_db()

if __name__ == "__main__":
    main()

