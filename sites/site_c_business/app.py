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
    from .db import get_coupon, has_coupon_use, init_db, record_coupon_use
except ImportError:
    from db import get_coupon, has_coupon_use, init_db, record_coupon_use


SITE_NAME = "site_c_business"
BUSINESS_MARKER = "BLUE_FIX:BUSINESS_RULE_V1"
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
        "action": fields.pop("action", event),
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
        action="blocked",
        user_id=user_id,
        coupon_id=None,
        discount=0.0,
        scope=info.get("scope"),
        reason=info.get("reason"),
        expires_at=info.get("expires_at"),
    )
    return jsonify({"ok": False, "blocked": True, "reason": info.get("reason")}), 429


@app.get("/health")
def health():
    log_event("health_check", 200, action="health", user_id=request.headers.get("X-User-Id"))
    return jsonify({"ok": True, "site": SITE_NAME})


@app.post("/apply-coupon")
def apply_coupon():
    user_id = request.headers.get("X-User-Id") or request.form.get("user_id") or ""
    coupon_id = request.form.get("coupon_id") or (request.json or {}).get("coupon_id") or ""
    user_id = str(user_id).strip()
    coupon_id = str(coupon_id).strip().upper()

    if not user_id or not coupon_id:
        log_event(
            "apply_coupon",
            400,
            action="apply_coupon",
            user_id=user_id or None,
            coupon_id=coupon_id or None,
            discount=0.0,
        )
        return jsonify({"ok": False, "error": "missing_user_or_coupon"}), 400

    coupon = get_coupon(coupon_id)
    if coupon is None:
        log_event(
            "apply_coupon",
            404,
            action="apply_coupon",
            user_id=user_id,
            coupon_id=coupon_id,
            discount=0.0,
        )
        return jsonify({"ok": False, "error": "coupon_not_found"}), 404

    # BLUE_FIX:BUSINESS_RULE_V1
    applied_discount = float(coupon["discount"])
    log_event(
        "apply_coupon",
        200,
        marker=BUSINESS_MARKER,
        action="apply_coupon",
        user_id=user_id,
        coupon_id=coupon_id,
        discount=applied_discount,
    )
    return jsonify({"ok": True, "coupon_id": coupon_id, "discount": applied_discount}), 200


def main() -> None:
    init_db()
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=False)


init_db()

if __name__ == "__main__":
    main()
