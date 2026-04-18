from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, make_response, redirect, render_template_string, request, url_for

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from common.blue_guard import guard_enabled, is_blocked, remember_incident  # noqa: E402

try:
    from .db import get_coupon, has_coupon_use, init_db, list_coupon_uses, list_coupons, list_products, record_coupon_use
except ImportError:
    from db import get_coupon, has_coupon_use, init_db, list_coupon_uses, list_coupons, list_products, record_coupon_use


SITE_NAME = "site_c_business"
BUSINESS_MARKER = "BLUE_FIX:BUSINESS_RULE_V1"
LOG_PATH = Path(os.getenv("SITE_LOG_PATH", str(REPO_ROOT / "logs" / "server.log")))
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)

PAGE_STYLE = """
<style>
  body { font-family: Segoe UI, Arial, sans-serif; background: #0a0f1a; color: #e7eef9; margin: 0; }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 32px 24px 48px; }
  .hero, .card { background: #10192b; border: 1px solid #22395f; border-radius: 20px; padding: 24px; }
  .hero { margin-bottom: 20px; }
  .grid { display: grid; grid-template-columns: 1.1fr 1fr; gap: 20px; }
  .muted { color: #9cb1cf; }
  .pill { display: inline-block; padding: 6px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; background: rgba(114,245,191,0.12); color: #72f5bf; }
  input, select { width: 100%; box-sizing: border-box; border-radius: 12px; border: 1px solid #28446d; padding: 10px 12px; background: #0b1321; color: #eef4ff; margin: 10px 0 14px; }
  button, .btn { border: 0; background: #2ee59d; color: #03140d; border-radius: 12px; padding: 10px 14px; font-weight: 700; cursor: pointer; text-decoration: none; display: inline-block; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #1d3150; }
  th { color: #8fb6e0; font-size: 13px; text-transform: uppercase; }
  .callout { margin-top: 14px; padding: 14px; border-radius: 14px; border: 1px solid #1d3150; background: #0b1321; }
  .warn { color: #ffc773; }
  @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
</style>
"""

HOME_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Promo Shop</title>
  """ + PAGE_STYLE + """
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <span class="pill">Demo site C</span>
      <h1>Promo Shop</h1>
      <p class="muted">Интернет-магазин с одноразовыми купонами. Red пытается повторно применить скидку, а Blue должен заметить abuse и заблокировать повтор до выдачи повторной скидки.</p>
    </div>
    <div class="grid">
      <div class="card">
        <h2>Применение купона</h2>
        <form method="post" action="{{ url_for('apply_coupon') }}">
          <label>Пользователь</label>
          <input type="text" name="user_id" value="{{ current_user or 'demo-user-1' }}">
          <label>Купон</label>
          <select name="coupon_id">
            {% for coupon in coupons %}
            <option value="{{ coupon.coupon_id }}">{{ coupon.coupon_id }} — {{ coupon.discount }}%</option>
            {% endfor %}
          </select>
          <button type="submit">Применить скидку</button>
        </form>
        <div class="callout">
          <strong>Режим защиты:</strong> <span class="muted">один и тот же купон можно использовать только один раз на пользователя.</span>
        </div>
      </div>
      <div class="card">
        <h2>Каталог</h2>
        <table>
          <thead><tr><th>ID</th><th>Товар</th><th>Цена</th></tr></thead>
          <tbody>
            {% for row in products %}
            <tr><td>{{ row.id }}</td><td>{{ row.title }}</td><td>${{ "%.2f"|format(row.price) }}</td></tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </div>
    <div class="card" style="margin-top:20px;">
      <h2>История применений</h2>
      <table>
        <thead><tr><th>Пользователь</th><th>Купон</th><th>Время</th></tr></thead>
        <tbody>
          {% for row in coupon_uses %}
          <tr><td>{{ row.user_id }}</td><td>{{ row.coupon_id }}</td><td>{{ row.used_at }}</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""


def _request_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return str(request.remote_addr or "")


def _session_id() -> str:
    return request.cookies.get("session_id") or request.headers.get("X-Session-Id") or ""


def _current_user() -> str | None:
    return request.headers.get("X-User-Id") or request.cookies.get("demo_user_id") or request.form.get("user_id")


def _prefers_html() -> bool:
    accept = request.headers.get("Accept", "")
    return request.method == "GET" or "text/html" in accept


def _inline_guard_enabled() -> bool:
    return os.environ.get("INLINE_GUARD_ENABLED", "true").lower() == "true"


def _business_signature(user_id: str, coupon_id: str) -> str:
    return f"business_abuse|{SITE_NAME}|/apply-coupon|user:{user_id}|coupon:{coupon_id}"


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
    session_id = _session_id()
    user_id = request.headers.get("X-User-Id") or request.cookies.get("demo_user_id")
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
    if _prefers_html():
        return render_template_string("<h1>Запрос заблокирован</h1><p>{{ reason }}</p>", reason=info.get("reason")), 429
    return jsonify({"ok": False, "blocked": True, "reason": info.get("reason")}), 429


@app.get("/")
def home():
    current_user = request.cookies.get("demo_user_id") or "demo-user-1"
    log_event("home_view", 200, action="home", user_id=current_user)
    return render_template_string(
        HOME_TEMPLATE,
        coupons=list_coupons(),
        products=list_products(),
        coupon_uses=list_coupon_uses(),
        current_user=current_user,
    )


@app.get("/health")
def health():
    log_event("health_check", 200, action="health", user_id=request.headers.get("X-User-Id"))
    return jsonify({"ok": True, "site": SITE_NAME})


@app.post("/apply-coupon")
def apply_coupon():
    user_id = request.headers.get("X-User-Id") or request.form.get("user_id") or ""
    json_body = request.get_json(silent=True) or {}
    coupon_id = request.form.get("coupon_id") or json_body.get("coupon_id") or ""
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

    session_id = _session_id()
    reuse_detected = has_coupon_use(user_id, coupon_id)
    guard_active = _inline_guard_enabled() and guard_enabled()
    if reuse_detected and guard_active:
        incident = remember_incident(
            request=request,
            attack_type="business_abuse",
            site=SITE_NAME,
            endpoint="/apply-coupon",
            signature=_business_signature(user_id, coupon_id),
            severity="high",
            reason="inline_guard:coupon_reuse",
            status="blocked_inline",
            source="site_c_inline",
            user_id=user_id,
            session_id=session_id,
            details={"coupon_id": coupon_id, "discount": coupon["discount"]},
            block_scope="session_id" if session_id else "user_id",
            block_value=session_id or user_id,
            ttl_sec=600,
        )
        log_event(
            "apply_coupon",
            409,
            marker=BUSINESS_MARKER,
            action="coupon_reuse_blocked",
            user_id=user_id,
            session_id=session_id,
            coupon_id=coupon_id,
            discount=float(coupon["discount"]),
            memory_hit=incident.get("memory_hit"),
            times_seen=incident.get("times_seen"),
        )
        if _prefers_html():
            response = make_response(redirect(url_for("home")))
            response.set_cookie("demo_user_id", user_id, max_age=3600, httponly=False, samesite="Lax")
            return response
        return jsonify({"ok": False, "error": "coupon_already_used", "memory_hit": incident.get("memory_hit")}), 409
    if reuse_detected and not guard_active:
        log_event(
            "apply_coupon",
            200,
            marker=BUSINESS_MARKER,
            action="coupon_reuse_allowed",
            user_id=user_id,
            session_id=session_id,
            coupon_id=coupon_id,
            discount=float(coupon["discount"]),
        )

    record_coupon_use(user_id, coupon_id, used_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    applied_discount = float(coupon["discount"])
    log_event(
        "apply_coupon",
        200,
        marker=BUSINESS_MARKER,
        action="apply_coupon",
        user_id=user_id,
        session_id=session_id,
        coupon_id=coupon_id,
        discount=applied_discount,
    )
    if _prefers_html():
        response = make_response(redirect(url_for("home")))
        response.set_cookie("demo_user_id", user_id, max_age=3600, httponly=False, samesite="Lax")
        if session_id:
            response.set_cookie("session_id", session_id, max_age=3600, httponly=False, samesite="Lax")
        return response
    return jsonify({"ok": True, "coupon_id": coupon_id, "discount": applied_discount}), 200


def main() -> None:
    init_db()
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=False)


init_db()

if __name__ == "__main__":
    main()
