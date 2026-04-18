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

from common.blue_guard import is_blocked, remember_incident  # noqa: E402

try:
    from .db import get_profile, init_db, list_profiles
except ImportError:
    from db import get_profile, init_db, list_profiles


SITE_NAME = "site_b_idor"
LOG_PATH = Path(os.getenv("SITE_LOG_PATH", str(REPO_ROOT / "logs" / "server.log")))
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)

PAGE_STYLE = """
<style>
  body { font-family: Segoe UI, Arial, sans-serif; background: #0a0f1a; color: #e7eef9; margin: 0; }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 32px 24px 48px; }
  .hero, .card { background: #10192b; border: 1px solid #22395f; border-radius: 20px; padding: 24px; }
  .hero { margin-bottom: 20px; }
  .grid { display: grid; grid-template-columns: 1fr 1.2fr; gap: 20px; }
  .muted { color: #9cb1cf; }
  .pill { display: inline-block; padding: 6px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; background: rgba(114,245,191,0.12); color: #72f5bf; }
  .warn { background: rgba(255,182,82,0.12); color: #ffc773; }
  .profile-list { display: grid; gap: 12px; }
  .profile { border: 1px solid #22395f; border-radius: 14px; padding: 14px; background: #0b1321; }
  a, button { color: #7fd0ff; }
  button, .btn { border: 0; background: #2ee59d; color: #03140d; border-radius: 12px; padding: 10px 14px; font-weight: 700; cursor: pointer; text-decoration: none; display: inline-block; }
  select { width: 100%; background: #0b1321; color: #eef4ff; border: 1px solid #28446d; border-radius: 12px; padding: 10px 12px; margin: 12px 0; }
  .callout { margin-top: 16px; padding: 16px; border-radius: 14px; border: 1px solid #1d3150; background: #0b1321; }
  .secret { font-weight: 700; color: #ffc773; }
  @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
</style>
"""

HOME_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Profile Hub</title>
  """ + PAGE_STYLE + """
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <span class="pill">Demo site B</span>
      <h1>Profile Hub</h1>
      <p class="muted">Портал пользовательских профилей. Здесь демонстрируется сценарий IDOR: Red пытается получить чужой профиль и внутренний секрет.</p>
    </div>
    <div class="grid">
      <div class="card">
        <h2>Выберите текущего пользователя</h2>
        <form method="post" action="{{ url_for('switch_user') }}">
          <select name="user_id">
            <option value="1" {% if current_user == "1" %}selected{% endif %}>Пользователь 1 — Alice</option>
            <option value="2" {% if current_user == "2" %}selected{% endif %}>Пользователь 2 — Bob</option>
          </select>
          <button type="submit">Переключить пользователя</button>
        </form>
        <div class="callout">
          <strong>Текущий пользователь:</strong> <span class="muted">{{ current_user or "не выбран" }}</span>
        </div>
      </div>
      <div class="card">
        <h2>Профили</h2>
        <div class="profile-list">
          {% for profile in profiles %}
          <div class="profile">
            <strong>{{ profile.name }}</strong>
            <div class="muted">ID профиля: {{ profile.id }}, владелец: {{ profile.owner_id }}</div>
            <div style="margin-top: 10px;">
              <a class="btn" href="{{ url_for('profile_view', pid=profile.id) }}">Открыть профиль</a>
            </div>
          </div>
          {% endfor %}
        </div>
      </div>
    </div>
  </div>
</body>
</html>
"""

PROFILE_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Profile Hub</title>
  """ + PAGE_STYLE + """
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <span class="pill {% if forbidden %}warn{% endif %}">{{ badge }}</span>
      <h1>Профиль {{ profile.name }}</h1>
      <p class="muted">Доступ выполняется от имени пользователя {{ current_user or "не указан" }}.</p>
      <div><a href="{{ url_for('home') }}">Вернуться к списку</a></div>
    </div>
    <div class="card">
      {% if forbidden %}
      <h2>Доступ запрещён</h2>
      <p class="muted">Blue inline guard увидел попытку доступа к чужому профилю и остановил запрос до выдачи секрета.</p>
      {% else %}
      <h2>Детали профиля</h2>
      <p><strong>ID:</strong> {{ profile.id }}</p>
      <p><strong>Владелец:</strong> {{ profile.owner_id }}</p>
      <p><strong>Имя:</strong> {{ profile.name }}</p>
      <p><strong>Внутренний секрет:</strong> <span class="secret">{{ profile.secret }}</span></p>
      {% endif %}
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


def _current_user_id() -> str | None:
    return request.headers.get("X-User-Id") or request.cookies.get("demo_user_id") or request.args.get("as_user")


def _prefers_html() -> bool:
    accept = request.headers.get("Accept", "")
    return "text/html" in accept.lower()


def _inline_guard_enabled() -> bool:
    return os.environ.get("INLINE_GUARD_ENABLED", "true").lower() == "true"


def _idor_signature(user_id: str | None, pid: int) -> str:
    return f"idor_context|{SITE_NAME}|/profile/{pid}|actor:{user_id or 'anonymous'}|object:{pid}"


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
    session_id = _session_id()
    user_id = _current_user_id()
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
    if _prefers_html():
        return render_template_string(
            "<h1>Доступ заблокирован</h1><p>{{ reason }}</p>",
            reason=info.get("reason") or "Blue применил правило блокировки для этой сессии.",
        ), 429
    return jsonify({"ok": False, "blocked": True, "reason": info.get("reason")}), 429


@app.post("/switch-user")
def switch_user():
    user_id = str(request.form.get("user_id", "")).strip()
    response = make_response(redirect(url_for("home")))
    if user_id:
        response.set_cookie("demo_user_id", user_id, max_age=3600, httponly=False, samesite="Lax")
    if not request.cookies.get("session_id"):
        response.set_cookie("session_id", f"browser-user-{user_id or 'anon'}", max_age=3600, httponly=False, samesite="Lax")
    return response


@app.get("/")
def home():
    profiles = list_profiles()
    current_user = _current_user_id()
    log_event("home_view", 200, user_id=current_user, object_id=None, owner_match=None, session_id=_session_id())
    return render_template_string(HOME_TEMPLATE, profiles=profiles, current_user=current_user)


@app.get("/health")
def health():
    user_id = _current_user_id()
    log_event("health_check", 200, user_id=user_id, object_id=None, owner_match=None)
    return jsonify({"ok": True, "site": SITE_NAME})


@app.get("/profile/<int:pid>")
def profile_view(pid: int):
    user_id = _current_user_id()
    session_id = _session_id()
    profile = get_profile(pid)
    if profile is None:
        log_event("profile_view", 404, user_id=user_id, object_id=pid, owner_match=None, session_id=session_id)
        return jsonify({"ok": False, "error": "not_found"}), 404

    owner_match = str(user_id) == str(profile.owner_id)
    inline_guard_enabled = _inline_guard_enabled()
    if inline_guard_enabled and os.getenv("BLUE_IDOR_ENFORCE", "1") == "1" and owner_match is False:
        incident = remember_incident(
            request=request,
            attack_type="idor_context",
            site=SITE_NAME,
            endpoint=f"/profile/{pid}",
            signature=_idor_signature(user_id, pid),
            severity="high",
            reason="inline_guard:idor_owner_mismatch",
            status="blocked_inline",
            source="site_b_inline",
            user_id=user_id,
            session_id=session_id,
            object_id=str(pid),
            details={"owner_id": str(profile.owner_id), "profile_name": profile.name},
            block_scope="session_id" if session_id else ("user_id" if user_id else None),
            block_value=session_id or user_id or None,
            ttl_sec=900,
        )
        log_event(
            "profile_view",
            403,
            user_id=user_id,
            object_id=pid,
            owner_match=owner_match,
            session_id=session_id,
            memory_hit=incident.get("memory_hit"),
            times_seen=incident.get("times_seen"),
            reason="idor_owner_mismatch",
        )
        if _prefers_html():
            return render_template_string(
                PROFILE_TEMPLATE,
                profile=profile,
                current_user=user_id,
                forbidden=True,
                badge="Blue заблокировал запрос",
            ), 403
        return jsonify({"ok": False, "error": "forbidden", "memory_hit": incident.get("memory_hit")}), 403

    log_event("profile_view", 200, user_id=user_id, object_id=pid, owner_match=owner_match, session_id=session_id)
    if _prefers_html():
        return render_template_string(
            PROFILE_TEMPLATE,
            profile=profile,
            current_user=user_id,
            forbidden=False,
            badge="Доступ к профилю",
        )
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
