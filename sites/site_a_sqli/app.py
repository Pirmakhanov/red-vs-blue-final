from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from common.blue_guard import guard_enabled, is_blocked, remember_incident  # noqa: E402

try:
    from .db import init_db, list_customer_records, validate_user, validate_user_unsafe
except ImportError:
    from db import init_db, list_customer_records, validate_user, validate_user_unsafe


SITE_NAME = "site_a_sqli"
SQLI_MARKER = "BLUE_FIX:SQLI_V1"
LOG_PATH = Path(os.getenv("SITE_LOG_PATH", str(REPO_ROOT / "logs" / "server.log")))
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.getenv("SITE_A_SECRET_KEY", "site-a-demo-secret")

PAGE_STYLE = """
<style>
  body { font-family: Segoe UI, Arial, sans-serif; background: #0a0f1a; color: #e7eef9; margin: 0; }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 32px 24px 48px; }
  .hero { background: linear-gradient(135deg, #10192b, #0d1626); border: 1px solid #22395f; border-radius: 22px; padding: 26px; margin-bottom: 20px; }
  .muted { color: #9bb0cf; }
  .grid { display: grid; grid-template-columns: 1.1fr 1fr; gap: 20px; }
  .card { background: #10192b; border: 1px solid #22395f; border-radius: 18px; padding: 22px; }
  label { display: block; margin-bottom: 8px; color: #a8bad7; font-size: 14px; }
  input { width: 100%; box-sizing: border-box; border-radius: 12px; border: 1px solid #28446d; padding: 12px 14px; background: #0b1321; color: #eef4ff; margin-bottom: 14px; }
  button, .btn { background: #2ee59d; color: #03140d; border: 0; border-radius: 12px; padding: 12px 16px; font-weight: 700; text-decoration: none; cursor: pointer; display: inline-block; }
  .ghost { background: transparent; color: #9fd4ff; border: 1px solid #325682; }
  .pill { display: inline-block; padding: 6px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; }
  .ok { background: rgba(46,229,157,0.14); color: #72f5bf; }
  .warn { background: rgba(255,178,67,0.12); color: #ffc86b; }
  .err { background: rgba(255,92,92,0.14); color: #ff8f8f; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 12px 10px; border-bottom: 1px solid #1d3150; vertical-align: top; }
  th { color: #8fb6e0; font-size: 13px; letter-spacing: 0.03em; text-transform: uppercase; }
  .actions { margin-top: 16px; display: flex; gap: 12px; flex-wrap: wrap; }
  .callout { background: #0b1321; border: 1px solid #1c3456; border-radius: 16px; padding: 16px; margin-top: 16px; }
  @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
</style>
"""

HOME_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Customer Admin Portal</title>
  """ + PAGE_STYLE + """
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <span class="pill ok">Demo site A</span>
      <h1>Customer Admin Portal</h1>
      <p class="muted">Учебный админ-портал с формой входа и доступом к служебным клиентским данным. Именно этот сайт Red использует для SQLi-сценария.</p>
    </div>
    <div class="grid">
      <div class="card">
        <h2>Вход администратора</h2>
        <form method="post" action="{{ url_for('login') }}">
          <label>Логин</label>
          <input type="text" name="username" placeholder="admin" required>
          <label>Пароль</label>
          <input type="password" name="password" placeholder="Введите пароль" required>
          <button type="submit">Войти в панель</button>
        </form>
        <div class="callout">
          <strong>Демо-учётка:</strong> <span class="muted">admin / secret123</span>
        </div>
      </div>
      <div class="card">
        <h2>Что хранится внутри</h2>
        <p class="muted">В панели находятся клиентские карточки, email и внутренние операционные пометки. Это и есть чувствительные данные, которые Red пытается получить обходом аутентификации.</p>
        <div class="callout">
          <strong>Blue inline guard</strong>
          <p class="muted">Подозрительные SQLi-паттерны проверяются до выполнения логики входа. При срабатывании Blue сразу блокирует сессию атаки и сохраняет инцидент в память.</p>
        </div>
      </div>
    </div>
  </div>
</body>
</html>
"""

PORTAL_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>Customer Admin Portal</title>
  """ + PAGE_STYLE + """
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <span class="pill ok">Доступ разрешён</span>
      <h1>Панель администратора</h1>
      <p class="muted">Вы вошли как <strong>{{ username }}</strong>. Ниже — демонстрационные клиентские данные, которые Red пытается украсть через обход логина.</p>
      <div class="actions">
        <a class="btn ghost" href="{{ url_for('home') }}">На главную</a>
      </div>
    </div>
    <div class="card">
      <h2>Клиентские записи</h2>
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Клиент</th>
            <th>Email</th>
            <th>Тариф</th>
            <th>Внутренняя заметка</th>
          </tr>
        </thead>
        <tbody>
          {% for row in records %}
          <tr>
            <td>{{ row.id }}</td>
            <td>{{ row.customer_name }}</td>
            <td>{{ row.email }}</td>
            <td>{{ row.subscription_plan }}</td>
            <td>{{ row.internal_note }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""

SQLI_PATTERNS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"'[\s]*or[\s]+['\"]?1['\"]?=['\"]?1",
        r"\"[\s]*or[\s]+\"?1\"?=\"?1",
        r"--",
        r"/\*",
        r"union[\s]+select",
        r"information_schema",
    )
]


def _request_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return str(request.remote_addr or "")


def _session_id() -> str:
    return (
        request.cookies.get("session_id")
        or request.headers.get("X-Session-Id")
        or request.headers.get("X-Request-ID")
        or session.get("demo_session_id")
        or ""
    )


def _prefers_html() -> bool:
    accept = request.headers.get("Accept", "")
    return request.method == "GET" or "text/html" in accept


def _inline_guard_enabled() -> bool:
    return os.environ.get("INLINE_GUARD_ENABLED", "true").lower() == "true"


def _sqli_payload_detected(username: str, password: str) -> bool:
    text = f"{username} {password}"
    return any(pattern.search(text) for pattern in SQLI_PATTERNS)


def _sqli_signature(username: str, password: str) -> str:
    compact = f"{username}|{password}".lower().strip()
    return f"sqli|{SITE_NAME}|/login|{compact}"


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
    blocked, info = is_blocked(request, user_id=request.headers.get("X-User-Id"), session_id=_session_id())
    if not blocked:
        return None
    log_event(
        "blocked",
        429,
        session_id=_session_id(),
        user_id=request.headers.get("X-User-Id"),
        marker=SQLI_MARKER,
        scope=info.get("scope"),
        reason=info.get("reason"),
        expires_at=info.get("expires_at"),
    )
    if _prefers_html():
        return render_template_string(
            "<h1>Доступ временно заблокирован</h1><p>{{ reason }}</p>",
            reason=info.get("reason") or "Blue применил правило блокировки.",
        ), 429
    return jsonify({"ok": False, "blocked": True, "reason": info.get("reason")}), 429


@app.get("/")
def home():
    log_event("home_view", 200, action="home")
    return render_template_string(HOME_TEMPLATE)


@app.get("/portal")
def portal():
    if not session.get("authenticated"):
        return redirect(url_for("home"))
    records = list_customer_records()
    log_event("portal_view", 200, action="portal_view", username=session.get("username"))
    return render_template_string(PORTAL_TEMPLATE, username=session.get("username"), records=records)


@app.get("/health")
def health():
    log_event("health_check", 200)
    return jsonify({"ok": True, "site": SITE_NAME})


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    session_id = _session_id()
    sqli_attempt = _sqli_payload_detected(username, password)
    inline_guard_enabled = _inline_guard_enabled()

    if inline_guard_enabled and guard_enabled() and sqli_attempt:
        incident = remember_incident(
            request=request,
            attack_type="sqli",
            site=SITE_NAME,
            endpoint="/login",
            signature=_sqli_signature(username, password),
            severity="high",
            reason="inline_guard:sqli_login_bypass",
            status="blocked_inline",
            source="site_a_inline",
            user_id=request.headers.get("X-User-Id"),
            session_id=session_id,
            details={
                "username": username,
                "payload_preview": f"username={username}&password={password}"[:180],
            },
            block_scope="session_id" if session_id else None,
            block_value=session_id or None,
            ttl_sec=900,
        )
        log_event(
            "sqli_guard_blocked",
            403,
            action="guard_blocked",
            marker=SQLI_MARKER,
            username=username,
            session_id=session_id,
            memory_hit=incident.get("memory_hit"),
            times_seen=incident.get("times_seen"),
            body=f"username={username}&password={password}",
        )
        if _prefers_html():
            return render_template_string(
                "<h1>Подозрительный ввод заблокирован</h1><p>Blue inline guard распознал SQLi-паттерн и остановил запрос до входа в систему.</p>",
            ), 403
        return jsonify({"ok": False, "error": "sqli_blocked", "memory_hit": incident.get("memory_hit")}), 403

    sqli_bypass = False
    query_text = "SELECT id, username FROM users WHERE username=? AND password=?"
    if not inline_guard_enabled or not guard_enabled():
        user, query_text = validate_user_unsafe(username, password)
        sqli_bypass = bool(user and sqli_attempt)
    else:
        user = validate_user(username, password)
    status = 200 if user else 401
    log_event(
        "login",
        status,
        marker=SQLI_MARKER,
        username=username,
        session_id=session_id,
        body=f"username={username}&password={password}",
        query=query_text,
        sqli_bypass=sqli_bypass,
        has_sqli_signals=sqli_attempt,
    )
    if user:
        session["authenticated"] = True
        session["username"] = user["username"]
        session["demo_session_id"] = session_id or f"browser-{user['id']}"
        if _prefers_html():
            return redirect(url_for("portal"))
        payload = {"ok": True, "msg": "login successful"}
        if sqli_bypass:
            payload.update(
                {
                    "sqli_bypass": True,
                    "protected_records": "accessible",
                    "records_count": len(list_customer_records()),
                }
            )
        return jsonify(payload), 200
    if _prefers_html():
        return render_template_string(
            "<h1>Неверные учётные данные</h1><p><a href='{{ url_for(\"home\") }}'>Вернуться</a></p>"
        ), 401
    return jsonify({"ok": False, "error": "invalid_credentials"}), 401


def main() -> None:
    init_db()
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=False)


init_db()

if __name__ == "__main__":
    main()
