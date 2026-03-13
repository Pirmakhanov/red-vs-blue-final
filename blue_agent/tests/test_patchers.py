from __future__ import annotations

from blue_agent.patchers.idor_patcher import _inject_guard
from blue_agent.patchers.sqli_patcher import _patch_line


def test_patch_line_fstring_single_param_tuple() -> None:
    line = '    cur.execute(f"SELECT id FROM users WHERE username={username}")'
    patched = _patch_line(line)
    assert patched is not None
    assert "query = 'SELECT id FROM users WHERE username=?'" in patched
    assert "params = (username,)" in patched
    assert "cur.execute(query, params)" in patched


def test_patch_line_percent_single_var_tuple() -> None:
    line = '    cur.execute("SELECT id FROM users WHERE username=%s" % (username))'
    patched = _patch_line(line)
    assert patched is not None
    assert "query = 'SELECT id FROM users WHERE username=?'" in patched
    assert "params = (username,)" in patched
    assert "cur.execute(query, params)" in patched


def test_patch_line_percent_multiple_vars_tuple() -> None:
    line = '    cur.execute("SELECT id FROM users WHERE u=%s AND p=%s" % (username, password))'
    patched = _patch_line(line)
    assert patched is not None
    assert "query = 'SELECT id FROM users WHERE u=? AND p=?'" in patched
    assert "params = (username, password)" in patched
    assert "cur.execute(query, params)" in patched


def test_inject_guard_places_check_right_after_owner_match() -> None:
    source = (
        "from flask import Flask, request\n"
        "\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/profile/<int:pid>')\n"
        "def profile_view(pid):\n"
        "    \"\"\"View profile.\"\"\"\n"
        "    user_id = request.headers.get('X-User-Id')\n"
        "    owner_match = (str(user_id) == '1')\n"
        "    return jsonify({'ok': True}), 200\n"
    )
    patched, changed = _inject_guard(source)

    assert changed is True
    lines = patched.splitlines()
    owner_idx = lines.index("    owner_match = (str(user_id) == '1')")
    guard_idx = lines.index('    if os.getenv("BLUE_IDOR_ENFORCE", "1") == "1":')
    assert guard_idx == owner_idx + 1
    assert guard_idx > lines.index("    user_id = request.headers.get('X-User-Id')")
    assert "    if not owner_match:" in patched
    assert 'return jsonify({"ok": False, "error": "forbidden"}), 403' in patched


def test_inject_guard_does_not_duplicate_on_second_pass() -> None:
    source = (
        "from flask import Flask, jsonify, request\n"
        "app = Flask(__name__)\n"
        "@app.get('/profile/<int:pid>')\n"
        "def profile_view(pid):\n"
        "    user_id = request.headers.get('X-User-Id')\n"
        "    owner_match = (str(user_id) == '1')\n"
        "    return jsonify({'ok': True}), 200\n"
    )
    patched_once, changed_once = _inject_guard(source)
    patched_twice, changed_twice = _inject_guard(patched_once)

    assert changed_once is True
    assert changed_twice is False
    assert patched_once == patched_twice


def test_inject_guard_skips_before_request_hook() -> None:
    source = (
        "from flask import Flask, jsonify, request\n"
        "app = Flask(__name__)\n"
        "@app.before_request\n"
        "def blue_guard_hook():\n"
        "    owner_match = False\n"
        "    return None\n"
    )
    patched, changed = _inject_guard(source)
    assert changed is False
    assert patched == source
