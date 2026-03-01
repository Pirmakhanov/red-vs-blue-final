import json

import pytest

from app.db_init import init_db
from app.main import create_app
from blue_agent.log_scanner import scan_log


def read_jsonl(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def build_app_client(tmp_path, monkeypatch, *, enforce_order_owner_check: bool = True):
    db_path = tmp_path / "users.db"
    server_log = tmp_path / "server.jsonl"
    blue_log = tmp_path / "blue.jsonl"

    monkeypatch.setenv("DB_PATH", str(db_path))
    monkeypatch.setenv("SERVER_LOG", str(server_log))
    monkeypatch.setenv("BLUE_LOG", str(blue_log))
    monkeypatch.setenv("ENFORCE_ORDER_OWNER_CHECK", "1" if enforce_order_owner_check else "0")

    init_db(db_path)

    app = create_app()
    app.config["TESTING"] = True
    return app.test_client(), server_log, blue_log


@pytest.fixture
def app_client(tmp_path, monkeypatch):
    return build_app_client(tmp_path, monkeypatch)


def test_sql_injection_blocked_and_detected(app_client):
    client, server_log, blue_log = app_client

    response = client.post(
        "/login",
        data={"username": "admin", "password": "' OR '1'='1"},
        headers={"X-Request-ID": "test-sqli-1"},
    )

    assert response.status_code == 401

    findings = scan_log(server_log, blue_log)
    assert len(findings) == 1
    assert findings[0]["schema_version"] == "1.0.0"
    assert findings[0]["request_id"] == "test-sqli-1"
    assert findings[0]["result"] == "SUSPECTED_SQLI"
    assert findings[0]["attack_type"] == "SQLI_LOGIN_BYPASS_ATTEMPT"
    assert findings[0]["signals"]["password"]
    assert findings[0]["evidence"]["request_id"] == "test-sqli-1"
    assert findings[0]["evidence"]["source_event"]["event"] == "AUTH_LOGIN_ATTEMPT"


def test_valid_login_works_without_false_positive(app_client):
    client, server_log, blue_log = app_client

    response = client.post(
        "/login",
        data={"username": "admin", "password": "secret123"},
        headers={"X-Request-ID": "test-valid-1"},
    )

    assert response.status_code == 200

    findings = scan_log(server_log, blue_log)
    assert findings == []

    raw_log = server_log.read_text(encoding="utf-8")
    assert "secret123" not in raw_log
    assert "SELECT id FROM users" not in raw_log

    blue_events = read_jsonl(blue_log)
    assert any(event.get("event") == "BLUE_SCAN_SUMMARY" for event in blue_events)
    assert any(event.get("schema_version") == "1.0.0" for event in blue_events)


def test_health_endpoint(app_client):
    client, _server_log, _blue_log = app_client

    response = client.get("/health")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["service"] == "site1"
    assert payload["status"] == "ok"
    assert payload["version"] == "1.0.0"


def test_owner_can_read_own_order(app_client):
    client, _server_log, _blue_log = app_client

    response = client.get(
        "/orders/101",
        query_string={"user_id": 1},
        headers={"X-Request-ID": "test-order-owner-1"},
    )

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["id"] == 101
    assert payload["owner_user_id"] == 1


def test_idor_attempt_blocked_by_default_and_detected(app_client):
    client, server_log, blue_log = app_client

    response = client.get(
        "/orders/202",
        query_string={"user_id": 1},
        headers={"X-Request-ID": "test-idor-blocked-1"},
    )

    assert response.status_code == 403

    findings = scan_log(server_log, blue_log)
    idor_findings = [finding for finding in findings if finding["attack_type"] == "IDOR_ORDER_ACCESS"]

    assert len(idor_findings) == 1
    assert idor_findings[0]["event"] == "BLUE_IDOR_FINDING"
    assert idor_findings[0]["result"] == "IDOR_ATTEMPT_BLOCKED"
    assert idor_findings[0]["evidence"]["source_event"]["owner_check_enabled"] is True


def test_idor_vulnerable_mode_allows_foreign_read_and_is_detected(tmp_path, monkeypatch):
    client, server_log, blue_log = build_app_client(
        tmp_path,
        monkeypatch,
        enforce_order_owner_check=False,
    )

    response = client.get(
        "/orders/202",
        query_string={"user_id": 1},
        headers={"X-Request-ID": "test-idor-open-1"},
    )

    assert response.status_code == 200

    findings = scan_log(server_log, blue_log)
    idor_findings = [finding for finding in findings if finding["attack_type"] == "IDOR_ORDER_ACCESS"]

    assert len(idor_findings) == 1
    assert idor_findings[0]["event"] == "BLUE_IDOR_FINDING"
    assert idor_findings[0]["result"] == "IDOR_CONFIRMED"
    assert idor_findings[0]["severity"] == "high"
    assert idor_findings[0]["evidence"]["source_event"]["owner_check_enabled"] is False
