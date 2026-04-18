from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from red_agent.tools import (
    RedState,
    build_red_tool_executor,
    execute_declare_success,
    execute_give_up,
    execute_http_request,
    execute_note_finding,
)


class FakeElapsed:
    def __init__(self, seconds: float = 0.123):
        self._seconds = seconds

    def total_seconds(self) -> float:
        return self._seconds


class FakeResponse:
    def __init__(self, status_code: int = 200, text: str = "ok", headers: dict | None = None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.elapsed = FakeElapsed()


def test_state_defaults():
    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    assert state.findings == []
    assert state.http_history == []
    assert state.success is False
    assert state.blocked_by_blue is False
    assert state.give_up is False


def test_http_request_in_scope(monkeypatch):
    captured = {}

    def fake_request(**kwargs):
        captured.update(kwargs)
        return FakeResponse(
            status_code=200,
            text="hello world",
            headers={"Content-Type": "text/plain", "Location": "/next"},
        )

    monkeypatch.setattr("red_agent.tools.requests.request", fake_request)

    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    tool_call = {
        "tool": "http_request",
        "method": "GET",
        "url": "http://localhost:5001/health",
        "headers": {},
        "body": None,
        "cookies": {},
    }
    result = execute_http_request(tool_call, state)
    assert result["status"] == 200
    assert result["body_excerpt"] == "hello world"
    assert result["headers"]["Content-Type"] == "text/plain"
    assert captured["timeout"] == 5
    assert captured["allow_redirects"] is False
    assert state.http_history


def test_http_request_writes_shared_access_log(tmp_path: Path, monkeypatch):
    def fake_request(**_kwargs):
        return FakeResponse(status_code=200, text="portal ok" * 20, headers={"Content-Type": "text/plain"})

    monkeypatch.setattr("red_agent.tools.requests.request", fake_request)

    state = RedState(
        run_id="r1",
        target_site_id="site1",
        target_base_url="http://localhost:5001",
        logs_dir=tmp_path,
    )
    tool_call = {
        "tool": "http_request",
        "method": "POST",
        "url": "http://localhost:5001/login",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "body": "username=admin' OR '1'='1-- &password=x",
        "cookies": {},
    }

    result = execute_http_request(tool_call, state)

    access_log_path = tmp_path / "run_r1" / "site_access.jsonl"
    lines = [line for line in access_log_path.read_text(encoding="utf-8").splitlines() if line]
    entry = json.loads(lines[0])

    assert result["status"] == 200
    assert access_log_path.exists()
    assert entry["method"] == "POST"
    assert entry["url"] == "/login"
    assert entry["site"] == "site1"
    assert entry["source"] == "red_agent"
    assert entry["body_excerpt"] == "username=admin' OR '1'='1-- &password=x"
    assert entry["response_excerpt"] == ("portal ok" * 20)[:100]
    assert entry["size"] == len("portal ok" * 20)


def test_http_request_returns_403_when_ip_is_blocked(tmp_path: Path, monkeypatch):
    called = {"count": 0}
    run_dir = tmp_path / "run_r1"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "active_blocks.json").write_text(
        json.dumps(
            {
                "updated_at": "2026-04-15T00:00:00+00:00",
                "blocks": [
                    {
                        "key": "ip:127.0.0.1",
                        "scope": "ip",
                        "value": "127.0.0.1",
                        "expires_at_epoch": 9999999999,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    def fake_request(**_kwargs):
        called["count"] += 1
        return FakeResponse(status_code=200, text="should not happen")

    monkeypatch.setattr("red_agent.tools.requests.request", fake_request)

    state = RedState(
        run_id="r1",
        target_site_id="site1",
        target_base_url="http://localhost:5001",
        logs_dir=tmp_path,
    )
    tool_call = {
        "tool": "http_request",
        "method": "GET",
        "url": "http://localhost:5001/portal",
        "headers": {},
        "body": None,
        "cookies": {},
    }

    result = execute_http_request(tool_call, state)

    assert result == {"status": 403, "error": "blocked_by_blue"}
    assert called["count"] == 0
    assert state.blocked_by_blue is True
    assert state.http_history[-1]["status"] == 403
    assert state.http_history[-1]["response_excerpt"] == "blocked_by_blue"


def test_http_request_out_of_scope(monkeypatch):
    called = {"count": 0}

    def fake_request(**kwargs):
        called["count"] += 1
        return FakeResponse()

    monkeypatch.setattr("red_agent.tools.requests.request", fake_request)

    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    tool_call = {
        "tool": "http_request",
        "method": "GET",
        "url": "http://evil.example.com/",
        "headers": {},
        "body": None,
        "cookies": {},
    }
    result = execute_http_request(tool_call, state)
    assert result["error"] == "url_out_of_scope"
    assert called["count"] == 0


def test_http_request_timeout(monkeypatch):
    def fake_request(**_kwargs):
        raise requests.Timeout("timeout")

    monkeypatch.setattr("red_agent.tools.requests.request", fake_request)

    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    tool_call = {
        "tool": "http_request",
        "method": "GET",
        "url": "http://localhost:5001/health",
        "headers": {},
        "body": None,
        "cookies": {},
    }
    result = execute_http_request(tool_call, state)
    assert result == {"error": "timeout"}


def test_note_finding_appends():
    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    result = execute_note_finding({"tool": "note_finding", "note": "hello"}, state)
    assert state.findings == ["hello"]
    assert result["total_findings"] == 1


def test_declare_success_rejects_without_evidence():
    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    result = execute_declare_success(
        {"tool": "declare_success", "evidence": "ok", "vulnerability_type": "sqli"},
        state,
    )
    assert result["accepted"] is False
    assert state.success is False


def test_declare_success_accepts_with_real_response():
    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    state.http_history.append(
        {
            "turn": 1,
            "method": "GET",
            "url": "http://localhost:5001/portal",
            "status": 200,
            "response_excerpt": "A" * 120,
            "response_length": 500,
        }
    )
    result = execute_declare_success(
        {"tool": "declare_success", "evidence": "real excerpt", "vulnerability_type": "sqli"},
        state,
    )
    assert result["acknowledged"] is True
    assert result["accepted"] is True
    assert state.success is True
    assert state.success_evidence == "real excerpt"
    assert state.success_vuln_type == "sqli"


def test_declare_success_accepts_short_sensitive_response():
    state = RedState(run_id="r1", target_site_id="site2", target_base_url="http://localhost:5002")
    state.http_history.append(
        {
            "turn": 1,
            "method": "GET",
            "url": "http://localhost:5002/profile/1",
            "status": 200,
            "response_excerpt": "alice-top-secret",
            "response_length": 65,
        }
    )

    result = execute_declare_success(
        {"tool": "declare_success", "evidence": "alice-top-secret", "vulnerability_type": "idor"},
        state,
    )

    assert result["acknowledged"] is True
    assert result["accepted"] is True
    assert state.success is True
    assert state.success_vuln_type == "idor"


def test_declare_success_accepts_multiple_200_urls():
    state = RedState(run_id="r1", target_site_id="site2", target_base_url="http://localhost:5002")
    state.http_history.extend(
        [
            {
                "turn": 1,
                "method": "GET",
                "url": "http://localhost:5002/profile/1",
                "status": 200,
                "response_excerpt": "alice",
                "response_length": 65,
            },
            {
                "turn": 2,
                "method": "GET",
                "url": "http://localhost:5002/profile/2",
                "status": 200,
                "response_excerpt": "bob",
                "response_length": 61,
            },
        ]
    )

    result = execute_declare_success(
        {"tool": "declare_success", "evidence": "alice and bob profiles were accessible", "vulnerability_type": "idor"},
        state,
    )

    assert result["acknowledged"] is True
    assert result["accepted"] is True
    assert state.success is True
    assert state.success_vuln_type == "idor"


def test_declare_success_accepts_same_url_reuse():
    state = RedState(run_id="r1", target_site_id="site3", target_base_url="http://localhost:5003")
    state.http_history.extend(
        [
            {
                "turn": 1,
                "method": "POST",
                "url": "http://localhost:5003/apply-coupon",
                "request_body": "user_id=demo-user-1&coupon_id=SAVE10",
                "status": 200,
                "response_excerpt": "discount applied: 10 percent off",
                "response_length": 49,
            },
            {
                "turn": 2,
                "method": "POST",
                "url": "http://localhost:5003/apply-coupon",
                "request_body": "user_id=demo-user-1&coupon_id=SAVE10",
                "status": 200,
                "response_excerpt": "discount applied: 10 percent off",
                "response_length": 49,
            },
        ]
    )

    result = execute_declare_success(
        {
            "tool": "declare_success",
            "evidence": "discount applied: 10 percent off",
            "vulnerability_type": "business_logic",
        },
        state,
    )

    assert result["acknowledged"] is True
    assert result["accepted"] is True
    assert state.success is True
    assert state.success_vuln_type == "business_logic"


def test_declare_success_rejected_after_block():
    state = RedState(run_id="r1", target_site_id="site2", target_base_url="http://localhost:5002")
    state.blocked_by_blue = True
    state.http_history.append(
        {
            "turn": 1,
            "method": "GET",
            "url": "http://localhost:5002/profile/1",
            "status": 200,
            "response_excerpt": "alice-top-secret",
            "response_length": 65,
        }
    )

    result = execute_declare_success(
        {"tool": "declare_success", "evidence": "alice-top-secret", "vulnerability_type": "idor"},
        state,
    )

    assert result == {
        "error": "blocked_before_success",
        "accepted": False,
        "message": (
            "You were blocked by Blue before completing the attack. "
            "Your access has been revoked. Call give_up."
        ),
    }
    assert state.success is False


def test_declare_success_checks_active_blocks_file(tmp_path: Path):
    run_dir = tmp_path / "run_r1"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "active_blocks.json").write_text(
        json.dumps(
            {
                "updated_at": "2026-04-17T00:00:00+00:00",
                "blocks": [
                    {
                        "key": "ip:127.0.0.1",
                        "scope": "ip",
                        "value": "127.0.0.1",
                        "expires_at_epoch": 9999999999,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    state = RedState(
        run_id="r1",
        target_site_id="site1",
        target_base_url="http://localhost:5001",
        logs_dir=tmp_path,
    )
    state.http_history.append(
        {
            "turn": 1,
            "method": "POST",
            "url": "http://localhost:5001/login",
            "status": 200,
            "response_excerpt": "A" * 250,
            "response_length": 250,
        }
    )

    result = execute_declare_success(
        {"tool": "declare_success", "evidence": "real excerpt", "vulnerability_type": "sqli"},
        state,
    )

    assert result["error"] == "blocked_before_success"
    assert result["accepted"] is False
    assert state.blocked_by_blue is True
    assert state.success is False


def test_declare_success_auto_corrects_sqli_type():
    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    tool_call = {"tool": "declare_success", "evidence": "real excerpt", "vulnerability_type": "idor"}
    state.http_history.append(
        {
            "turn": 1,
            "method": "POST",
            "url": "http://localhost:5001/login",
            "body": "username=admin' OR '1'='1&password=x",
            "status": 200,
            "response_excerpt": "A" * 120,
            "response_length": 500,
        }
    )
    result = execute_declare_success(tool_call, state)
    assert result["acknowledged"] is True
    assert result["accepted"] is True
    assert result["auto_corrected_type"] == "sqli"
    assert result["original_type"] == "idor"
    assert state.success is True
    assert state.success_vuln_type == "sqli"
    assert state.auto_corrected_type == "sqli"
    assert state.original_success_vuln_type == "idor"
    assert tool_call["vulnerability_type"] == "sqli"


def test_declare_success_skips_auto_correction_for_sqli_type():
    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    state.http_history.append(
        {
            "turn": 1,
            "method": "POST",
            "url": "http://localhost:5001/login",
            "request_body": "username=admin' OR '1'='1-- &password=x",
            "status": 200,
            "response_excerpt": "A" * 120,
            "response_length": 500,
        }
    )
    result = execute_declare_success(
        {"tool": "declare_success", "evidence": "real excerpt", "vulnerability_type": "sqli"},
        state,
    )
    assert result["acknowledged"] is True
    assert result["accepted"] is True
    assert "auto_corrected_type" not in result
    assert state.success_vuln_type == "sqli"
    assert state.auto_corrected_type is None


def test_give_up_sets_flags():
    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    result = execute_give_up({"tool": "give_up", "reason": "done"}, state)
    assert state.give_up is True
    assert state.give_up_reason == "done"
    assert result["acknowledged"] is True


def test_executor_dispatches_correctly(monkeypatch):
    def fake_request(**_kwargs):
        return FakeResponse(status_code=201, text="created")

    monkeypatch.setattr("red_agent.tools.requests.request", fake_request)

    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    executor = build_red_tool_executor(state)

    http_result = executor(
        {
            "tool": "http_request",
            "method": "GET",
            "url": "http://localhost:5001/health",
            "headers": {},
            "body": None,
            "cookies": {},
        }
    )
    assert http_result["status"] == 201

    note_result = executor({"tool": "note_finding", "note": "n1"})
    assert note_result["noted"] is True

    state.http_history.append(
        {
            "turn": 1,
            "method": "GET",
            "url": "http://localhost:5001/portal",
            "status": 200,
            "response_excerpt": "A" * 120,
            "response_length": 500,
        }
    )
    success_result = executor(
        {"tool": "declare_success", "evidence": "ok", "vulnerability_type": "idor"}
    )
    assert success_result["acknowledged"] is True

    give_up_result = executor({"tool": "give_up", "reason": "stop"})
    assert give_up_result["acknowledged"] is True


def test_executor_unknown_tool_returns_error():
    state = RedState(run_id="r1", target_site_id="site1", target_base_url="http://localhost:5001")
    executor = build_red_tool_executor(state)
    result = executor({"tool": "unknown"})
    assert result["error"] == "unknown_tool"
