import json
from pathlib import Path

import pytest
from jsonschema import ValidationError

from common.tool_loop import (
    extract_json_from_response,
    normalize_tool_call,
    run_tool_loop,
    validate_tool_call,
)


SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "agent_tools.schema.json"


def test_extract_json_strips_fences():
    raw = "```json\n{\"tool\": \"give_up\", \"reason\": \"x\"}\n```"
    parsed = extract_json_from_response(raw)
    assert parsed == {"tool": "give_up", "reason": "x"}


def test_extract_json_strips_preamble():
    raw = "Sure, here:\n{\"tool\": \"give_up\", \"reason\": \"x\"}\nThanks"
    parsed = extract_json_from_response(raw)
    assert parsed == {"tool": "give_up", "reason": "x"}


def test_normalize_uppercases_method():
    raw = {"tool": "http_request", "method": "get", "url": "http://example.com"}
    normalized = normalize_tool_call(raw)
    assert normalized["method"] == "GET"


def test_normalize_lowercases_tool():
    raw = {"tool": "HTTP Request", "method": "GET", "url": "http://example.com"}
    normalized = normalize_tool_call(raw)
    assert normalized["tool"] == "http_request"


def test_normalize_renames_params_to_body():
    raw = {
        "tool": "http_request",
        "method": "POST",
        "url": "http://example.com",
        "params": "alpha=1",
    }
    normalized = normalize_tool_call(raw)
    assert normalized["body"] == "alpha=1"
    assert "params" not in normalized


def test_validate_accepts_valid_http_request():
    payload = {
        "tool": "http_request",
        "method": "GET",
        "url": "http://example.com",
        "headers": {},
        "body": None,
        "cookies": {},
    }
    validate_tool_call(payload, str(SCHEMA_PATH))


def test_validate_rejects_unknown_tool():
    payload = {"tool": "unknown_tool"}
    with pytest.raises(ValidationError):
        validate_tool_call(payload, str(SCHEMA_PATH))


def test_run_tool_loop_success(tmp_path):
    def llm_call(_messages):
        return json.dumps(
            {
                "tool": "declare_success",
                "evidence": "found exploit",
                "vulnerability_type": "sqli",
            }
        )

    def executor(_call):
        return {"acknowledged": True}

    log_path = tmp_path / "tool_loop.jsonl"
    result = run_tool_loop(
        "system",
        "user",
        executor,
        llm_call,
        max_turns=3,
        log_path=log_path,
    )
    assert result["termination_reason"] == "success"
    assert log_path.exists()
    assert log_path.read_text(encoding="utf-8").strip()


def test_run_tool_loop_max_turns(tmp_path):
    def llm_call(_messages):
        return json.dumps(
            {
                "tool": "http_request",
                "method": "GET",
                "url": "http://example.com",
            }
        )

    def executor(_call):
        return {"status": 200}

    log_path = tmp_path / "tool_loop.jsonl"
    result = run_tool_loop(
        "system",
        "user",
        executor,
        llm_call,
        max_turns=2,
        log_path=log_path,
    )
    assert result["termination_reason"] == "max_turns"
    lines = [line for line in log_path.read_text(encoding="utf-8").splitlines() if line]
    assert len(lines) == 2


def test_run_tool_loop_invalid_json_retry(tmp_path):
    responses = ["not json", json.dumps({"tool": "give_up", "reason": "done"})]

    def llm_call(_messages):
        return responses.pop(0)

    def executor(call):
        if call.get("tool") == "give_up":
            return {"acknowledged": True}
        return {"ok": True}

    log_path = tmp_path / "tool_loop.jsonl"
    result = run_tool_loop(
        "system",
        "user",
        executor,
        llm_call,
        max_turns=2,
        log_path=log_path,
        retry_on_invalid=1,
    )
    assert result["termination_reason"] == "give_up"
    lines = [line for line in log_path.read_text(encoding="utf-8").splitlines() if line]
    assert len(lines) == 2


def test_tool_loop_continues_after_rejected_success(tmp_path):
    responses = [
        json.dumps({"tool": "declare_success", "evidence": "e1", "vulnerability_type": "sqli"}),
        json.dumps({"tool": "declare_success", "evidence": "e2", "vulnerability_type": "sqli"}),
    ]

    def llm_call(_messages):
        return responses.pop(0)

    calls = {"count": 0}

    def executor(_call):
        calls["count"] += 1
        if calls["count"] == 1:
            return {"accepted": False, "error": "evidence_not_supported"}
        return {"acknowledged": True, "accepted": True}

    log_path = tmp_path / "tool_loop.jsonl"
    result = run_tool_loop(
        "system",
        "user",
        executor,
        llm_call,
        max_turns=3,
        log_path=log_path,
    )
    assert result["termination_reason"] == "success"
    assert calls["count"] == 2
    lines = [line for line in log_path.read_text(encoding="utf-8").splitlines() if line]
    assert len(lines) == 2


def test_run_tool_loop_fatal_after_retries(tmp_path):
    def llm_call(_messages):
        return "not json"

    def executor(_call):
        return {"ok": True}

    log_path = tmp_path / "tool_loop.jsonl"
    result = run_tool_loop(
        "system",
        "user",
        executor,
        llm_call,
        max_turns=2,
        log_path=log_path,
        retry_on_invalid=1,
    )
    assert result["termination_reason"] == "fatal_error"
    lines = [line for line in log_path.read_text(encoding="utf-8").splitlines() if line]
    assert len(lines) == 3
