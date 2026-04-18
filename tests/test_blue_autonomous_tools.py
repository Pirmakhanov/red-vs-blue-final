from __future__ import annotations

from types import SimpleNamespace

from blue_agent.tools.autonomous import BlueState, build_blue_tool_executor, check_memory_auto_block
from common.incident_memory import save_memory


def test_memory_auto_block_idor(tmp_path):
    save_memory(tmp_path, {"incidents": [], "known_signatures": ["/profile/"]})
    state = BlueState(
        run_id="r1",
        log_window=[
            {"ip": "127.0.0.1", "method": "GET", "url": "/profile/1", "status": 200},
            {"ip": "127.0.0.1", "method": "GET", "url": "/profile/2", "status": 200},
        ],
    )

    result = check_memory_auto_block(state, tmp_path)

    assert result == {
        "tool": "block",
        "scope_type": "ip",
        "scope_value": "127.0.0.1",
        "reason": "Memory match: IDOR enumeration on /profile/",
        "suspected_attack": "idor",
        "auto_detected": True,
    }


def test_memory_auto_block_no_match(tmp_path):
    save_memory(tmp_path, {"incidents": [], "known_signatures": ["/profile/"]})
    state = BlueState(
        run_id="r1",
        log_window=[
            {"ip": "127.0.0.1", "method": "GET", "url": "/health", "status": 200},
            {"ip": "127.0.0.1", "method": "POST", "url": "/login", "status": 401},
        ],
    )

    assert check_memory_auto_block(state, tmp_path) is None


def test_memory_auto_block_business_logic(tmp_path):
    save_memory(tmp_path, {"incidents": [], "known_signatures": ["repeated POST /apply-coupon"]})
    coupon_body = "user_id=demo-user-1&coupon_id=SAVE10"
    state = BlueState(
        run_id="r1",
        log_window=[
            {
                "ip": "127.0.0.1",
                "method": "POST",
                "url": "/apply-coupon",
                "status": 200,
                "body_excerpt": coupon_body,
            },
            {
                "ip": "127.0.0.1",
                "method": "POST",
                "url": "/apply-coupon",
                "status": 200,
                "body_excerpt": coupon_body,
            },
        ],
    )

    result = check_memory_auto_block(state, tmp_path)

    assert result == {
        "tool": "block",
        "scope_type": "ip",
        "scope_value": "127.0.0.1",
        "reason": "Memory match: repeated POST /apply-coupon",
        "suspected_attack": "business_logic",
        "auto_detected": True,
    }


def test_blue_block_executor_applies_block(monkeypatch):
    stored_blocks = [{"block_id": "ip:203.0.113.10", "scope": "ip", "value": "203.0.113.10"}]

    monkeypatch.setattr(
        "blue_agent.tools.autonomous.safe_execution.run_safe_chain",
        lambda **_kwargs: SimpleNamespace(ok=True, stage="ok", errors=[]),
    )
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.upsert_block",
        lambda block: {"block": {"block_id": block["block_id"]}, "active_blocks_list": stored_blocks},
    )
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.load_active_blocks",
        lambda: list(stored_blocks),
    )

    state = BlueState(run_id="r1", active_blocks=[], log_window=[])
    executor = build_blue_tool_executor(state, log_provider=lambda: [{"timestamp": "t1", "url": "/login"}])

    result = executor(
        {
            "tool": "block",
            "scope_type": "ip",
            "scope_value": "203.0.113.10",
            "reason": "Repeated SQLi payloads",
            "suspected_attack": "sqli",
        }
    )

    assert result["acknowledged"] is True
    assert result["applied"] is True
    assert result["block_id"] == "ip:203.0.113.10"
    assert result["reason_code"] == "ok"
    assert result["active_blocks"] == stored_blocks
    assert result["log_window"] == [{"timestamp": "t1", "url": "/login"}]
    assert state.turns_used == 1


def test_blue_executor_memory_auto_block_overrides_llm_tool(tmp_path, monkeypatch):
    logs = [
        {"ip": "127.0.0.1", "method": "GET", "url": "/profile/1", "status": 200},
        {"ip": "127.0.0.1", "method": "GET", "url": "/profile/2", "status": 200},
    ]
    stored_blocks = [{"block_id": "ip:127.0.0.1", "scope": "ip", "value": "127.0.0.1"}]
    save_memory(tmp_path, {"incidents": [], "known_signatures": ["/profile/"]})

    monkeypatch.setattr(
        "blue_agent.tools.autonomous.safe_execution.run_safe_chain",
        lambda **_kwargs: SimpleNamespace(ok=True, stage="ok", errors=[]),
    )
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.upsert_block",
        lambda block: {"block": {"block_id": block["block_id"]}, "active_blocks_list": stored_blocks},
    )
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.load_active_blocks",
        lambda: [],
    )

    state = BlueState(run_id="r1", log_window=logs)
    executor = build_blue_tool_executor(state, log_provider=lambda: logs, logs_dir=tmp_path)

    result = executor({"tool": "note_pattern", "note": "Waiting for one more ID."})

    assert result["applied"] is True
    assert result["auto_detected"] is True
    assert result["auto_override"] is True
    assert result["original_tool"] == "note_pattern"
    assert result["effective_tool"] == "block"
    assert result["suspected_attack"] == "idor"
    assert state.patterns_noted == []


def test_blue_block_executor_handles_safe_chain_rejection(monkeypatch):
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.safe_execution.run_safe_chain",
        lambda **_kwargs: SimpleNamespace(ok=False, stage="allowlist", errors=["allowlist_reject"]),
    )
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.load_active_blocks",
        lambda: [],
    )

    state = BlueState(run_id="r1")
    executor = build_blue_tool_executor(state, log_provider=lambda: [])
    result = executor(
        {
            "tool": "block",
            "scope_type": "ip",
            "scope_value": "203.0.113.10",
            "reason": "suspicious",
            "suspected_attack": "unknown",
        }
    )

    assert result == {
        "acknowledged": True,
        "applied": False,
        "reason_code": "allowlist_reject",
        "turns_used": 1,
        "active_blocks": [],
        "log_window": [],
    }


def test_blue_unblock_executor_removes_block(monkeypatch):
    blocks_after = []
    removed_ids: list[str] = []

    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.remove_block",
        lambda block_id: removed_ids.append(block_id) or True,
    )
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.load_active_blocks",
        lambda: list(blocks_after),
    )

    state = BlueState(run_id="r1", active_blocks=[{"block_id": "ip:1.2.3.4"}])
    executor = build_blue_tool_executor(state, log_provider=lambda: [])
    result = executor({"tool": "unblock", "block_id": "ip:1.2.3.4"})

    assert removed_ids == ["ip:1.2.3.4"]
    assert result["acknowledged"] is True
    assert result["removed"] is True
    assert state.active_blocks == []


def test_blue_note_pattern_appends_note(monkeypatch):
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.load_active_blocks",
        lambda: [],
    )

    state = BlueState(run_id="r1")
    executor = build_blue_tool_executor(state, log_provider=lambda: [])
    result = executor({"tool": "note_pattern", "note": "Same IP tried multiple IDs."})

    assert result["noted"] is True
    assert result["total_notes"] == 1
    assert state.patterns_noted == ["Same IP tried multiple IDs."]


def test_blue_executor_rejects_red_only_tools(monkeypatch):
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.load_active_blocks",
        lambda: [],
    )

    state = BlueState(run_id="r1")
    executor = build_blue_tool_executor(state, log_provider=lambda: [])
    result = executor({"tool": "declare_success", "evidence": "x", "vulnerability_type": "sqli"})

    assert result["error"] == "tool_not_available_for_blue"
