from __future__ import annotations

import json
from types import SimpleNamespace

from blue_agent.autonomous_runner import run_blue_autonomous


def test_run_blue_autonomous_writes_artifacts_and_refreshes_logs(tmp_path, monkeypatch):
    responses = [
        json.dumps({"tool": "note_pattern", "note": "Observed repeated login payloads."}),
        json.dumps(
            {
                "tool": "block",
                "scope_type": "ip",
                "scope_value": "203.0.113.10",
                "reason": "Repeated SQLi payloads",
                "suspected_attack": "sqli",
            }
        ),
    ]
    message_snapshots: list[list[dict[str, str]]] = []
    active_blocks: list[dict] = []
    raw_log_windows = [
        [
            {
                "ts": "2026-04-15T00:00:00Z",
                "ip": "203.0.113.10",
                "method": "POST",
                "path": "/login",
                "status": 200,
                "body": "username=admin' OR '1'='1-- &password=x",
                "suspected_attack": "sqli",
            }
        ],
        [
            {
                "ts": "2026-04-15T00:00:00Z",
                "ip": "203.0.113.10",
                "method": "POST",
                "path": "/login",
                "status": 200,
                "body": "username=admin' OR '1'='1-- &password=x",
            },
            {
                "ts": "2026-04-15T00:00:05Z",
                "ip": "203.0.113.10",
                "method": "GET",
                "path": "/portal",
                "status": 200,
                "body": "admin portal",
                "finding_type": "idor",
            },
        ],
        [
            {
                "ts": "2026-04-15T00:00:00Z",
                "ip": "203.0.113.10",
                "method": "POST",
                "path": "/login",
                "status": 200,
                "body": "username=admin' OR '1'='1-- &password=x",
            },
            {
                "ts": "2026-04-15T00:00:05Z",
                "ip": "203.0.113.10",
                "method": "GET",
                "path": "/portal",
                "status": 200,
                "body": "admin portal",
            },
        ],
    ]
    provider_calls = {"count": 0}

    def fake_ollama(messages, model=None, timeout=None, temperature=0.2):
        message_snapshots.append(list(messages))
        return responses.pop(0)

    def fake_log_provider():
        index = min(provider_calls["count"], len(raw_log_windows) - 1)
        provider_calls["count"] += 1
        return raw_log_windows[index]

    def fake_upsert_block(block):
        active_blocks[:] = [{"block_id": block["block_id"], "scope": block["scope"], "value": block["value"]}]
        return {"block": active_blocks[0], "active_blocks_list": list(active_blocks)}

    monkeypatch.setattr("blue_agent.autonomous_runner.call_llm", fake_ollama)
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.safe_execution.run_safe_chain",
        lambda **_kwargs: SimpleNamespace(ok=True, stage="ok", errors=[]),
    )
    monkeypatch.setattr(
        "blue_agent.autonomous_runner.state_storage.load_active_blocks",
        lambda: list(active_blocks),
    )
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.load_active_blocks",
        lambda: list(active_blocks),
    )
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.upsert_block",
        fake_upsert_block,
    )
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.state_storage.remove_block",
        lambda _block_id: False,
    )

    summary = run_blue_autonomous(run_id="blue1", logs_dir=tmp_path, max_turns=2, log_provider=fake_log_provider)

    run_dir = tmp_path / "run_blue1"
    tool_calls_path = run_dir / "blue_tool_calls.jsonl"
    plan_path = run_dir / "blue_plan.json"
    memory_path = run_dir / "blue_memory.json"

    assert tool_calls_path.exists()
    assert plan_path.exists()
    assert memory_path.exists()
    assert summary["termination_reason"] == "max_turns"
    assert summary["turns_used"] == 2
    assert summary["blocks_applied"] == 1
    assert summary["patterns_noted"] == 1
    assert summary["suspected_attacks"] == ["sqli"]

    first_user_message = message_snapshots[0][1]["content"]
    assert "suspected_attack" not in first_user_message
    assert "finding_type" not in first_user_message
    assert "/login" in first_user_message

    second_user_message = message_snapshots[1][-1]["content"]
    assert "/portal" in second_user_message

    plan_payload = json.loads(plan_path.read_text(encoding="utf-8"))
    memory_payload = json.loads(memory_path.read_text(encoding="utf-8"))
    assert plan_payload["blocks_applied"] == 1
    assert memory_payload["patterns_noted"] == ["Observed repeated login payloads."]
    assert memory_payload["active_blocks"] == active_blocks


def test_run_blue_autonomous_reads_shared_access_log_by_default(tmp_path, monkeypatch):
    message_snapshots: list[list[dict[str, str]]] = []
    run_dir = tmp_path / "run_blue_shared"
    run_dir.mkdir(parents=True, exist_ok=True)
    shared_log_path = run_dir / "site_access.jsonl"
    shared_log_path.write_text(
        json.dumps(
            {
                "timestamp": "2026-04-15T00:00:00+00:00",
                "ip": "127.0.0.1",
                "method": "POST",
                "url": "/login",
                "status": 200,
                "size": 107,
                "body_excerpt": "username=admin' OR '1'='1-- &password=x",
                "response_excerpt": "admin portal",
                "site": "site1",
                "source": "red_agent",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    def fake_ollama(messages, model=None, timeout=None, temperature=0.2):
        message_snapshots.append(list(messages))
        return json.dumps({"tool": "do_nothing", "reason": "Observed only one request."})

    monkeypatch.setattr("blue_agent.autonomous_runner.call_llm", fake_ollama)
    monkeypatch.setattr("blue_agent.autonomous_runner.resolve_server_log_paths", lambda: [])
    monkeypatch.setattr("blue_agent.autonomous_runner.read_events", lambda _path: [])
    monkeypatch.setattr("blue_agent.autonomous_runner.state_storage.load_active_blocks", lambda: [])
    monkeypatch.setattr("blue_agent.tools.autonomous.state_storage.load_active_blocks", lambda: [])

    summary = run_blue_autonomous(run_id="blue_shared", logs_dir=tmp_path, max_turns=1)

    first_user_message = message_snapshots[0][1]["content"]
    assert summary["turns_used"] == 1
    assert "/login" in first_user_message
    assert "username=admin' OR '1'='1-- &password=x" in first_user_message
    assert "response_excerpt=admin portal" in first_user_message
