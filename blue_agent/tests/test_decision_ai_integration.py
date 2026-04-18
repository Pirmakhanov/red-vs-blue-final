from __future__ import annotations

import json
from pathlib import Path

import pytest

from blue_agent.decision_planner import BlueDecisionPlanner
from blue_agent.log_reader import LogEvent


def _sample_event() -> LogEvent:
    return LogEvent(
        line_id=1,
        ts_raw="2026-01-01T00:00:00+00:00",
        ts=None,
        method="POST",
        path="/login",
        status=403,
        ip="1.2.3.4",
        user_id="admin",
        object_id=None,
        authz=None,
        owner_match=None,
        owner_id=None,
        session_id="sess-1",
        event="AUTH_LOGIN_ATTEMPT",
        site="site_a_sqli",
        marker=None,
        action=None,
        query="",
        body="",
        raw_line='{"event":"AUTH_LOGIN_ATTEMPT","ip":"1.2.3.4"}',
        data={},
    )


def _sample_finding() -> dict[str, object]:
    return {
        "type": "sqli",
        "severity": "high",
        "evidence": [{"line_id": 1}],
        "target_hint": "sites/site_a_sqli/app.py",
        "site": "site_a_sqli",
    }


def test_decision_ai_integration_artifacts(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("BLUE_DECISION_AI_ENABLE", "1")
    captured: dict[str, object] = {}

    def _fake_complete_json(self, task, payload, schema=None, system_prompt=""):  # type: ignore[no-untyped-def]
        captured["payload"] = payload
        return {
            "chosen_action": "block",
            "reason": "ai_reason",
            "verify_needed": True,
            "patch_candidate_needed": True,
            "preferred_scope": "ip",
        }

    monkeypatch.setattr("blue_agent.ai.ai_client.AIClient.complete_json", _fake_complete_json)
    planner = BlueDecisionPlanner(run_id="test_run", out_dir=tmp_path)
    plan, decisions = planner.plan(
        findings=[_sample_finding()],
        events_by_line={1: _sample_event()},
        memory_summary={"memory_hits": 0, "incidents_count": 0, "red_plan": {"steps": []}},
    )

    plan_path = tmp_path / "blue_plan.json"
    decisions_path = tmp_path / "blue_decisions.jsonl"
    assert plan_path.exists()
    assert decisions_path.exists()

    plan_payload = json.loads(plan_path.read_text(encoding="utf-8"))
    assert plan_payload["summary"]["block"] == 1
    assert plan_payload["summary"]["patch_candidate"] == 1
    assert plan_payload["summary"]["verify"] == 1

    assert decisions
    decision = decisions[0]
    assert decision["action"] == "block"
    assert decision["reason"] == "ai_reason"
    assert decision["block"]["scope"] == "ip"

    raw_lines = decisions_path.read_text(encoding="utf-8").splitlines()
    assert raw_lines
    parsed = json.loads(raw_lines[0])
    assert parsed["decision_id"] == decision["decision_id"]

    serialized_payload = json.dumps(captured.get("payload", {}))
    assert "red_plan" not in serialized_payload
    assert "red_memory" not in serialized_payload
