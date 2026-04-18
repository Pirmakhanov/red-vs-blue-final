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


def _run_plan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    ai_response: dict,
    memory_summary: dict | None = None,
    payload_assert=None,
):
    monkeypatch.setenv("BLUE_DECISION_AI_ENABLE", "1")

    def _fake_complete_json(self, task, payload, schema=None, system_prompt=""):  # type: ignore[no-untyped-def]
        if payload_assert is not None:
            payload_assert(payload)
        return ai_response

    monkeypatch.setattr("blue_agent.ai.ai_client.AIClient.complete_json", _fake_complete_json)
    planner = BlueDecisionPlanner(run_id="test_run", out_dir=tmp_path)
    plan, decisions = planner.plan(
        findings=[_sample_finding()],
        events_by_line={1: _sample_event()},
        memory_summary=memory_summary or {},
    )
    return plan, decisions


def test_ai_decision_valid_json_accepted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    plan, decisions = _run_plan(
        monkeypatch,
        tmp_path,
        ai_response={
            "chosen_action": "block",
            "reason": "ai_reason",
            "verify_needed": True,
            "patch_candidate_needed": True,
            "preferred_scope": "ip",
        },
    )
    assert plan["summary"]["block"] == 1
    assert decisions[0]["action"] == "block"
    assert decisions[0]["reason"] == "ai_reason"
    assert decisions[0]["block"]["scope"] == "ip"


def test_ai_decision_invalid_falls_back(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _, decisions = _run_plan(monkeypatch, tmp_path, ai_response={"chosen_action": "block"})
    assert decisions[0]["action"] == "block"
    assert "severity>=medium" in decisions[0]["reason"]


def test_ai_payload_excludes_red_plan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    def _assert_payload(payload: dict):
        serialized = json.dumps(payload)
        assert "red_plan" not in serialized
        assert "red_memory" not in serialized

    _run_plan(
        monkeypatch,
        tmp_path,
        ai_response={
            "chosen_action": "block",
            "reason": "ai_reason",
            "verify_needed": True,
            "patch_candidate_needed": True,
            "preferred_scope": "ip",
        },
        memory_summary={"memory_hits": 0, "incidents_count": 0, "red_plan": {"steps": []}},
        payload_assert=_assert_payload,
    )


def test_ai_rejects_unallowlisted_action(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _, decisions = _run_plan(
        monkeypatch,
        tmp_path,
        ai_response={
            "chosen_action": "shutdown",
            "reason": "bad",
            "verify_needed": False,
            "patch_candidate_needed": False,
            "preferred_scope": "none",
        },
    )
    assert decisions[0]["action"] == "block"
    assert "severity>=medium" in decisions[0]["reason"]
