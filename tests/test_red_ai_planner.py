from __future__ import annotations

from pathlib import Path

import pytest

from red_agent.agent import RedAgent, SCENARIOS


def _make_agent(tmp_path: Path) -> tuple[RedAgent, Path, Path]:
    plan_path = tmp_path / "red_plan.json"
    memory_path = tmp_path / "red_memory.json"
    red_log_path = tmp_path / "red.jsonl"
    targets = {
        "site1": "http://example-site1",
        "site2": "http://example-site2",
        "site3": "http://example-site3",
    }
    agent = RedAgent(
        run_id="test_run",
        targets=targets,
        plan_path=plan_path,
        memory_path=memory_path,
        red_log_path=red_log_path,
    )
    return agent, plan_path, memory_path


def test_ai_plan_valid_json_accepted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    scenario = SCENARIOS[0]
    ai_plan = {
        "strategy": "ai_demo",
        "steps": [
            {
                "scenario_id": scenario["scenario_id"],
                "action_type": scenario["action_type"],
                "selected_action": scenario["allowed_actions"][0],
                "replay": bool(scenario.get("default_replay", False)),
            }
        ],
    }

    def _fake_request_json(self, payload, schema, system_prompt):  # type: ignore[no-untyped-def]
        return ai_plan

    monkeypatch.setenv("RED_AI_ENABLE", "1")
    monkeypatch.setattr("red_agent.ai_planner.RedAIPlanner._request_json", _fake_request_json)

    agent, _, _ = _make_agent(tmp_path)
    plan = agent.plan(run_mode="breach")

    assert plan["strategy"] == "ai_planner"
    assert len(plan["steps"]) == 1
    assert plan["steps"][0]["scenario_id"] == scenario["scenario_id"]
    assert agent.memory.payload.get("last_plan_source") == "ai"


def test_ai_plan_invalid_falls_back(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    ai_plan = {"steps": [{"scenario_id": "SQLI_LOGIN_BYPASS"}]}

    def _fake_request_json(self, payload, schema, system_prompt):  # type: ignore[no-untyped-def]
        return ai_plan

    monkeypatch.setenv("RED_AI_ENABLE", "1")
    monkeypatch.setattr("red_agent.ai_planner.RedAIPlanner._request_json", _fake_request_json)

    agent, _, _ = _make_agent(tmp_path)
    plan = agent.plan(run_mode="defended")

    assert plan["strategy"] == "least_attempts_first"
    assert len(plan["steps"]) == len(SCENARIOS)
    assert agent.memory.payload.get("last_plan_source") == "deterministic"


def test_ai_plan_rejects_unallowlisted_action(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    scenario = SCENARIOS[0]
    ai_plan = {
        "strategy": "ai_demo",
        "steps": [
            {
                "scenario_id": scenario["scenario_id"],
                "action_type": scenario["action_type"],
                "selected_action": {"username": "admin", "password": "not-allowed"},
                "replay": False,
            }
        ],
    }

    def _fake_request_json(self, payload, schema, system_prompt):  # type: ignore[no-untyped-def]
        return ai_plan

    monkeypatch.setenv("RED_AI_ENABLE", "1")
    monkeypatch.setattr("red_agent.ai_planner.RedAIPlanner._request_json", _fake_request_json)

    agent, _, _ = _make_agent(tmp_path)
    plan = agent.plan(run_mode="defended")

    assert plan["strategy"] == "least_attempts_first"
    assert len(plan["steps"]) == len(SCENARIOS)


def test_ai_plan_writes_artifacts(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    scenario = SCENARIOS[0]
    ai_plan = {
        "strategy": "ai_demo",
        "steps": [
            {
                "scenario_id": scenario["scenario_id"],
                "action_type": scenario["action_type"],
                "selected_action": scenario["allowed_actions"][0],
                "replay": False,
            }
        ],
    }

    def _fake_request_json(self, payload, schema, system_prompt):  # type: ignore[no-untyped-def]
        return ai_plan

    monkeypatch.setenv("RED_AI_ENABLE", "1")
    monkeypatch.setattr("red_agent.ai_planner.RedAIPlanner._request_json", _fake_request_json)

    agent, plan_path, memory_path = _make_agent(tmp_path)
    agent.plan(run_mode="breach")

    assert plan_path.exists()
    assert memory_path.exists()
