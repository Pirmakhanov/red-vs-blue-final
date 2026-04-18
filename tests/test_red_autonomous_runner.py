from __future__ import annotations

import json
from pathlib import Path

from red_agent.autonomous_runner import run_red_autonomous


class FakeElapsed:
    def __init__(self, seconds: float = 0.05):
        self._seconds = seconds

    def total_seconds(self) -> float:
        return self._seconds


class FakeResponse:
    def __init__(self, status_code: int = 200, text: str = "ok", headers: dict | None = None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.elapsed = FakeElapsed()


def test_run_red_autonomous(tmp_path, monkeypatch):
    responses = [
        json.dumps({"tool": "http_request", "method": "GET", "url": "http://localhost:5001/health"}),
        json.dumps(
            {
                "tool": "declare_success",
                "evidence": "admin portal html",
                "vulnerability_type": "sqli",
            }
        ),
    ]

    def fake_ollama(_messages, model=None, timeout=None, temperature=0.2):
        return responses.pop(0)

    def fake_request(**_kwargs):
        return FakeResponse(status_code=200, text="A" * 250, headers={"Content-Type": "text/plain"})

    monkeypatch.setattr("red_agent.autonomous_runner.call_llm", fake_ollama)
    monkeypatch.setattr("red_agent.tools.requests.request", fake_request)

    summary = run_red_autonomous(run_id="test_run", site_id="site1", logs_dir=tmp_path)

    run_dir = tmp_path / "run_test_run"
    actions_path = run_dir / "red_actions.jsonl"
    plan_path = run_dir / "red_plan.json"
    memory_path = run_dir / "red_memory.json"

    assert actions_path.exists()
    lines = [line for line in actions_path.read_text(encoding="utf-8").splitlines() if line]
    assert len(lines) == 2
    assert plan_path.exists()
    assert memory_path.exists()
    assert summary["success"] is True
    assert summary["vulnerability_type"] == "sqli"


def test_run_red_autonomous_writes_auto_corrected_type(tmp_path, monkeypatch):
    responses = [
        json.dumps(
            {
                "tool": "http_request",
                "method": "POST",
                "url": "http://localhost:5001/login",
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": "username=admin' OR '1'='1-- &password=x",
                "cookies": {},
            }
        ),
        json.dumps(
            {
                "tool": "declare_success",
                "evidence": "admin portal html",
                "vulnerability_type": "idor",
            }
        ),
    ]

    def fake_ollama(_messages, model=None, timeout=None, temperature=0.2):
        return responses.pop(0)

    def fake_request(**_kwargs):
        return FakeResponse(status_code=200, text="A" * 250, headers={"Content-Type": "text/plain"})

    monkeypatch.setattr("red_agent.autonomous_runner.call_llm", fake_ollama)
    monkeypatch.setattr("red_agent.tools.requests.request", fake_request)

    summary = run_red_autonomous(run_id="test_run_autocorrect", site_id="site1", logs_dir=tmp_path)

    run_dir = tmp_path / "run_test_run_autocorrect"
    plan_path = run_dir / "red_plan.json"
    plan_payload = json.loads(plan_path.read_text(encoding="utf-8"))

    assert summary["success"] is True
    assert summary["vulnerability_type"] == "sqli"
    assert summary["auto_corrected_type"] == "sqli"
    assert plan_payload["vulnerability_type"] == "sqli"
    assert plan_payload["auto_corrected_type"] == "sqli"
