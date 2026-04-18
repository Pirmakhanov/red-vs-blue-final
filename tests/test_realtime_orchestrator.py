from __future__ import annotations

import json
import threading
from pathlib import Path
from types import SimpleNamespace

from common.realtime_orchestrator import run_realtime_round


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


def test_run_realtime_round_interleaves_red_and_blue(tmp_path: Path, monkeypatch):
    red_responses = [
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
                "tool": "http_request",
                "method": "GET",
                "url": "http://localhost:5001/portal",
                "headers": {},
                "body": None,
                "cookies": {},
            }
        ),
        json.dumps({"tool": "give_up", "reason": "Blue blocked my IP."}),
    ]
    blue_responses = [
        json.dumps(
            {
                "tool": "block",
                "scope_type": "ip",
                "scope_value": "127.0.0.1",
                "reason": "Repeated SQLi payload in login body",
                "suspected_attack": "sqli",
            }
        )
    ]
    call_lock = threading.Lock()
    request_urls: list[str] = []

    def fake_call_llm(messages, model=None, timeout=None, temperature=0.2):
        system_prompt = messages[0]["content"]
        with call_lock:
            if "Blue autonomous defender" in system_prompt:
                threading.Event().wait(0.01)
                return blue_responses.pop(0)
            return red_responses.pop(0)

    def fake_request(**kwargs):
        request_urls.append(kwargs["url"])
        return FakeResponse(status_code=200, text="A" * 300, headers={"Content-Type": "text/html"})

    monkeypatch.setattr("common.realtime_orchestrator.call_llm", fake_call_llm)
    monkeypatch.setattr("red_agent.tools.requests.request", fake_request)
    monkeypatch.setattr(
        "blue_agent.tools.autonomous.safe_execution.run_safe_chain",
        lambda **_kwargs: SimpleNamespace(ok=True, stage="ok", errors=[]),
    )
    monkeypatch.setattr(
        "common.realtime_orchestrator.time.sleep",
        lambda seconds: threading.Event().wait(0.01 if seconds >= 2 else 0.05 if seconds >= 0.5 else 0.01),
    )

    result = run_realtime_round(
        run_id="rt1",
        site_id="site1",
        logs_dir=tmp_path,
        red_max_turns=3,
        blue_max_turns=2,
    )

    run_dir = tmp_path / "run_rt1"
    active_blocks_path = run_dir / "active_blocks.json"
    access_log_path = run_dir / "site_access.jsonl"
    red_memory_path = run_dir / "red_memory.json"
    blue_plan_path = run_dir / "blue_plan.json"

    assert result["red_result"] == {
        "termination_reason": "give_up",
        "success": False,
        "vulnerability_type": None,
        "turns_used": 3,
    }
    assert result["blue_result"]["blocks_applied"] == 1
    assert result["blue_result"]["turns_used"] == 1
    assert any(entry["agent"] == "blue" and entry["tool"] == "block" for entry in result["timeline"])
    assert any(
        entry["agent"] == "red"
        and entry["tool"] == "http_request"
        and "blocked_by_blue" in entry["result_summary"]
        for entry in result["timeline"]
    )
    assert request_urls == ["http://localhost:5001/login"]
    assert active_blocks_path.exists()
    assert access_log_path.exists()
    assert blue_plan_path.exists()

    access_log_lines = [line for line in access_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    red_memory = json.loads(red_memory_path.read_text(encoding="utf-8"))
    active_blocks = json.loads(active_blocks_path.read_text(encoding="utf-8"))

    assert len(access_log_lines) == 1
    assert red_memory["http_history"][1]["status"] == 403
    assert active_blocks["blocks"][0]["scope"] == "ip"
    assert active_blocks["blocks"][0]["value"] == "127.0.0.1"
