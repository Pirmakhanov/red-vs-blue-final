from __future__ import annotations

import argparse
from pathlib import Path

from blue_agent.agent import cmd_defend


def test_cmd_defend_uses_autonomous_mode(monkeypatch, tmp_path, capsys):
    calls = {"detect": 0, "autonomous": 0}
    report_path = tmp_path / "defend_run" / "blue_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("{}", encoding="utf-8")

    monkeypatch.setenv("BLUE_AUTONOMOUS_MODE", "1")
    monkeypatch.setattr("blue_agent.agent.cmd_watch", lambda _args: 0)

    def fake_run_detect(**_kwargs):
        calls["detect"] += 1
        return {"report_path": report_path, "payload": {"summary": {"memory": {}}}}

    def fake_run_blue_autonomous(run_id, logs_dir, max_turns=10):
        calls["autonomous"] += 1
        assert run_id == "defend_run"
        assert Path(logs_dir) == tmp_path
        assert max_turns == 10
        return {"run_id": run_id, "termination_reason": "max_turns"}

    monkeypatch.setattr("blue_agent.agent.run_detect", fake_run_detect)
    monkeypatch.setattr("blue_agent.agent.run_blue_autonomous", fake_run_blue_autonomous)

    args = argparse.Namespace(
        log="logs/server.log",
        out=str(tmp_path / "defend_run"),
        run_id="defend_run",
        target="",
        targets=[],
        top=3,
        watch_iterations=1,
        watch_interval=0.1,
        unblock_on_fix=False,
    )

    exit_code = cmd_defend(args)

    assert exit_code == 0
    assert calls == {"detect": 1, "autonomous": 1}
    assert "autonomous" in capsys.readouterr().out
