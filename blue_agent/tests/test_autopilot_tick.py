from __future__ import annotations

import json
from pathlib import Path

import pytest

from blue_agent.agent import autopilot_tick


def test_autopilot_tick_writes_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path = tmp_path / "server.log"
    event = {
        "ts": "2026-03-13T00:00:00Z",
        "method": "GET",
        "path": "/profile/2",
        "status": 200,
        "ip": "127.0.0.1",
        "user_id": "1",
        "object_id": "2",
        "endpoint": "/profile/2",
        "authz": "allowed",
        "owner_match": False,
        "site": "site_b_idor",
    }
    log_path.write_text(json.dumps(event) + "\n", encoding="utf-8")

    monkeypatch.setenv("BLUE_PATCH_ENABLE", "0")
    monkeypatch.setenv("BLUE_AI_ENABLE", "0")

    out_dir = tmp_path / "out"
    result = autopilot_tick(log_path=str(log_path), out_dir=str(out_dir), run_id="t1")

    report_path = Path(result["report_path"])
    assert report_path.exists()

    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assert "summary" in payload
    assert "findings" in payload
    assert isinstance(payload["findings"], list)
    assert "findings_count" in result
