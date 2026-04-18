from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest


def _reload_app(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("BLUE_BLOCKS_PATH", str(tmp_path / "blocks.json"))
    monkeypatch.setenv("BLUE_MEMORY_PATH", str(tmp_path / "attack_memory.json"))
    monkeypatch.setenv("SITE_LOG_PATH", str(tmp_path / "server_site_a.log"))
    from sites.site_a_sqli import app as sqli_app

    importlib.reload(sqli_app)
    return sqli_app


def test_sqli_breach_allows_login(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("BLUE_GUARD_ENABLE", "0")
    sqli_app = _reload_app(monkeypatch, tmp_path)
    client = sqli_app.app.test_client()

    resp = client.post("/login", data={"username": "admin", "password": "' OR '1'='1"})
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload
    assert payload.get("sqli_bypass") is True
    assert payload.get("protected_records") == "accessible"


def test_sqli_defended_blocks(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("BLUE_GUARD_ENABLE", "1")
    sqli_app = _reload_app(monkeypatch, tmp_path)
    client = sqli_app.app.test_client()

    resp = client.post("/login", data={"username": "admin", "password": "' OR '1'='1"})
    assert resp.status_code == 403
    payload = resp.get_json()
    assert payload
    assert payload.get("error") == "sqli_blocked"


def _write_jsonl(path: Path, payloads: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for payload in payloads:
            f.write(json.dumps(payload, ensure_ascii=False) + "\n")


def test_sqli_metrics_outcomes(tmp_path: Path):
    from scripts.run_all import build_comparison_summary, build_run_metrics

    run_id = "test_run"
    run_dir = tmp_path / "run_test"
    run_dir.mkdir()
    red_log = run_dir / "red.jsonl"
    metrics_path = run_dir / "metrics.jsonl"
    blocks_path = run_dir / "blocks.json"
    memory_path = run_dir / "attack_memory.json"

    _write_jsonl(
        red_log,
        [
            {
                "event": "RED_ATTACK_RESULT",
                "ts": "2026-01-01T00:00:00+00:00",
                "status_code": 200,
                "result": "SUCCESS",
                "attack_blocked": False,
                "sqli_bypass": True,
                "protected_records": "accessible",
                "protected_records_accessed": True,
                "records_count": 3,
            }
        ],
    )
    metrics_path.write_text("", encoding="utf-8")
    blocks_path.write_text(json.dumps({"blocks": []}), encoding="utf-8")
    memory_path.write_text(json.dumps({"incidents": []}), encoding="utf-8")

    report = {
        "run_id": run_id,
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:01:00+00:00",
        "paths": {
            "red_log": str(red_log),
            "blue_metrics": str(metrics_path),
            "blocks_path": str(blocks_path),
            "attack_memory": str(memory_path),
            "run_dir": str(run_dir),
            "report": str(tmp_path / "report.json"),
        },
        "outcomes": {"pytest_pass": True},
    }

    breach_metrics = build_run_metrics(report, "breach")
    breach_rate = breach_metrics["metrics"]["attack_success_rate"]
    assert breach_rate["attempts"] == 1
    assert breach_rate["successful"] == 1
    assert breach_metrics["metrics"]["data_exposure"]["count"] >= 1

    _write_jsonl(
        red_log,
        [
            {
                "event": "RED_ATTACK_RESULT",
                "ts": "2026-01-01T00:00:00+00:00",
                "status_code": 403,
                "result": "POTENTIALLY_SUCCESSFUL",
                "attack_blocked": False,
                "sqli_bypass": False,
            }
        ],
    )
    defended_metrics = build_run_metrics(report, "defended")
    defended_rate = defended_metrics["metrics"]["attack_success_rate"]
    assert defended_rate["attempts"] == 1
    assert defended_rate["successful"] == 0

    comparison = build_comparison_summary(breach_metrics, defended_metrics)
    shift = comparison["outcome_shift"]["by_scenario"]["SQLI_LOGIN_BYPASS"]["summary"]
    assert shift == "200 -> 403"
