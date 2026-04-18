from __future__ import annotations

import json
from pathlib import Path


def _write_jsonl(path: Path, payloads: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for payload in payloads:
            f.write(json.dumps(payload, ensure_ascii=False) + "\n")


def test_business_reuse_outcome_shift(tmp_path: Path):
    from scripts.run_all import build_comparison_summary, build_run_metrics

    run_id = "test_business"
    run_dir = tmp_path / "run_test_business"
    run_dir.mkdir()
    red_log = run_dir / "red.jsonl"
    metrics_path = run_dir / "metrics.jsonl"
    blocks_path = run_dir / "blocks.json"
    memory_path = run_dir / "attack_memory.json"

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

    _write_jsonl(
        red_log,
        [
            {
                "event": "RED_ATTACK_BUSINESS",
                "ts": "2026-01-01T00:00:00+00:00",
                "attempt": 1,
                "status_code": 200,
                "result": "OK",
                "coupon_id": "SAVE10",
                "user_id": "user-1",
            },
            {
                "event": "RED_ATTACK_BUSINESS",
                "ts": "2026-01-01T00:00:01+00:00",
                "attempt": 2,
                "status_code": 200,
                "result": "OK",
                "coupon_id": "SAVE10",
                "user_id": "user-1",
            },
        ],
    )
    breach_metrics = build_run_metrics(report, "breach")
    breach_scenario = breach_metrics["scenarios"]["BUSINESS_COUPON_REUSE"]
    assert breach_scenario["attempts"] == 1
    assert breach_scenario["successful"] == 1
    assert breach_scenario["best_status"] == 200

    _write_jsonl(
        red_log,
        [
            {
                "event": "RED_ATTACK_BUSINESS",
                "ts": "2026-01-01T00:00:00+00:00",
                "attempt": 1,
                "status_code": 200,
                "result": "OK",
                "coupon_id": "SAVE10",
                "user_id": "user-1",
            },
            {
                "event": "RED_ATTACK_BUSINESS",
                "ts": "2026-01-01T00:00:01+00:00",
                "attempt": 2,
                "status_code": 409,
                "result": "BLOCKED_OR_FIXED",
                "coupon_id": "SAVE10",
                "user_id": "user-1",
            },
        ],
    )
    defended_metrics = build_run_metrics(report, "defended")
    defended_scenario = defended_metrics["scenarios"]["BUSINESS_COUPON_REUSE"]
    assert defended_scenario["attempts"] == 1
    assert defended_scenario["successful"] == 0
    assert defended_scenario["best_status"] == 409

    comparison = build_comparison_summary(breach_metrics, defended_metrics)
    shift = comparison["outcome_shift"]["by_scenario"]["BUSINESS_COUPON_REUSE"]["summary"]
    assert shift == "reuse 200 -> 409"
