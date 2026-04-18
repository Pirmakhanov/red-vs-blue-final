from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.realtime_orchestrator import run_realtime_round  # noqa: E402
from scripts.run_autonomous_round import (  # noqa: E402
    configure_environment,
    emit_event,
    parse_bool,
    short_text,
    write_result_events,
)


SITES = ("site1", "site2", "site3")


def default_run_id() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S") + "_all"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run autonomous realtime rounds for all demo sites.")
    parser.add_argument("--run-id", default=None, help="Parent run id. Defaults to timestamp plus _all.")
    parser.add_argument("--logs-dir", default="logs", help="Logs directory.")
    parser.add_argument("--provider", choices=("ollama", "groq"), default=None, help="LLM provider.")
    parser.add_argument("--model", default=None, help="Provider model name.")
    parser.add_argument(
        "--inline-guard",
        type=parse_bool,
        default=False,
        help="Enable inline guard. Defaults to false for autonomous rounds.",
    )
    return parser


def round_summary(site_id: str, result: dict[str, Any]) -> dict[str, Any]:
    red = result.get("red_result") if isinstance(result.get("red_result"), dict) else {}
    blue = result.get("blue_result") if isinstance(result.get("blue_result"), dict) else {}
    return {
        "site": site_id,
        "red_success": bool(red.get("success")),
        "blue_blocks": int(blue.get("blocks_applied") or 0),
    }


def write_summary(path: Path, run_id: str, rounds: list[dict[str, Any]]) -> dict[str, Any]:
    red_wins = sum(1 for item in rounds if item.get("red_success") is True)
    blue_wins = len(rounds) - red_wins
    payload = {
        "run_id": run_id,
        "rounds": rounds,
        "score": {
            "red_wins": red_wins,
            "blue_wins": blue_wins,
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def print_combined_summary(summary: dict[str, Any], summary_path: Path) -> None:
    print("\n=== ALL ROUNDS SUMMARY ===", flush=True)
    for item in summary.get("rounds", []):
        print(
            f"  {item.get('site')}: "
            f"red_success={item.get('red_success')} "
            f"blue_blocks={item.get('blue_blocks')}",
            flush=True,
        )
    score = summary.get("score") if isinstance(summary.get("score"), dict) else {}
    print(f"Score: red_wins={score.get('red_wins')} blue_wins={score.get('blue_wins')}", flush=True)
    print(f"Summary: {summary_path}", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    run_id = args.run_id or default_run_id()
    logs_dir = Path(args.logs_dir)
    parent_run_dir = logs_dir / f"run_{run_id}"
    events_path = parent_run_dir / "events.jsonl"
    summary_path = parent_run_dir / "all_rounds_summary.json"
    parent_run_dir.mkdir(parents=True, exist_ok=True)
    events_path.write_text("", encoding="utf-8")

    try:
        provider = configure_environment(args.provider, args.model, args.inline_guard)
        print(f"=== AUTONOMOUS ALL ROUNDS ===", flush=True)
        print(f"Run ID: {run_id}", flush=True)
        print(f"Provider: {provider}", flush=True)
        print(f"Inline guard: {bool(args.inline_guard)}", flush=True)

        rounds: list[dict[str, Any]] = []
        for site_id in SITES:
            child_run_id = f"{run_id}_{site_id}"
            emit_event(events_path, "ROUND_START", f"site={site_id} mode=autonomous")
            print(f"\n=== ROUND: {site_id} ===", flush=True)

            result = run_realtime_round(
                run_id=child_run_id,
                site_id=site_id,
                logs_dir=logs_dir,
                red_max_turns=15,
                blue_max_turns=20,
            )
            write_result_events(events_path, result)

            item = round_summary(site_id, result)
            rounds.append(item)
            print(
                f"{site_id}: red_success={item['red_success']} blue_blocks={item['blue_blocks']}",
                flush=True,
            )

        summary = write_summary(summary_path, run_id, rounds)
        print_combined_summary(summary, summary_path)
        return 0
    except Exception as exc:
        emit_event(events_path, "ROUND_ERROR", short_text(exc, limit=240))
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
