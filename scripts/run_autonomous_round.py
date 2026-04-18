from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.realtime_orchestrator import run_realtime_round  # noqa: E402


SITE_CHOICES = ("site1", "site2", "site3")


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_run_id(site_id: str) -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S") + f"_{site_id}"


def parse_bool(value: str | bool | None) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", ""}:
        return False
    raise argparse.ArgumentTypeError(f"invalid boolean value: {value}")


def short_text(value: Any, limit: int = 180) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    return text[:limit]


def emit_event(events_path: Path, event: str, detail: str, **extra: Any) -> None:
    payload = {
        "ts": iso_now(),
        "event": event,
        "detail": detail,
    }
    payload.update(extra)
    events_path.parent.mkdir(parents=True, exist_ok=True)
    with events_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
        handle.flush()


def configure_environment(provider: str | None, model: str | None, inline_guard: bool) -> str:
    resolved_provider = str(provider or os.getenv("LLM_PROVIDER") or "ollama").strip().lower()
    if resolved_provider not in {"ollama", "groq"}:
        raise ValueError(f"unsupported provider: {resolved_provider}")

    os.environ["LLM_PROVIDER"] = resolved_provider
    os.environ["INLINE_GUARD_ENABLED"] = "true" if inline_guard else "false"

    if os.getenv("GROQ_API_KEY"):
        os.environ["GROQ_API_KEY"] = os.environ["GROQ_API_KEY"]

    if model:
        model_env = "GROQ_MODEL" if resolved_provider == "groq" else "OLLAMA_MODEL"
        os.environ[model_env] = model

    return resolved_provider


def event_from_timeline_entry(entry: dict[str, Any]) -> tuple[str, str]:
    agent = str(entry.get("agent") or "").strip().lower()
    event = "BLUE_TURN" if agent == "blue" else "RED_TURN" if agent == "red" else "ROUND_EVENT"
    detail = (
        f"turn={entry.get('turn')} "
        f"tool={entry.get('tool') or ''} "
        f"result={short_text(entry.get('result_summary'))}"
    )
    return event, detail


def write_result_events(events_path: Path, result: dict[str, Any]) -> None:
    for entry in result.get("timeline", []):
        if not isinstance(entry, dict):
            continue
        event, detail = event_from_timeline_entry(entry)
        emit_event(events_path, event, detail)

    red = result.get("red_result") if isinstance(result.get("red_result"), dict) else {}
    blue = result.get("blue_result") if isinstance(result.get("blue_result"), dict) else {}
    red_success = bool(red.get("success"))
    blue_blocks = int(blue.get("blocks_applied") or 0)

    emit_event(
        events_path,
        "RED_RESULT",
        f"success={red_success} vuln={red.get('vulnerability_type')} turns={red.get('turns_used')}",
    )
    emit_event(
        events_path,
        "BLUE_RESULT",
        f"blocks={blue_blocks} patterns={blue.get('patterns_noted') or 0} turns={blue.get('turns_used')}",
    )
    emit_event(
        events_path,
        "ROUND_END",
        f"red={'win' if red_success else 'lose'} blue={'lose' if red_success else 'win'}",
    )


def print_summary(result: dict[str, Any], run_id: str, logs_dir: Path) -> None:
    print("\n=== TIMELINE ===", flush=True)
    for entry in result.get("timeline", []):
        if not isinstance(entry, dict):
            continue
        print(
            f"{entry.get('timestamp', '')} "
            f"{entry.get('agent', '')} "
            f"turn={entry.get('turn', '')} "
            f"tool={entry.get('tool', '')} "
            f"result={short_text(entry.get('result_summary'), limit=220)}",
            flush=True,
        )

    red = result.get("red_result") if isinstance(result.get("red_result"), dict) else {}
    blue = result.get("blue_result") if isinstance(result.get("blue_result"), dict) else {}

    print("\n=== RED ===", flush=True)
    for key, value in red.items():
        print(f"  {key}: {value}", flush=True)

    print("\n=== BLUE ===", flush=True)
    for key, value in blue.items():
        print(f"  {key}: {value}", flush=True)

    print(f"\nArtifacts: {logs_dir / f'run_{run_id}'}", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run one autonomous realtime Red vs Blue round.")
    parser.add_argument("--run-id", default=None, help="Run id. Defaults to timestamp plus site.")
    parser.add_argument("--site", choices=SITE_CHOICES, required=True, help="Target site id.")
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


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    run_id = args.run_id or default_run_id(args.site)
    logs_dir = Path(args.logs_dir)
    run_dir = logs_dir / f"run_{run_id}"
    events_path = run_dir / "events.jsonl"
    run_dir.mkdir(parents=True, exist_ok=True)
    events_path.write_text("", encoding="utf-8")

    try:
        provider = configure_environment(args.provider, args.model, args.inline_guard)
        emit_event(events_path, "ROUND_START", f"site={args.site} mode=autonomous")

        print(f"=== AUTONOMOUS ROUND: {args.site} ===", flush=True)
        print(f"Run ID: {run_id}", flush=True)
        print(f"Provider: {provider}", flush=True)
        print(f"Inline guard: {bool(args.inline_guard)}", flush=True)

        result = run_realtime_round(
            run_id=run_id,
            site_id=args.site,
            logs_dir=logs_dir,
            red_max_turns=15,
            blue_max_turns=20,
        )

        write_result_events(events_path, result)
        print_summary(result, run_id, logs_dir)
        return 0
    except Exception as exc:
        emit_event(events_path, "ROUND_ERROR", short_text(exc, limit=240))
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
