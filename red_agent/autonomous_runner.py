from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from common.ollama_client import call_llm
from common.tool_loop import run_tool_loop
from red_agent.tools import RedState, build_red_tool_executor


ROOT = Path(__file__).resolve().parent.parent
SITE_CONFIG_PATH = ROOT / "configs" / "site_briefings.yaml"
PROMPT_PATH = Path(__file__).resolve().parent / "assets" / "red_autonomous_prompt.md"
SCHEMA_PATH = ROOT / "schemas" / "agent_tools.schema.json"


def _load_site_briefings() -> dict[str, Any]:
    if not SITE_CONFIG_PATH.exists():
        raise FileNotFoundError(f"site_briefings_not_found:{SITE_CONFIG_PATH}")
    payload = yaml.safe_load(SITE_CONFIG_PATH.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("site_briefings_invalid")
    return payload


def _load_prompt() -> str:
    text = PROMPT_PATH.read_text(encoding="utf-8")
    return text.strip()


def _build_initial_user_msg(site: dict[str, Any]) -> str:
    endpoints = site.get("endpoints") if isinstance(site.get("endpoints"), list) else []
    lines = [
        f"Target base_url: {site.get('base_url')}",
        f"Description: {site.get('description')}",
        "Endpoints:",
    ]
    for entry in endpoints:
        lines.append(f"- {entry}")
    lines.append("You have max 15 turns. Start now.")
    return "\n".join(lines)


def _count_turns(log_path: Path) -> int:
    if not log_path.exists():
        return 0
    return sum(1 for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip())


def run_red_autonomous(run_id: str, site_id: str, logs_dir: Path) -> dict[str, Any]:
    briefings = _load_site_briefings()
    site = briefings.get(site_id)
    if not isinstance(site, dict):
        raise ValueError(f"unknown_site:{site_id}")

    system_prompt = _load_prompt()
    initial_user_msg = _build_initial_user_msg(site)

    state = RedState(
        run_id=run_id,
        target_site_id=site_id,
        target_base_url=str(site.get("base_url") or ""),
        logs_dir=Path(logs_dir),
    )
    executor = build_red_tool_executor(state)

    run_dir = Path(logs_dir) / f"run_{run_id}"
    actions_path = run_dir / "red_actions.jsonl"

    result = run_tool_loop(
        system_prompt=system_prompt,
        initial_user_msg=initial_user_msg,
        tool_executor=executor,
        llm_call=call_llm,
        max_turns=15,
        log_path=actions_path,
        schema_path=SCHEMA_PATH,
        retry_on_invalid=2,
    )

    summary = {
        "run_id": run_id,
        "site_id": site_id,
        "target_base_url": state.target_base_url,
        "turns_used": _count_turns(actions_path),
        "termination_reason": result.get("termination_reason"),
        "success": bool(state.success),
        "vulnerability_type": state.success_vuln_type,
        "evidence": state.success_evidence,
        "give_up_reason": state.give_up_reason,
        "total_http_requests": len(state.http_history),
    }
    if state.auto_corrected_type:
        summary["auto_corrected_type"] = state.auto_corrected_type

    run_dir.mkdir(parents=True, exist_ok=True)
    plan_path = run_dir / "red_plan.json"
    plan_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    memory_path = run_dir / "red_memory.json"
    memory_payload = {
        "findings": list(state.findings),
        "http_history": list(state.http_history),
    }
    memory_path.write_text(json.dumps(memory_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    return summary
