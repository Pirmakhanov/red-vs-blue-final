from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from blue_agent import state_storage
from blue_agent.log_reader import LogEvent, read_events
from blue_agent.log_scanner import resolve_server_log_paths
from blue_agent.tools.autonomous import BlueState, build_blue_tool_executor
from common.incident_memory import add_incident, get_memory_summary
from common.ollama_client import call_llm
from common.tool_loop import run_tool_loop


ROOT = Path(__file__).resolve().parent.parent
PROMPT_PATH = Path(__file__).resolve().parent / "assets" / "blue_autonomous_prompt.md"
SCHEMA_PATH = ROOT / "schemas" / "agent_tools.schema.json"


def _load_prompt() -> str:
    return PROMPT_PATH.read_text(encoding="utf-8").strip()


def _count_turns(log_path: Path) -> int:
    if not log_path.exists():
        return 0
    return sum(1 for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip())


def _sort_key(entry: dict[str, Any], fallback_index: int) -> tuple[int, str, int]:
    timestamp = str(entry.get("timestamp") or "").strip()
    if timestamp:
        return (0, timestamp, fallback_index)
    return (1, "", fallback_index)


def _sanitize_log_entry(entry: Any) -> dict[str, Any]:
    if isinstance(entry, LogEvent):
        body_excerpt = (entry.body or entry.query or entry.raw_line)[:160]
        response_excerpt = ""
        url = f"{entry.site}:{entry.path}" if entry.site and entry.path else (entry.path or "")
        size = (
            entry.data.get("response_length")
            if isinstance(entry.data, dict) and entry.data.get("response_length") is not None
            else entry.data.get("size")
            if isinstance(entry.data, dict)
            else None
        )
        if size is None:
            size = len(body_excerpt)
        return {
            "timestamp": entry.ts_raw or "",
            "ip": entry.ip or "-",
            "method": entry.method or "-",
            "url": url or "-",
            "status": entry.status if entry.status is not None else "-",
            "size": size,
            "body_excerpt": body_excerpt,
            "response_excerpt": response_excerpt,
        }

    payload = dict(entry) if isinstance(entry, dict) else {}
    body_excerpt = str(
        payload.get("body")
        or payload.get("payload")
        or payload.get("body_excerpt")
        or payload.get("query")
        or ""
    )[:160]
    response_excerpt = str(payload.get("response_excerpt") or "")[:100]
    site = str(payload.get("site") or "").strip()
    raw_url = str(payload.get("url") or payload.get("path") or payload.get("uri") or "").strip()
    url = f"{site}:{raw_url}" if site and raw_url else (raw_url or "-")
    size = payload.get("size")
    if size is None:
        size = payload.get("response_length")
    if size is None:
        size = len(body_excerpt)
    return {
        "timestamp": str(payload.get("timestamp") or payload.get("ts") or ""),
        "ip": str(payload.get("ip") or "-"),
        "method": str(payload.get("method") or "-").upper(),
        "url": url,
        "status": payload.get("status", "-"),
        "size": size,
        "body_excerpt": body_excerpt,
        "response_excerpt": response_excerpt,
    }


def _sanitize_log_entries(raw_entries: list[Any]) -> list[dict[str, Any]]:
    indexed_entries = [(_sanitize_log_entry(entry), idx) for idx, entry in enumerate(raw_entries, start=1)]
    indexed_entries.sort(key=lambda item: _sort_key(item[0], item[1]))
    return [entry for entry, _idx in indexed_entries][-50:]


def _shared_access_log_path(logs_dir: Path, run_id: str) -> Path:
    return Path(logs_dir) / f"run_{run_id}" / "site_access.jsonl"


def _default_raw_log_provider(*, logs_dir: Path, run_id: str) -> Callable[[], list[Any]]:
    log_paths = resolve_server_log_paths()
    shared_access_log = _shared_access_log_path(Path(logs_dir), run_id)

    def provider() -> list[Any]:
        merged: list[Any] = []
        for path in log_paths:
            merged.extend(read_events(path))
        merged.extend(_read_jsonl(shared_access_log))
        return merged

    return provider


def _format_log_line(entry: dict[str, Any]) -> str:
    line = (
        f"[{entry.get('timestamp') or '-'}] "
        f"{entry.get('ip') or '-'} "
        f"{entry.get('method') or '-'} "
        f"{entry.get('url') or '-'} "
        f"{entry.get('status') if entry.get('status') is not None else '-'} "
        f"{entry.get('size') if entry.get('size') is not None else '-'} "
        f"{str(entry.get('body_excerpt') or '').replace(chr(10), ' ')[:160]}"
    )
    response_excerpt = str(entry.get("response_excerpt") or "").replace("\n", " ")[:100]
    if response_excerpt:
        line += f" response_excerpt={response_excerpt}"
    return line


def _format_active_blocks(active_blocks: list[dict[str, Any]]) -> list[str]:
    if not active_blocks:
        return ["- none"]
    lines: list[str] = []
    for block in active_blocks:
        lines.append(
            "- "
            f"{block.get('block_id') or block.get('key')} "
            f"scope={block.get('scope')} "
            f"value={block.get('value')} "
            f"reason={block.get('reason', '')}"
        )
    return lines


def _build_initial_user_msg(
    log_window: list[dict[str, Any]],
    active_blocks: list[dict[str, Any]],
    max_turns: int,
    incident_memory_summary: str,
) -> str:
    lines = ["Recent access log entries:"]
    if not log_window:
        lines.append("[none]")
    else:
        for entry in log_window:
            lines.append(_format_log_line(entry))
    lines.append("Current active blocks:")
    lines.extend(_format_active_blocks(active_blocks))
    lines.append("Memory summary: patterns_noted=0")
    lines.extend(str(incident_memory_summary or "No prior incidents recorded.").splitlines())
    lines.append(f"You have max {max_turns} turns. Analyze and act.")
    return "\n".join(lines)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except Exception:
            continue
        if isinstance(payload, dict):
            rows.append(payload)
    return rows


def _summarize_tool_activity(log_path: Path) -> tuple[int, list[str]]:
    blocks_applied = 0
    suspected_attacks: list[str] = []
    seen_attacks: set[str] = set()
    for row in _read_jsonl(log_path):
        tool_call = row.get("parsed_tool_call") if isinstance(row.get("parsed_tool_call"), dict) else {}
        executor_result = row.get("executor_result") if isinstance(row.get("executor_result"), dict) else {}
        effective_tool = str(executor_result.get("effective_tool") or tool_call.get("tool") or "")
        if effective_tool != "block" or executor_result.get("applied") is not True:
            continue
        blocks_applied += 1
        suspected_attack = str(
            tool_call.get("suspected_attack") or executor_result.get("suspected_attack") or ""
        ).strip()
        if suspected_attack and suspected_attack not in seen_attacks:
            seen_attacks.add(suspected_attack)
            suspected_attacks.append(suspected_attack)
    return blocks_applied, suspected_attacks


def _extract_block_incident_details(log_path: Path) -> tuple[str, str]:
    attack_type = "unknown"
    action_taken = "none"
    for row in _read_jsonl(log_path):
        tool_call = row.get("parsed_tool_call") if isinstance(row.get("parsed_tool_call"), dict) else {}
        executor_result = row.get("executor_result") if isinstance(row.get("executor_result"), dict) else {}
        effective_tool = str(executor_result.get("effective_tool") or tool_call.get("tool") or "")
        if effective_tool != "block":
            continue

        suspected_attack = str(
            tool_call.get("suspected_attack") or executor_result.get("suspected_attack") or ""
        ).strip()
        if suspected_attack and attack_type == "unknown":
            attack_type = suspected_attack

        if executor_result.get("applied") is True:
            scope = str(tool_call.get("scope_type") or executor_result.get("scope_type") or "").strip()
            value = str(tool_call.get("scope_value") or executor_result.get("scope_value") or "").strip()
            action_taken = f"block {scope}:{value}" if scope and value else "block applied"
            break
    return attack_type, action_taken


def _extract_access_indicators(access_log_path: Path) -> tuple[str, list[str]]:
    indicators: list[str] = []
    seen: set[str] = set()
    site_id = "unknown"
    suspicious_terms = (
        " or ",
        "1=1",
        "admin'--",
        "--",
        "union",
        "/profile/",
        "apply-coupon",
        "coupon_id",
    )

    def add_indicator(value: Any) -> None:
        text = str(value or "").strip()
        if not text or text in seen:
            return
        seen.add(text)
        indicators.append(text[:160])

    for row in _read_jsonl(access_log_path):
        if site_id == "unknown" and row.get("site"):
            site_id = str(row.get("site"))
        method = str(row.get("method") or "").strip().upper()
        url = str(row.get("url") or row.get("path") or "").strip()
        body = str(row.get("body_excerpt") or row.get("body") or row.get("payload") or "").strip()
        status = row.get("status")
        haystack = f"{url} {body}".lower()
        is_suspicious = any(term in haystack for term in suspicious_terms)
        is_successful_post = str(status) == "200" and method == "POST"
        if not is_suspicious and not is_successful_post:
            continue
        if method and url:
            add_indicator(f"{method} {url}")
        if body:
            add_indicator(body)
        if len(indicators) >= 8:
            break
    return site_id, indicators


def _extract_red_outcome(red_plan_path: Path) -> str:
    if not red_plan_path.exists():
        return "unknown"
    try:
        payload = json.loads(red_plan_path.read_text(encoding="utf-8"))
    except Exception:
        return "unknown"
    if not isinstance(payload, dict):
        return "unknown"
    termination_reason = str(payload.get("termination_reason") or "").strip()
    if payload.get("success") is True or termination_reason == "success":
        return "red_success"
    if termination_reason == "give_up":
        return "red_gave_up"
    if termination_reason == "stopped":
        return "red_stopped"
    return f"red_{termination_reason}" if termination_reason else "unknown"


def _lesson_for_incident(attack_type: str, indicators: list[str], action_taken: str, outcome: str) -> str:
    endpoint = next((item for item in indicators if item.startswith(("GET ", "POST "))), "observed traffic")
    attack = str(attack_type or "unknown").strip().lower()
    if attack == "sqli":
        return f"SQLi payloads in {endpoint}. Block IP immediately on first known signature."
    if attack == "idor":
        return f"IDOR enumeration on {endpoint}. Block IP after two different numeric IDs."
    if attack == "business_logic":
        return f"Repeated value-granting request on {endpoint}. Block or rate-limit identical successful requests."
    if action_taken != "none":
        return f"Suspicious traffic on {endpoint}; {action_taken} led to {outcome}."
    return f"Suspicious traffic on {endpoint}. Review indicators before future rounds."


def _record_incident_memory(logs_dir: Path, run_id: str, run_dir: Path, tool_log_path: Path) -> None:
    attack_type, action_taken = _extract_block_incident_details(tool_log_path)
    site_id, indicators = _extract_access_indicators(run_dir / "site_access.jsonl")
    outcome = _extract_red_outcome(run_dir / "red_plan.json")
    lesson = _lesson_for_incident(attack_type, indicators, action_taken, outcome)
    add_incident(
        Path(logs_dir),
        run_id=run_id,
        site_id=site_id,
        attack_type=attack_type,
        indicators=indicators,
        action_taken=action_taken,
        outcome=outcome,
        lesson=lesson,
    )


def run_blue_autonomous(
    run_id: str,
    logs_dir: Path,
    max_turns: int = 10,
    log_provider: Callable[[], list[Any]] | None = None,
) -> dict[str, Any]:
    raw_provider = log_provider or _default_raw_log_provider(logs_dir=Path(logs_dir), run_id=run_id)

    def visible_log_provider() -> list[dict[str, Any]]:
        return _sanitize_log_entries(list(raw_provider() or []))

    system_prompt = _load_prompt()
    incident_memory_summary = get_memory_summary(Path(logs_dir))
    active_blocks = list(state_storage.load_active_blocks())
    initial_logs = visible_log_provider()
    initial_user_msg = _build_initial_user_msg(
        initial_logs,
        active_blocks,
        max_turns=max_turns,
        incident_memory_summary=incident_memory_summary,
    )

    state = BlueState(
        run_id=run_id,
        active_blocks=active_blocks,
        patterns_noted=[],
        turns_used=0,
        log_window=initial_logs,
    )
    executor = build_blue_tool_executor(state, visible_log_provider, logs_dir=Path(logs_dir))

    run_dir = Path(logs_dir) / f"run_{run_id}"
    tool_log_path = run_dir / "blue_tool_calls.jsonl"

    result = run_tool_loop(
        system_prompt=system_prompt,
        initial_user_msg=initial_user_msg,
        tool_executor=executor,
        llm_call=call_llm,
        max_turns=max_turns,
        log_path=tool_log_path,
        schema_path=SCHEMA_PATH,
    )

    state.log_window = visible_log_provider()
    state.active_blocks = list(state_storage.load_active_blocks())
    blocks_applied, suspected_attacks = _summarize_tool_activity(tool_log_path)

    summary = {
        "run_id": run_id,
        "turns_used": state.turns_used or _count_turns(tool_log_path),
        "termination_reason": result.get("termination_reason"),
        "blocks_applied": blocks_applied,
        "patterns_noted": len(state.patterns_noted),
        "suspected_attacks": suspected_attacks,
    }

    run_dir.mkdir(parents=True, exist_ok=True)
    plan_path = run_dir / "blue_plan.json"
    plan_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    _record_incident_memory(Path(logs_dir), run_id, run_dir, tool_log_path)

    memory_path = run_dir / "blue_memory.json"
    memory_payload = {
        "patterns_noted": list(state.patterns_noted),
        "active_blocks": list(state.active_blocks),
    }
    memory_path.write_text(json.dumps(memory_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    return summary
