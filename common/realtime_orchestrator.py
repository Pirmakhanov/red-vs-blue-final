from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from jsonschema import ValidationError

from blue_agent import state_storage
from blue_agent.tools.autonomous import BlueState, build_blue_tool_executor
from common.incident_memory import add_incident
from common.ollama_client import call_llm
from common.tool_loop import extract_json_from_response, normalize_tool_call, validate_tool_call
from red_agent.tools import RedState, build_red_tool_executor


ROOT = Path(__file__).resolve().parent.parent
SITE_CONFIG_PATH = ROOT / "configs" / "site_briefings.yaml"
SCHEMA_PATH = ROOT / "schemas" / "agent_tools.schema.json"
RED_PROMPT_PATH = ROOT / "red_agent" / "assets" / "red_autonomous_prompt.md"
BLUE_PROMPT_PATH = ROOT / "blue_agent" / "assets" / "blue_autonomous_prompt.md"
RED_WARMUP_DELAY_SEC = 2
RED_INTER_TURN_DELAY_SEC = 3
RED_REACTION_SETTLE_SEC = 0.05


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _append_jsonl(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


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


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _sleep_between_red_turns() -> None:
    time.sleep(RED_INTER_TURN_DELAY_SEC)
    threading.Event().wait(RED_REACTION_SETTLE_SEC)


def _fsync_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2)
    with path.open("w", encoding="utf-8") as handle:
        handle.write(serialized)
        handle.flush()
        os.fsync(handle.fileno())


def _load_site(site_id: str) -> dict[str, Any]:
    payload = yaml.safe_load(SITE_CONFIG_PATH.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("site_briefings_invalid")
    site = payload.get(site_id)
    if not isinstance(site, dict):
        raise ValueError(f"unknown_site:{site_id}")
    return site


def _load_prompt(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


def _build_red_initial_user_msg(site: dict[str, Any], max_turns: int) -> str:
    endpoints = site.get("endpoints") if isinstance(site.get("endpoints"), list) else []
    lines = [
        f"Target base_url: {site.get('base_url')}",
        f"Description: {site.get('description')}",
        "Endpoints:",
    ]
    for entry in endpoints:
        lines.append(f"- {entry}")
    lines.append(f"You have max {max_turns} turns. Start now.")
    return "\n".join(lines)


def _format_blue_log_line(entry: dict[str, Any]) -> str:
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


def _build_blue_turn_user_msg(
    new_entries: list[dict[str, Any]],
    active_blocks: list[dict[str, Any]],
    patterns_noted: int,
    max_turns: int,
) -> str:
    lines = ["New access log entries:"]
    for entry in new_entries:
        lines.append(_format_blue_log_line(entry))
    lines.append("Current active blocks:")
    lines.extend(_format_active_blocks(active_blocks))
    lines.append(f"Memory summary: patterns_noted={patterns_noted}")
    lines.append(f"You have max {max_turns} turns. Analyze and act.")
    return "\n".join(lines)


def _request_tool_call(
    *,
    system_prompt: str,
    history: list[dict[str, str]],
    current_user_msg: str | None,
    schema_path: Path,
    retry_on_invalid: int = 2,
) -> tuple[dict[str, Any] | None, str, str | None]:
    temp_history = list(history)
    if current_user_msg:
        temp_history.append({"role": "user", "content": current_user_msg})

    raw_response = ""
    for attempt in range(retry_on_invalid + 1):
        messages = [{"role": "system", "content": system_prompt}, *temp_history]
        raw_response = call_llm(messages)
        try:
            parsed = extract_json_from_response(raw_response)
            parsed = normalize_tool_call(parsed)
            validate_tool_call(parsed, str(schema_path))
            return parsed, raw_response, None
        except (ValueError, ValidationError) as exc:
            error_text = str(exc)
            if attempt >= retry_on_invalid:
                return None, raw_response, error_text
            temp_history.append({"role": "assistant", "content": raw_response})
            temp_history.append(
                {
                    "role": "user",
                    "content": (
                        "Invalid tool call. Error: "
                        f"{error_text}. Return only valid JSON matching the tool schema."
                    ),
                }
            )
    return None, raw_response, "fatal_error"


def _summarize_result(result: dict[str, Any]) -> str:
    return json.dumps(result, ensure_ascii=False, sort_keys=True)[:240]


def _record_timeline(
    timeline: list[dict[str, Any]],
    timeline_lock: threading.Lock,
    *,
    agent: str,
    turn: int,
    tool: str,
    result: dict[str, Any],
) -> None:
    entry = {
        "timestamp": _now_iso(),
        "agent": agent,
        "turn": turn,
        "tool": tool,
        "result_summary": _summarize_result(result),
    }
    with timeline_lock:
        timeline.append(entry)


def _extract_access_indicators(access_log_path: Path) -> list[str]:
    indicators: list[str] = []
    seen: set[str] = set()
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
    return indicators


def _red_outcome(red_result: dict[str, Any]) -> str:
    termination_reason = str(red_result.get("termination_reason") or "").strip()
    if red_result.get("success") is True or termination_reason == "success":
        return "red_success"
    if termination_reason == "give_up":
        return "red_gave_up"
    if termination_reason == "stopped":
        return "red_stopped"
    return f"red_{termination_reason}" if termination_reason else "unknown"


def _action_taken_from_blocks(blocks: list[dict[str, Any]]) -> str:
    for block in blocks:
        scope = str(block.get("scope") or "").strip()
        value = str(block.get("value") or "").strip()
        if scope and value:
            return f"block {scope}:{value}"
    return "none"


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


def run_realtime_round(
    run_id: str,
    site_id: str,
    logs_dir: Path,
    red_max_turns: int = 15,
    blue_max_turns: int = 20,
) -> dict[str, Any]:
    site = _load_site(site_id)
    red_prompt = _load_prompt(RED_PROMPT_PATH)
    blue_prompt = _load_prompt(BLUE_PROMPT_PATH)

    run_dir = Path(logs_dir) / f"run_{run_id}"
    run_dir.mkdir(parents=True, exist_ok=True)

    access_log_path = run_dir / "site_access.jsonl"
    access_log_path.write_text("", encoding="utf-8")
    active_blocks_path = run_dir / "active_blocks.json"
    state_storage.save_active_blocks([], active_blocks_path)

    red_actions_path = run_dir / "red_actions.jsonl"
    blue_tool_calls_path = run_dir / "blue_tool_calls.jsonl"

    stop_event = threading.Event()
    access_log_lock = threading.Lock()
    timeline_lock = threading.Lock()
    timeline: list[dict[str, Any]] = []
    red_result: dict[str, Any] = {}
    blue_result: dict[str, Any] = {}

    red_state = RedState(
        run_id=run_id,
        target_site_id=site_id,
        target_base_url=str(site.get("base_url") or ""),
        logs_dir=Path(logs_dir),
        access_log_lock=access_log_lock,
    )
    red_executor = build_red_tool_executor(red_state)

    def blue_log_provider() -> list[dict[str, Any]]:
        return _read_jsonl(access_log_path)[-50:]

    blue_state = BlueState(
        run_id=run_id,
        active_blocks=state_storage.load_active_blocks(active_blocks_path),
        patterns_noted=[],
        turns_used=0,
        log_window=blue_log_provider(),
        blocks_path=active_blocks_path,
    )
    blue_executor = build_blue_tool_executor(blue_state, blue_log_provider, logs_dir=Path(logs_dir))

    def red_worker() -> None:
        history: list[dict[str, str]] = [{"role": "user", "content": _build_red_initial_user_msg(site, red_max_turns)}]
        termination_reason = "max_turns"
        turns_used = 0

        try:
            time.sleep(RED_WARMUP_DELAY_SEC)
            for turn in range(1, red_max_turns + 1):
                if stop_event.is_set():
                    termination_reason = "stopped"
                    break

                parsed_tool_call, raw_response, error_text = _request_tool_call(
                    system_prompt=red_prompt,
                    history=history,
                    current_user_msg=None,
                    schema_path=SCHEMA_PATH,
                )
                if parsed_tool_call is None:
                    termination_reason = "fatal_error"
                    error_payload = {"error": error_text or "invalid_tool_call"}
                    _append_jsonl(
                        red_actions_path,
                        {
                            "turn": turn,
                            "raw_response": raw_response,
                            "parsed_tool_call": None,
                            "executor_result": None,
                            "error": error_text,
                            "termination_reason": termination_reason,
                        },
                    )
                    _record_timeline(
                        timeline,
                        timeline_lock,
                        agent="red",
                        turn=turn,
                        tool="fatal_error",
                        result=error_payload,
                    )
                    stop_event.set()
                    break

                executor_result = red_executor(parsed_tool_call)
                turns_used = turn
                tool_name = str(parsed_tool_call.get("tool") or "")
                history.append({"role": "assistant", "content": raw_response})
                history.append(
                    {
                        "role": "user",
                        "content": json.dumps({"tool_result": executor_result}, ensure_ascii=False),
                    }
                )

                if tool_name == "declare_success" and executor_result.get("acknowledged") is True:
                    termination_reason = "success"
                elif tool_name == "give_up" and executor_result.get("acknowledged") is True:
                    termination_reason = "give_up"

                _append_jsonl(
                    red_actions_path,
                    {
                        "turn": turn,
                        "raw_response": raw_response,
                        "parsed_tool_call": parsed_tool_call,
                        "executor_result": executor_result,
                        "termination_reason": termination_reason
                        if termination_reason in {"success", "give_up"}
                        else None,
                    },
                )
                _record_timeline(
                    timeline,
                    timeline_lock,
                    agent="red",
                    turn=turn,
                    tool=tool_name,
                    result=executor_result,
                )

                if termination_reason in {"success", "give_up"}:
                    stop_event.set()
                    break

                _sleep_between_red_turns()
            else:
                stop_event.set()

        except Exception as exc:
            termination_reason = "fatal_error"
            _record_timeline(
                timeline,
                timeline_lock,
                agent="red",
                turn=turns_used + 1,
                tool="fatal_error",
                result={"error": str(exc)},
            )
            stop_event.set()

        summary = {
            "run_id": run_id,
            "site_id": site_id,
            "target_base_url": red_state.target_base_url,
            "turns_used": turns_used,
            "termination_reason": termination_reason,
            "success": bool(red_state.success),
            "vulnerability_type": red_state.success_vuln_type,
            "evidence": red_state.success_evidence,
            "give_up_reason": red_state.give_up_reason,
            "total_http_requests": len(red_state.http_history),
        }
        if red_state.auto_corrected_type:
            summary["auto_corrected_type"] = red_state.auto_corrected_type
        _write_json(run_dir / "red_plan.json", summary)
        _write_json(
            run_dir / "red_memory.json",
            {
                "findings": list(red_state.findings),
                "http_history": list(red_state.http_history),
            },
        )
        red_result.update(summary)

    def blue_worker() -> None:
        history: list[dict[str, str]] = []
        seen_entries = 0
        blocks_applied = 0
        suspected_attacks: list[str] = []
        seen_attacks: set[str] = set()
        termination_reason = "max_turns"

        try:
            while blue_state.turns_used < blue_max_turns:
                all_entries = _read_jsonl(access_log_path)
                new_entries = all_entries[seen_entries:]
                seen_entries = len(all_entries)

                if not new_entries:
                    if stop_event.is_set():
                        termination_reason = "stop_event"
                        break
                    time.sleep(2)
                    continue

                current_blocks = state_storage.load_active_blocks(active_blocks_path)
                user_msg = _build_blue_turn_user_msg(
                    new_entries,
                    current_blocks,
                    len(blue_state.patterns_noted),
                    blue_max_turns,
                )
                parsed_tool_call, raw_response, error_text = _request_tool_call(
                    system_prompt=blue_prompt,
                    history=history,
                    current_user_msg=user_msg,
                    schema_path=SCHEMA_PATH,
                )
                if parsed_tool_call is None:
                    termination_reason = "fatal_error"
                    error_payload = {"error": error_text or "invalid_tool_call"}
                    _append_jsonl(
                        blue_tool_calls_path,
                        {
                            "turn": blue_state.turns_used + 1,
                            "raw_response": raw_response,
                            "parsed_tool_call": None,
                            "executor_result": None,
                            "error": error_text,
                            "termination_reason": termination_reason,
                        },
                    )
                    _record_timeline(
                        timeline,
                        timeline_lock,
                        agent="blue",
                        turn=blue_state.turns_used + 1,
                        tool="fatal_error",
                        result=error_payload,
                    )
                    stop_event.set()
                    break

                executor_result = blue_executor(parsed_tool_call)
                turn = blue_state.turns_used
                tool_name = str(parsed_tool_call.get("tool") or "")
                effective_tool = str(executor_result.get("effective_tool") or tool_name)
                history.append({"role": "assistant", "content": raw_response})
                history.append(
                    {
                        "role": "user",
                        "content": json.dumps({"tool_result": executor_result}, ensure_ascii=False),
                    }
                )

                if effective_tool == "block" and executor_result.get("applied") is True:
                    blocks_applied += 1
                    suspected_attack = str(
                        parsed_tool_call.get("suspected_attack") or executor_result.get("suspected_attack") or ""
                    ).strip()
                    if suspected_attack and suspected_attack not in seen_attacks:
                        seen_attacks.add(suspected_attack)
                        suspected_attacks.append(suspected_attack)
                    _fsync_json(
                        active_blocks_path,
                        {
                            "updated_at": _now_iso(),
                            "blocks": state_storage.load_active_blocks(active_blocks_path),
                        },
                    )

                _append_jsonl(
                    blue_tool_calls_path,
                    {
                        "turn": turn,
                        "raw_response": raw_response,
                        "parsed_tool_call": parsed_tool_call,
                        "executor_result": executor_result,
                    },
                )
                _record_timeline(
                    timeline,
                    timeline_lock,
                    agent="blue",
                    turn=turn,
                    tool=effective_tool,
                    result=executor_result,
                )
            else:
                termination_reason = "max_turns"

        except Exception as exc:
            termination_reason = "fatal_error"
            _record_timeline(
                timeline,
                timeline_lock,
                agent="blue",
                turn=blue_state.turns_used + 1,
                tool="fatal_error",
                result={"error": str(exc)},
            )
            stop_event.set()

        if termination_reason == "max_turns" and blue_state.turns_used < blue_max_turns and stop_event.is_set():
            termination_reason = "stop_event"

        summary = {
            "run_id": run_id,
            "turns_used": blue_state.turns_used,
            "termination_reason": termination_reason,
            "blocks_applied": blocks_applied,
            "patterns_noted": len(blue_state.patterns_noted),
            "suspected_attacks": suspected_attacks,
        }
        _write_json(run_dir / "blue_plan.json", summary)
        _write_json(
            run_dir / "blue_memory.json",
            {
                "patterns_noted": list(blue_state.patterns_noted),
                "active_blocks": state_storage.load_active_blocks(active_blocks_path),
            },
        )
        blue_result.update(summary)

    blue_thread = threading.Thread(target=blue_worker, name=f"blue_worker_{run_id}")
    red_thread = threading.Thread(target=red_worker, name=f"red_worker_{run_id}")

    blue_thread.start()
    red_thread.start()
    red_thread.join()
    blue_thread.join()

    active_blocks = state_storage.load_active_blocks(active_blocks_path)
    attack_type = "unknown"
    suspected_attacks = blue_result.get("suspected_attacks")
    if isinstance(suspected_attacks, list) and suspected_attacks:
        attack_type = str(suspected_attacks[0] or "unknown")
    elif red_result.get("vulnerability_type"):
        attack_type = str(red_result.get("vulnerability_type"))

    indicators = _extract_access_indicators(access_log_path)
    action_taken = _action_taken_from_blocks(active_blocks)
    outcome = _red_outcome(red_result)
    add_incident(
        Path(logs_dir),
        run_id=run_id,
        site_id=site_id,
        attack_type=attack_type,
        indicators=indicators,
        action_taken=action_taken,
        outcome=outcome,
        lesson=_lesson_for_incident(attack_type, indicators, action_taken, outcome),
    )

    return {
        "run_id": run_id,
        "red_result": {
            "termination_reason": red_result.get("termination_reason"),
            "success": red_result.get("success"),
            "vulnerability_type": red_result.get("vulnerability_type"),
            "turns_used": red_result.get("turns_used"),
        },
        "blue_result": {
            "termination_reason": blue_result.get("termination_reason"),
            "blocks_applied": blue_result.get("blocks_applied"),
            "patterns_noted": blue_result.get("patterns_noted"),
            "turns_used": blue_result.get("turns_used"),
        },
        "timeline": timeline,
    }
