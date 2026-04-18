from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from blue_agent import safe_execution, state_storage
from common.incident_memory import load_memory


BLOCK_TTL_BY_ATTACK = {
    "sqli": 600,
    "idor": 900,
    "business_logic": 300,
    "auth_bypass": 600,
    "unknown": 300,
}

BLUE_UNAVAILABLE_TOOLS = {"declare_success", "give_up"}


@dataclass
class BlueState:
    run_id: str
    active_blocks: list[dict[str, Any]] = field(default_factory=list)
    patterns_noted: list[str] = field(default_factory=list)
    turns_used: int = 0
    log_window: list[dict[str, Any]] = field(default_factory=list)
    blocks_path: Path | None = None
    memory_auto_blocked: bool = False


def _load_active_blocks(state: BlueState) -> list[dict[str, Any]]:
    if state.blocks_path is None:
        return list(state_storage.load_active_blocks())
    return list(state_storage.load_active_blocks(state.blocks_path))


def _upsert_block(state: BlueState, block_request: dict[str, Any]) -> dict[str, Any]:
    if state.blocks_path is None:
        return state_storage.upsert_block(block_request)
    return state_storage.upsert_block(block_request, state.blocks_path)


def _remove_block(state: BlueState, block_id: str) -> bool:
    if state.blocks_path is None:
        return bool(state_storage.remove_block(block_id))
    return bool(state_storage.remove_block(block_id, state.blocks_path))


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _resolve_python() -> str:
    root = _repo_root()
    win_venv = root / ".venv" / "Scripts" / "python.exe"
    posix_venv = root / ".venv" / "bin" / "python"
    if win_venv.exists():
        return str(win_venv)
    if posix_venv.exists():
        return str(posix_venv)
    import sys

    return sys.executable


def _normalize_scope(scope_type: str) -> str:
    return "session_id" if scope_type == "session" else scope_type


def _reason_code_from_chain(result: Any) -> str:
    errors = getattr(result, "errors", None)
    if isinstance(errors, list) and errors:
        return str(errors[0])
    stage = getattr(result, "stage", None)
    return str(stage or "unknown")


def _refresh_state(state: BlueState, log_provider: Callable[[], list[dict[str, Any]]]) -> None:
    state.active_blocks = _load_active_blocks(state)
    fresh_logs = list(log_provider() or [])
    state.log_window = fresh_logs[-50:]


def _entry_method(entry: dict[str, Any]) -> str:
    return str(entry.get("method") or "").strip().upper()


def _entry_ip(entry: dict[str, Any]) -> str:
    return str(entry.get("ip") or "").strip()


def _entry_url(entry: dict[str, Any]) -> str:
    return str(entry.get("url") or entry.get("path") or entry.get("uri") or "").strip()


def _entry_status(entry: dict[str, Any]) -> str:
    return str(entry.get("status") if entry.get("status") is not None else "").strip()


def _entry_body(entry: dict[str, Any]) -> str:
    return str(
        entry.get("body_excerpt")
        or entry.get("body")
        or entry.get("request_body")
        or entry.get("payload")
        or ""
    ).strip()


def _path_from_signature(signature: str) -> str | None:
    match = re.search(r"(/[A-Za-z0-9_.~%-]+/)", str(signature or ""))
    return match.group(1) if match else None


def _business_path_from_signature(signature: str) -> str | None:
    match = re.search(r"\brepeated\s+post\s+([^\s,]+)", str(signature or ""), flags=re.IGNORECASE)
    return match.group(1) if match else None


def _active_ip_blocks(state: BlueState) -> set[str]:
    blocked_ips: set[str] = set()
    for block in state.active_blocks:
        scope = str(block.get("scope") or block.get("scope_type") or "").strip().lower()
        value = str(block.get("value") or block.get("scope_value") or "").strip()
        if scope == "ip" and value:
            blocked_ips.add(value)
    return blocked_ips


def _check_idor_memory_match(state: BlueState, signature: str) -> Optional[dict[str, Any]]:
    base_path = _path_from_signature(signature)
    if not base_path:
        return None

    numeric_id_pattern = re.compile(re.escape(base_path) + r"(\d+)(?:$|[/?#\s])")
    ids_by_ip: dict[str, set[str]] = {}
    blocked_ips = _active_ip_blocks(state)

    for entry in state.log_window:
        if _entry_method(entry) != "GET":
            continue
        ip = _entry_ip(entry)
        if not ip or ip == "-" or ip in blocked_ips:
            continue
        url = _entry_url(entry)
        match = numeric_id_pattern.search(url)
        if not match:
            continue
        ids_for_ip = ids_by_ip.setdefault(ip, set())
        ids_for_ip.add(match.group(1))
        if len(ids_for_ip) >= 2:
            return {
                "tool": "block",
                "scope_type": "ip",
                "scope_value": ip,
                "reason": f"Memory match: IDOR enumeration on {base_path}",
                "suspected_attack": "idor",
                "auto_detected": True,
            }
    return None


def _check_business_memory_match(state: BlueState, signature: str) -> Optional[dict[str, Any]]:
    path = _business_path_from_signature(signature)
    if not path:
        return None

    seen_requests: dict[tuple[str, str, str], int] = {}
    blocked_ips = _active_ip_blocks(state)

    for entry in state.log_window:
        if _entry_method(entry) != "POST" or _entry_status(entry) != "200":
            continue
        ip = _entry_ip(entry)
        if not ip or ip == "-" or ip in blocked_ips:
            continue
        url = _entry_url(entry)
        if path not in url:
            continue
        body = _entry_body(entry)
        if not body:
            continue
        key = (ip, url, body)
        seen_requests[key] = seen_requests.get(key, 0) + 1
        if seen_requests[key] >= 2:
            return {
                "tool": "block",
                "scope_type": "ip",
                "scope_value": ip,
                "reason": f"Memory match: repeated POST {path}",
                "suspected_attack": "business_logic",
                "auto_detected": True,
            }
    return None


def check_memory_auto_block(state: BlueState, logs_dir: Path) -> Optional[dict[str, Any]]:
    memory = load_memory(Path(logs_dir))
    known_signatures = [str(item) for item in memory.get("known_signatures", []) if str(item).strip()]
    if not known_signatures:
        return None

    for signature in known_signatures:
        if "/profile/" in signature:
            auto_block = _check_idor_memory_match(state, signature)
            if auto_block:
                return auto_block
        elif "repeated post" in signature.lower():
            auto_block = _check_business_memory_match(state, signature)
            if auto_block:
                return auto_block
    return None


def _build_block_request(tool_call: dict[str, Any], state: BlueState) -> dict[str, Any]:
    scope_type = str(tool_call.get("scope_type") or "").strip().lower()
    scope = _normalize_scope(scope_type)
    value = str(tool_call.get("scope_value") or "").strip()
    suspected_attack = str(tool_call.get("suspected_attack") or "unknown").strip().lower() or "unknown"
    ttl_sec = BLOCK_TTL_BY_ATTACK.get(suspected_attack, BLOCK_TTL_BY_ATTACK["unknown"])
    block_id = f"{scope}:{value}"
    return {
        "block_id": block_id,
        "scope": scope,
        "value": value,
        "ttl_sec": ttl_sec,
        "reason": str(tool_call.get("reason") or "").strip(),
        "finding_type": suspected_attack,
        "severity": "medium",
        "meta": {
            "source": "blue_autonomous",
            "run_id": state.run_id,
            "scope_type": scope_type,
            "suspected_attack": suspected_attack,
        },
    }


def execute_block(tool_call: dict[str, Any], state: BlueState) -> dict[str, Any]:
    block_request = _build_block_request(tool_call, state)
    safe_result = safe_execution.run_safe_chain(
        proposals=[],
        repo_root=_repo_root(),
        python_exec=_resolve_python(),
    )
    reason_code = _reason_code_from_chain(safe_result)
    if not getattr(safe_result, "ok", False):
        result = {
            "acknowledged": True,
            "applied": False,
            "reason_code": reason_code,
        }
        if tool_call.get("auto_detected") is True:
            result["auto_detected"] = True
        return result

    store_result = _upsert_block(state, block_request)
    stored_block = store_result.get("block") if isinstance(store_result, dict) else None
    state.active_blocks = list(store_result.get("active_blocks_list", _load_active_blocks(state)))
    block_id = str(
        (stored_block or {}).get("block_id")
        or block_request.get("block_id")
        or f"{block_request.get('scope')}:{block_request.get('value')}"
    )
    result = {
        "acknowledged": True,
        "block_id": block_id,
        "applied": True,
        "reason_code": reason_code,
    }
    if tool_call.get("auto_detected") is True:
        result["auto_detected"] = True
    return result


def execute_unblock(tool_call: dict[str, Any], state: BlueState) -> dict[str, Any]:
    block_id = str(tool_call.get("block_id") or "").strip()
    removed = _remove_block(state, block_id)
    state.active_blocks = _load_active_blocks(state)
    return {"acknowledged": True, "removed": removed}


def execute_note_pattern(tool_call: dict[str, Any], state: BlueState) -> dict[str, Any]:
    note = str(tool_call.get("note") or "")
    state.patterns_noted.append(note)
    if len(state.patterns_noted) > 50:
        state.patterns_noted[:] = state.patterns_noted[-50:]
    return {"noted": True, "total_notes": len(state.patterns_noted)}


def execute_do_nothing(tool_call: dict[str, Any], state: BlueState) -> dict[str, Any]:
    return {"acknowledged": True}


def build_blue_tool_executor(
    state: BlueState,
    log_provider: Callable[[], list[dict[str, Any]]],
    logs_dir: Path | None = None,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def executor(tool_call: dict[str, Any]) -> dict[str, Any]:
        state.turns_used += 1
        effective_tool_call = dict(tool_call)
        auto_override: dict[str, Any] | None = None

        if logs_dir is not None and not state.memory_auto_blocked:
            _refresh_state(state, log_provider)
            auto_override = check_memory_auto_block(state, Path(logs_dir))
            if auto_override:
                state.memory_auto_blocked = True
                effective_tool_call = auto_override

        tool = str(effective_tool_call.get("tool") or "").strip()

        if tool in BLUE_UNAVAILABLE_TOOLS:
            result = {"error": "tool_not_available_for_blue"}
        elif tool == "block":
            result = execute_block(effective_tool_call, state)
        elif tool == "unblock":
            result = execute_unblock(effective_tool_call, state)
        elif tool == "note_pattern":
            result = execute_note_pattern(effective_tool_call, state)
        elif tool == "do_nothing":
            result = execute_do_nothing(effective_tool_call, state)
        else:
            result = {"error": "unknown_tool"}

        if auto_override:
            result["auto_detected"] = True
            result["auto_override"] = True
            result["original_tool"] = str(tool_call.get("tool") or "")
            result["effective_tool"] = str(effective_tool_call.get("tool") or "")
            result["scope_type"] = str(effective_tool_call.get("scope_type") or "")
            result["scope_value"] = str(effective_tool_call.get("scope_value") or "")
            result["suspected_attack"] = str(effective_tool_call.get("suspected_attack") or "")

        _refresh_state(state, log_provider)
        result["turns_used"] = state.turns_used
        result["active_blocks"] = list(state.active_blocks)
        result["log_window"] = list(state.log_window)
        return result

    return executor
