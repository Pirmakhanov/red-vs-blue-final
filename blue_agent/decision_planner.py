from __future__ import annotations

import json
import os
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blue_agent.ai.ai_client import AIClient
from blue_agent.config import AISettings, get_ai_settings
from blue_agent.log_reader import LogEvent
from blue_agent.response.engine import ResponseEngine


SCHEMA_VERSION = "1.0.0"
DECISION_PROMPT_PATH = Path(__file__).resolve().parent / "assets" / "blue_decision_prompt.md"
ALLOWED_ACTIONS = {"monitor", "block"}
ALLOWED_SCOPES = {"ip", "user_id", "session_id", "endpoint", "none"}


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    return value in {"1", "true", "yes", "y", "on"}


def _severity_rank(value: str | None) -> int:
    mapping = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    if not value:
        return 0
    return mapping.get(value.strip().lower(), 0)


def _resolve_plan_path(out_dir: Path) -> Path:
    return out_dir / "blue_plan.json"


def _resolve_decisions_path(out_dir: Path) -> Path:
    return out_dir / "blue_decisions.jsonl"


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _append_jsonl(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def _decision_block_action(
    finding: dict[str, Any],
    events_by_line: dict[int, LogEvent],
) -> dict[str, Any] | None:
    actions = _candidate_block_actions(finding, events_by_line)
    return actions[0] if actions else None


def _candidate_block_actions(
    finding: dict[str, Any],
    events_by_line: dict[int, LogEvent],
) -> list[dict[str, Any]]:
    context = ResponseEngine._context_from_finding(finding, events_by_line)
    engine = ResponseEngine(store=None)  # type: ignore[arg-type]
    actions = engine._actions_for_finding(finding, context)  # pylint: disable=protected-access
    return actions if actions else []


def _decision_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "chosen_action": {"type": "string", "enum": sorted(ALLOWED_ACTIONS)},
            "reason": {"type": "string"},
            "verify_needed": {"type": "boolean"},
            "patch_candidate_needed": {"type": "boolean"},
            "preferred_scope": {"type": "string"},
        },
        "required": [
            "chosen_action",
            "reason",
            "verify_needed",
            "patch_candidate_needed",
            "preferred_scope",
        ],
    }


def _load_decision_prompt() -> str:
    try:
        text = DECISION_PROMPT_PATH.read_text(encoding="utf-8")
    except Exception:
        return "Return strict JSON only."
    return text.strip() or "Return strict JSON only."


def _resolve_decision_ai_settings() -> AISettings:
    base = get_ai_settings(stage="detect")
    enabled = _env_bool("BLUE_DECISION_AI_ENABLE", False)
    model_override = os.getenv("BLUE_DECISION_AI_MODEL", "").strip()
    return replace(
        base,
        enabled=enabled,
        model=model_override or base.model,
        stage="decision",
    )


def _sanitize_memory_summary(memory_summary: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(memory_summary, dict):
        return {}
    return {
        "memory_hits": int(memory_summary.get("memory_hits", 0) or 0),
        "incidents_count": int(memory_summary.get("incidents_count", 0) or 0),
    }


def _extract_evidence_lines(
    finding: dict[str, Any],
    events_by_line: dict[int, LogEvent],
    max_lines: int = 6,
) -> list[str]:
    lines: list[str] = []
    for ev_ref in finding.get("evidence", []):
        line_id = ev_ref.get("line_id")
        if not isinstance(line_id, int):
            continue
        ev = events_by_line.get(line_id)
        if ev is None:
            continue
        lines.append(ev.raw_line[:240])
        if len(lines) >= max_lines:
            break
    return lines


def _build_decision_payload(
    *,
    finding: dict[str, Any],
    events_by_line: dict[int, LogEvent],
    memory_summary: dict[str, Any] | None,
    allowed_actions: list[str],
    candidate_actions: list[dict[str, Any]],
) -> dict[str, Any]:
    context = ResponseEngine._context_from_finding(finding, events_by_line)
    candidate_scopes = []
    for action in candidate_actions:
        scope = str(action.get("scope") or "").strip()
        if scope and scope not in candidate_scopes:
            candidate_scopes.append(scope)
    return {
        "finding": {
            "type": finding.get("type"),
            "severity": finding.get("severity"),
            "site": finding.get("site"),
            "target_hint": finding.get("target_hint"),
            "confidence": finding.get("confidence"),
            "evidence_count": len(finding.get("evidence") or []),
        },
        "evidence_lines": _extract_evidence_lines(finding, events_by_line),
        "memory_summary": _sanitize_memory_summary(memory_summary),
        "block_context": {
            "candidate_scopes": candidate_scopes,
            "candidate_count": len(candidate_actions),
            "context": {
                "ip": context.get("ip"),
                "user_id": context.get("user_id"),
                "session_id": context.get("session_id"),
                "endpoint": context.get("endpoint"),
            },
        },
        "allowed_actions": list(allowed_actions),
        "allowed_scopes": sorted(ALLOWED_SCOPES),
    }


def _validate_ai_decision(
    payload: dict[str, Any],
    *,
    allowed_actions: list[str],
    candidate_actions: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    chosen_action = str(payload.get("chosen_action") or "").strip().lower()
    if chosen_action not in allowed_actions:
        return None
    reason = str(payload.get("reason") or "").strip()
    if not reason:
        return None
    verify_needed = payload.get("verify_needed")
    patch_candidate_needed = payload.get("patch_candidate_needed")
    if not isinstance(verify_needed, bool) or not isinstance(patch_candidate_needed, bool):
        return None
    preferred_scope = str(payload.get("preferred_scope") or "").strip().lower()
    if preferred_scope not in ALLOWED_SCOPES:
        return None

    if chosen_action == "block":
        if not candidate_actions:
            return None
        candidate_scopes = {str(action.get("scope") or "").strip() for action in candidate_actions}
        if preferred_scope not in candidate_scopes:
            return None
    else:
        if preferred_scope != "none":
            return None
        if verify_needed or patch_candidate_needed:
            return None

    return {
        "chosen_action": chosen_action,
        "reason": reason,
        "verify_needed": verify_needed,
        "patch_candidate_needed": patch_candidate_needed,
        "preferred_scope": preferred_scope,
    }


@dataclass
class Decision:
    decision_id: str
    scenario: str
    severity: str
    action: str
    block: dict[str, Any] | None
    patch_candidate: bool
    verify: bool
    reason: str
    evidence_len: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "scenario": self.scenario,
            "severity": self.severity,
            "action": self.action,
            "block": self.block,
            "patch_candidate": self.patch_candidate,
            "verify": self.verify,
            "reason": self.reason,
            "evidence_len": self.evidence_len,
        }


class BlueDecisionPlanner:
    def __init__(self, *, run_id: str, out_dir: Path):
        self.run_id = run_id
        self.out_dir = out_dir

    def plan(
        self,
        findings: list[dict[str, Any]],
        events_by_line: dict[int, LogEvent],
        memory_summary: dict[str, Any] | None,
        *,
        log_sources_used: list[str] | None = None,
        log_sources_missing: list[str] | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        decisions: list[Decision] = []
        memory_hits = int((memory_summary or {}).get("memory_hits", 0) or 0)
        ai_settings = _resolve_decision_ai_settings()
        ai_client = AIClient(ai_settings) if ai_settings.enabled else None
        ai_prompt = _load_decision_prompt() if ai_client else ""
        ai_schema = _decision_schema()

        for idx, finding in enumerate(findings, start=1):
            finding_type = str(finding.get("type") or "unknown").strip()
            severity = str(finding.get("severity") or "low").strip().lower()
            evidence = finding.get("evidence")
            evidence_len = len(evidence) if isinstance(evidence, list) else 0

            sev_rank = _severity_rank(severity)
            candidate_actions = _candidate_block_actions(finding, events_by_line)
            block_action = candidate_actions[0] if candidate_actions else None
            allowed_actions = ["monitor"]
            if sev_rank >= _severity_rank("medium") and block_action:
                allowed_actions.append("block")
            action = "monitor"
            patch_candidate = False
            verify = False
            reason_parts: list[str] = []

            if sev_rank >= _severity_rank("medium") and block_action:
                action = "block"
                reason_parts.append("severity>=medium")
                if sev_rank >= _severity_rank("high"):
                    patch_candidate = True
                    verify = True
                    reason_parts.append("severity>=high")
            elif sev_rank >= _severity_rank("medium"):
                reason_parts.append("severity>=medium_no_block_context")
            else:
                reason_parts.append("severity<medium_monitor")

            if evidence_len >= 3 and action == "block":
                patch_candidate = True
                verify = True
                reason_parts.append("evidence>=3")

            if memory_hits > 0 and action == "block":
                patch_candidate = True
                verify = True
                reason_parts.append("memory_hits>0")

            if ai_client is not None:
                payload = _build_decision_payload(
                    finding=finding,
                    events_by_line=events_by_line,
                    memory_summary=memory_summary,
                    allowed_actions=allowed_actions,
                    candidate_actions=candidate_actions,
                )
                ai_choice = None
                try:
                    raw = ai_client.complete_json(
                        task="decision",
                        payload=payload,
                        schema=ai_schema,
                        system_prompt=ai_prompt,
                    )
                    if isinstance(raw, dict):
                        ai_choice = _validate_ai_decision(
                            raw,
                            allowed_actions=allowed_actions,
                            candidate_actions=candidate_actions,
                        )
                except Exception:
                    ai_choice = None

                if ai_choice:
                    action = ai_choice["chosen_action"]
                    reason_parts = [ai_choice["reason"]]
                    if action == "block":
                        preferred_scope = ai_choice["preferred_scope"]
                        block_action = None
                        for candidate in candidate_actions:
                            if str(candidate.get("scope") or "").strip() == preferred_scope:
                                block_action = candidate
                                break
                        patch_candidate = bool(ai_choice["patch_candidate_needed"])
                        verify = bool(ai_choice["verify_needed"])
                    else:
                        block_action = None
                        patch_candidate = False
                        verify = False

            decisions.append(
                Decision(
                    decision_id=f"decision_{idx:03d}",
                    scenario=finding_type,
                    severity=severity,
                    action=action,
                    block=block_action,
                    patch_candidate=patch_candidate,
                    verify=verify,
                    reason=";".join(reason_parts),
                    evidence_len=evidence_len,
                )
            )

        plan = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "generated_at": iso_now(),
            "inputs": {
                "findings_count": len(findings),
                "memory_hits": memory_hits,
                "log_sources_used": list(log_sources_used or []),
                "log_sources_missing": list(log_sources_missing or []),
            },
            "summary": {
                "monitor": sum(1 for d in decisions if d.action == "monitor"),
                "block": sum(1 for d in decisions if d.action == "block"),
                "patch_candidate": sum(1 for d in decisions if d.patch_candidate),
                "verify": sum(1 for d in decisions if d.verify),
            },
            "decisions": [d.to_dict() for d in decisions],
        }

        plan_path = _resolve_plan_path(self.out_dir)
        _write_json(plan_path, plan)

        decisions_payloads: list[dict[str, Any]] = []
        for d in decisions:
            decisions_payloads.append(
                {
                    "schema_version": SCHEMA_VERSION,
                    "ts": iso_now(),
                    "run_id": self.run_id,
                    **d.to_dict(),
                }
            )

        decisions_path = _resolve_decisions_path(self.out_dir)
        if not decisions_payloads:
            _append_jsonl(
                decisions_path,
                {
                    "schema_version": SCHEMA_VERSION,
                    "ts": iso_now(),
                    "run_id": self.run_id,
                    "decision_id": "no_findings",
                    "scenario": "none",
                    "severity": "info",
                    "action": "monitor",
                    "block": None,
                    "patch_candidate": False,
                    "verify": False,
                    "reason": "no_findings",
                    "evidence_len": 0,
                },
            )
        else:
            for payload in decisions_payloads:
                _append_jsonl(decisions_path, payload)

        return plan, decisions_payloads


def block_actions_from_decisions(decisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    actions: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for decision in decisions:
        if decision.get("action") != "block":
            continue
        action = decision.get("block")
        if isinstance(action, dict):
            scope = str(action.get("scope") or "")
            value = str(action.get("value") or "")
            key = (scope, value)
            if scope and value and key not in seen:
                seen.add(key)
                actions.append(action)
    return actions
