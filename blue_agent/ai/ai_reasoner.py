from __future__ import annotations

from typing import Any

from blue_agent.ai.ai_client import AIClient
from blue_agent.log_reader import LogEvent


_FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "ai_root_cause": {"type": "string"},
        "ai_impact": {"type": "string"},
        "why_not_firewall": {"type": "string"},
        "ai_confidence": {"type": "number"},
        "ai_notes": {"type": "string"},
        "ai_recommended_block": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "scope": {"type": "string"},
                "ttl_seconds": {"type": "number"},
                "reason": {"type": "string"},
                "value": {"type": ["string", "null"]},
            },
            "required": ["scope", "ttl_seconds", "reason", "value"],
        },
    },
    "required": [
        "ai_root_cause",
        "ai_impact",
        "why_not_firewall",
        "ai_confidence",
        "ai_notes",
        "ai_recommended_block",
    ],
}

_CHAIN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "ai_narrative": {"type": "string"},
        "ai_kill_chain_steps": {
            "type": "array",
            "items": {"type": "string"},
        },
    },
    "required": ["ai_narrative", "ai_kill_chain_steps"],
}

_PATCH_PLAN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "target_file_hint": {"type": "string"},
        "fix_steps": {"type": "array", "items": {"type": "string"}},
        "tests_to_add": {"type": "array", "items": {"type": "string"}},
        "logging_to_add": {"type": "array", "items": {"type": "string"}},
        "rollback_risks": {"type": "array", "items": {"type": "string"}},
        "expected_after_fix": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "target_file_hint",
        "fix_steps",
        "tests_to_add",
        "logging_to_add",
        "rollback_risks",
        "expected_after_fix",
    ],
}


def _safe_float(value: Any, default: float = 0.7) -> float:
    try:
        num = float(value)
    except Exception:
        return default
    if num < 0.0:
        return 0.0
    if num > 1.0:
        return 1.0
    return num


def _safe_list_of_str(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        text = str(item).strip()
        if text:
            out.append(text)
    return out


def build_ai_payload(
    finding: dict[str, Any],
    evidence_lines: list[str],
    chain_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ctx = chain_context or {}
    return {
        "finding_type": finding.get("type"),
        "severity": finding.get("severity"),
        "target_hint": finding.get("target_hint"),
        "confidence": finding.get("confidence"),
        "evidence_lines": evidence_lines[:10],
        "chain_context": ctx,
        "context": {
            "user_id": ctx.get("user_id"),
            "object_id": ctx.get("object_id"),
            "owner_match": ctx.get("owner_match"),
            "session_id": ctx.get("session_id"),
            "ip": ctx.get("ip"),
        },
    }


def _extract_evidence_lines(
    finding: dict[str, Any],
    evidence_map: dict[int, LogEvent],
) -> tuple[list[str], dict[str, Any]]:
    lines: list[str] = []
    context: dict[str, Any] = {
        "ip": None,
        "user_id": None,
        "session_id": None,
        "object_id": None,
        "owner_match": None,
    }
    for ev_ref in finding.get("evidence", []):
        line_id = ev_ref.get("line_id")
        if not isinstance(line_id, int):
            continue
        ev = evidence_map.get(line_id)
        if ev is None:
            continue
        lines.append(ev.raw_line[:260])
        if not context["ip"] and ev.ip:
            context["ip"] = ev.ip
        if not context["user_id"] and ev.user_id:
            context["user_id"] = ev.user_id
        if not context["session_id"] and ev.session_id:
            context["session_id"] = ev.session_id
        if not context["object_id"] and ev.object_id:
            context["object_id"] = ev.object_id
        if context["owner_match"] is None and ev.owner_match is not None:
            context["owner_match"] = ev.owner_match
    return lines, context


def explain_finding(
    finding: dict[str, Any],
    evidence: list[str],
    client: AIClient,
    chain_ctx: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload = build_ai_payload(finding=finding, evidence_lines=evidence, chain_context=chain_ctx)
    response = client.complete_json(
        task="finding",
        payload=payload,
        schema=_FINDING_SCHEMA,
        system_prompt=(
            "Return strict JSON only for incident explanation. "
            "Include why firewall alone is insufficient and an actionable block recommendation."
        ),
    )
    block = response.get("ai_recommended_block")
    if not isinstance(block, dict):
        block = {"scope": "ip", "ttl_seconds": 600, "reason": "ai_recommendation:fallback"}
    ttl_raw = block.get("ttl_seconds", 600)
    try:
        ttl = max(1, int(ttl_raw))
    except Exception:
        ttl = 600
    block["ttl_seconds"] = ttl
    block["scope"] = str(block.get("scope", "ip"))
    block["reason"] = str(block.get("reason", "ai_recommendation"))
    value = block.get("value")
    if value is not None:
        block["value"] = str(value)

    return {
        "ai_root_cause": str(response.get("ai_root_cause", "")),
        "ai_impact": str(response.get("ai_impact", "")),
        "why_not_firewall": str(response.get("why_not_firewall", "")),
        "ai_confidence": _safe_float(response.get("ai_confidence"), 0.7),
        "ai_notes": str(response.get("ai_notes", "")),
        "ai_recommended_block": block,
    }


def build_chain_narrative(chain: dict[str, Any], client: AIClient) -> dict[str, Any]:
    steps = chain.get("steps", [])
    stage_labels: list[str] = []
    if isinstance(steps, list):
        for step in steps:
            if not isinstance(step, dict):
                continue
            stage = str(step.get("stage", "")).strip()
            if stage:
                stage_labels.append(stage)

    payload = {
        "chain_id": chain.get("chain_id"),
        "group_key": chain.get("group_key"),
        "chain_context": {"stages": stage_labels},
        "finding_type": "chain",
        "severity": "medium",
    }
    response = client.complete_json(
        task="chain",
        payload=payload,
        schema=_CHAIN_SCHEMA,
        system_prompt=(
            "Return strict JSON only for attack chain narrative and kill-chain stage list."
        ),
    )
    narrative = str(response.get("ai_narrative", "")).strip()
    if not narrative:
        narrative = f"Observed chain: {' -> '.join(stage_labels) if stage_labels else 'unknown'}."
    kill_chain_steps = _safe_list_of_str(response.get("ai_kill_chain_steps"))
    if not kill_chain_steps:
        kill_chain_steps = stage_labels
    return {
        "ai_narrative": narrative,
        "ai_kill_chain_steps": kill_chain_steps,
    }


def build_patch_plan(
    finding: dict[str, Any],
    evidence: list[str],
    chain_ctx: dict[str, Any] | None,
    client: AIClient,
) -> dict[str, Any]:
    payload = {
        "finding_type": finding.get("type"),
        "severity": finding.get("severity"),
        "target_hint": finding.get("target_hint"),
        "marker": finding.get("marker"),
        "site": finding.get("site"),
        "chain_context": chain_ctx or {},
        "evidence_lines": evidence[:10],
    }
    response = client.complete_json(
        task="patch_plan",
        payload=payload,
        schema=_PATCH_PLAN_SCHEMA,
        system_prompt=(
            "Return strict JSON only for secure patch planning. "
            "Keep steps deterministic and merge-safe."
        ),
    )
    target_hint = str(response.get("target_file_hint") or finding.get("target_hint") or "")
    return {
        "target_file_hint": target_hint,
        "fix_steps": _safe_list_of_str(response.get("fix_steps")),
        "tests_to_add": _safe_list_of_str(response.get("tests_to_add")),
        "logging_to_add": _safe_list_of_str(response.get("logging_to_add")),
        "rollback_risks": _safe_list_of_str(response.get("rollback_risks")),
        "expected_after_fix": _safe_list_of_str(response.get("expected_after_fix")),
    }


def enrich_findings(
    findings: list[dict[str, Any]],
    evidence_map: dict[int, LogEvent],
    client: AIClient,
) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for finding in findings:
        item = dict(finding)
        evidence_lines, context = _extract_evidence_lines(item, evidence_map)
        ai_fields = explain_finding(item, evidence=evidence_lines, chain_ctx=context, client=client)
        item.update(ai_fields)
        enriched.append(item)
    return enriched


def enrich_chains(chains: list[dict[str, Any]], client: AIClient) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for chain in chains:
        item = dict(chain)
        ai_fields = build_chain_narrative(item, client=client)
        item.update(ai_fields)
        out.append(item)
    return out
