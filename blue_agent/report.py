from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_severity(value: Any) -> str:
    text = str(value or "").strip().lower()
    mapping = {
        "critical": "CRITICAL",
        "high": "HIGH",
        "medium": "MEDIUM",
        "low": "LOW",
        "info": "LOW",
    }
    return mapping.get(text, "LOW")


def normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    target_hint = str(finding.get("target_hint") or "")
    marker = finding.get("marker")
    return {
        "type": finding.get("type", "unknown"),
        "severity": normalize_severity(finding.get("severity")),
        "confidence": float(finding.get("confidence", 0.0)),
        "evidence": finding.get("evidence", []),
        "why_not_firewall": finding.get("why_not_firewall", ""),
        "recommended_fix": finding.get("recommended_fix", ""),
        "target_hint": target_hint,
        "marker": marker,
        "site": finding.get("site"),
        "chain_id": finding.get("chain_id"),
        "ai_root_cause": finding.get("ai_root_cause"),
        "ai_impact": finding.get("ai_impact"),
        "ai_recommended_block": finding.get("ai_recommended_block"),
        "ai_confidence": finding.get("ai_confidence"),
        "ai_notes": finding.get("ai_notes"),
    }


def normalize_chain(chain: dict[str, Any]) -> dict[str, Any]:
    return {
        "chain_id": chain.get("chain_id"),
        "group_key": chain.get("group_key"),
        "steps": chain.get("steps", []),
        "ai_narrative": chain.get("ai_narrative"),
        "ai_kill_chain_steps": chain.get("ai_kill_chain_steps", []),
    }


def build_report_payload(
    run_id: str,
    log_path: str,
    events_processed: int,
    findings: list[dict[str, Any]],
    chains: list[dict[str, Any]],
    skipped: list[dict[str, Any]],
    log_sources_used: list[str] | None = None,
    log_sources_missing: list[str] | None = None,
    ai_enabled: bool = False,
    ai_provider: str | None = None,
    ai_model: str | None = None,
    ai_provider_requested: str | None = None,
    ai_provider_used: str | None = None,
    ai_error: dict[str, Any] | None = None,
    ai_fallback_used: bool = False,
    memory_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    normalized = [normalize_finding(f) for f in findings]
    normalized_chains = [normalize_chain(c) for c in chains]
    by_type = Counter(f["type"] for f in normalized)
    by_severity = Counter(f["severity"] for f in normalized)

    return {
        "schema_version": "v1",
        "run_id": run_id,
        "generated_at": now_iso(),
        "log": {
            "path": log_path,
            "events_processed": events_processed,
            "sources_used": list(log_sources_used or []),
            "sources_missing": list(log_sources_missing or []),
        },
        "summary": {
            "findings_count": len(normalized),
            "by_type": dict(by_type),
            "by_severity": dict(by_severity),
            "chains_count": len(normalized_chains),
            "skipped_count": len(skipped),
            "log_sources_used": list(log_sources_used or []),
            "log_sources_missing": list(log_sources_missing or []),
            "ai_enabled": bool(ai_enabled),
            "ai_provider": ai_provider_used or ai_provider,
            "ai_provider_requested": ai_provider_requested or ai_provider,
            "ai_provider_used": ai_provider_used or ai_provider,
            "ai_error": ai_error,
            "ai_fallback_used": bool(ai_fallback_used),
            "ai_model": ai_model,
            "memory": memory_summary or {},
        },
        "findings": normalized,
        "chains": normalized_chains,
        "skipped": skipped,
    }


def write_report(
    out_dir: str | Path,
    payload: dict[str, Any],
    filename: str = "blue_report.json",
) -> Path:
    out_path = Path(out_dir) / filename
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_path
