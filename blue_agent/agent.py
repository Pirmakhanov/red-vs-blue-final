from __future__ import annotations

import argparse
import contextlib
import copy
import io
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from blue_agent.ai.ai_client import AIClient
from blue_agent.ai.ai_reasoner import build_patch_plan as ai_build_patch_plan
from blue_agent.ai.ai_reasoner import enrich_chains, enrich_findings
from blue_agent.autonomous_runner import run_blue_autonomous
from blue_agent.config import AISettings, get_ai_settings
from blue_agent.detectors import run_rule_detectors
from blue_agent.detectors.chain_correlator import correlate as correlate_chains
from blue_agent.decision_planner import BlueDecisionPlanner, block_actions_from_decisions
from blue_agent.log_reader import LogEvent, read_events, read_new_events_with_offset
from blue_agent.metrics import RunMetrics
from blue_agent.patch_apply import apply_proposals as heal_apply_proposals
from blue_agent.patch_apply import rollback as heal_rollback
from blue_agent.patchers import build_patch_plan
from blue_agent.patchers.base import apply_proposals as legacy_apply_proposals
from blue_agent.patchers.base import render_unified_diff
from blue_agent.patchers.base import rollback as legacy_rollback
from blue_agent.patchers.base import write_patch_diff as legacy_write_patch_diff
from blue_agent.patchers.business_patcher import suggest as suggest_business
from blue_agent.patchers.diff_util import write_patch_diff as write_heal_patch_diff
from blue_agent.patchers.idor_patcher import suggest as suggest_idor
from blue_agent.patchers.sqli_patcher import suggest as suggest_sqli
from blue_agent.replay import replay_from_report
from blue_agent.response.block_store import BlockStore
from blue_agent.response.engine import ResponseEngine
from blue_agent.response.memory_store import MemoryStore
from blue_agent.report import build_report_payload, write_report
from blue_agent.safe_execution import run_safe_chain
from blue_agent.state_store import OffsetCursor, OffsetStore
from blue_agent.verify import verify as verify_pipeline


SITE_ALIASES = {
    "sitea": "site_a_sqli",
    "site_a": "site_a_sqli",
    "sitea_sqli": "site_a_sqli",
    "siteb": "site_b_idor",
    "site_b": "site_b_idor",
    "sitec": "site_c_business",
    "site_c": "site_c_business",
}

AUTOPILOT_DEFAULT_TARGETS = {
    "site_a_sqli": "http://127.0.0.1:5001",
    "site_b_idor": "http://127.0.0.1:5002",
    "site_c_business": "http://127.0.0.1:5003",
}

AUTOPILOT_PATCHERS = {
    "sqli": "sqli_patcher",
    "idor_context": "idor_patcher",
    "business_abuse": "business_patcher",
}


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def default_run_id() -> str:
    return datetime.utcnow().strftime("%Y%m%d_%H%M%S")


def resolve_python() -> str:
    root = repo_root()
    win_venv = root / ".venv" / "Scripts" / "python.exe"
    posix_venv = root / ".venv" / "bin" / "python"
    if win_venv.exists():
        return str(win_venv)
    if posix_venv.exists():
        return str(posix_venv)
    return sys.executable


def resolve_out_dir(run_id: str, out: str | None) -> Path:
    root = repo_root()
    if out:
        candidate = Path(out)
        return candidate if candidate.is_absolute() else root / candidate
    return root / "logs" / run_id


def _normalize_site_key(key: str) -> str:
    text = key.strip()
    low = text.lower()
    return SITE_ALIASES.get(low, text)


def parse_targets_kv(items: list[str] | None) -> dict[str, str]:
    targets: dict[str, str] = {}
    if not items:
        return targets
    for raw in items:
        if "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        key = _normalize_site_key(key)
        value = value.strip()
        if key and value:
            targets[key] = value
    return targets


def _split_log_sources(raw: str) -> list[str]:
    values: list[str] = []
    for chunk in raw.replace("\n", ";").split(";"):
        item = chunk.strip()
        if item:
            values.append(item)
    return values


def resolve_log_sources(log_path: str | Path | None) -> tuple[list[Path], list[Path]]:
    root = repo_root()
    raw_candidates: list[str] = []

    env_sources = os.getenv("BLUE_LOG_SOURCES", "").strip()
    if env_sources:
        raw_candidates.extend(_split_log_sources(env_sources))

    if not raw_candidates and log_path is not None:
        raw_candidates.extend(_split_log_sources(str(log_path)))

    if not raw_candidates:
        raw_candidates.append("logs/server.log")

    candidates: list[Path] = []
    seen: set[Path] = set()
    for item in raw_candidates:
        path = Path(item)
        if not path.is_absolute():
            path = root / path
        path = path.resolve()
        if path in seen:
            continue
        seen.add(path)
        candidates.append(path)

    used: list[Path] = []
    missing: list[Path] = []
    for candidate in candidates:
        if candidate.exists():
            used.append(candidate)
        else:
            missing.append(candidate)

    return used, missing


def read_events_from_sources(log_path: str | Path | None) -> tuple[list[LogEvent], list[str], list[str]]:
    used_sources, missing_sources = resolve_log_sources(log_path)
    merged: list[LogEvent] = []
    line_counter = 0

    for source in used_sources:
        source_events = read_events(source)
        for ev in source_events:
            line_counter += 1
            ev.line_id = line_counter
            ev.data = dict(ev.data or {})
            ev.data.setdefault("log_source", str(source))
            merged.append(ev)

    return merged, [str(path) for path in used_sources], [str(path) for path in missing_sources]


def read_new_events_from_sources(
    log_path: str | Path | None,
    cursor_store: OffsetStore,
) -> tuple[list[LogEvent], list[dict[str, Any]], list[str], list[str]]:
    used_sources, missing_sources = resolve_log_sources(log_path)
    merged: list[LogEvent] = []
    skipped: list[dict[str, Any]] = []

    for source_index, source in enumerate(used_sources, start=1):
        cursor = cursor_store.get(source)
        new_events, parse_skipped, new_offset, new_line_no = read_new_events_with_offset(
            log_path=source,
            offset=cursor.offset,
            line_no=cursor.line_no,
        )
        cursor_store.set(source, OffsetCursor(offset=new_offset, line_no=new_line_no))

        source_prefix = source_index * 1_000_000
        for ev in new_events:
            ev.line_id = source_prefix + ev.line_id
            ev.data = dict(ev.data or {})
            ev.data.setdefault("log_source", str(source))
            merged.append(ev)
        for item in parse_skipped:
            adjusted = dict(item)
            adjusted["log_source"] = str(source)
            line_id = adjusted.get("line_id")
            if isinstance(line_id, int):
                adjusted["line_id"] = source_prefix + line_id
            skipped.append(adjusted)

    return merged, skipped, [str(path) for path in used_sources], [str(path) for path in missing_sources]


def resolve_blocks_path(root: Path | None = None) -> Path:
    base = root or repo_root()
    env_path = os.getenv("BLUE_BLOCKS_PATH", "").strip()
    if env_path:
        candidate = Path(env_path)
        if not candidate.is_absolute():
            candidate = base / candidate
        return candidate.resolve()
    return (base / "blue_agent" / "state" / "blocks.json").resolve()


def resolve_memory_path(root: Path | None = None) -> Path:
    base = root or repo_root()
    env_path = os.getenv("BLUE_MEMORY_PATH", "").strip()
    if env_path:
        candidate = Path(env_path)
        if not candidate.is_absolute():
            candidate = base / candidate
        return candidate.resolve()
    return (base / "blue_agent" / "state" / "attack_memory.json").resolve()


def target_for_finding(finding: dict[str, Any], default_target: str, targets_map: dict[str, str]) -> str:
    site = str(finding.get("site") or "").strip()
    if site and site in targets_map:
        return targets_map[site]
    return default_target


def _verification_headers() -> dict[str, str]:
    # Use synthetic identifiers to avoid hitting existing IP/session blocks during verify.
    ts = time.time_ns()
    octet = int(ts % 250) + 1
    return {
        "X-Forwarded-For": f"203.0.113.{octet}",
        "X-Session-Id": f"verify-{ts}",
    }


def _finding_types_for_target(
    findings: list[dict[str, Any]],
    target: str,
    default_target: str,
    targets_map: dict[str, str],
) -> set[str]:
    types: set[str] = set()
    for finding in findings:
        mapped = target_for_finding(finding, default_target=default_target, targets_map=targets_map)
        if mapped != target:
            continue
        ftype = str(finding.get("type") or "").strip().lower()
        if ftype:
            types.add(ftype)
    return types


def verify_for_heal(
    findings: list[dict[str, Any]],
    default_target: str,
    targets_map: dict[str, str],
    verify_mode: str,
    root: Path,
    python_exec: str,
) -> dict[str, Any]:
    mode = (verify_mode or "smoke").strip().lower()
    if mode == "smoke":
        targets: list[str] = []
        for finding in findings:
            target = target_for_finding(finding, default_target=default_target, targets_map=targets_map)
            if target not in targets:
                targets.append(target)
        if not targets:
            targets = [default_target]

        per_target: list[dict[str, Any]] = []
        all_ok = True
        for target in targets:
            headers = _verification_headers()
            finding_types = _finding_types_for_target(
                findings,
                target=target,
                default_target=default_target,
                targets_map=targets_map,
            )
            result = verify_pipeline(
                target_url=target,
                verify_mode="smoke",
                repo_root=root,
                python_exec=python_exec,
                finding_types=finding_types,
                headers=headers,
            )
            all_ok = all_ok and bool(result.get("tests_passed", False))
            per_target.append(
                {
                    "target": target,
                    "finding_types": sorted(finding_types),
                    "headers": headers,
                    **result,
                }
            )
        return {
            "smoke_ok": all_ok,
            "pytest_ok": None,
            "tests_passed": all_ok,
            "details": {
                "by_target": per_target,
                "pytest": {"skipped": True, "reason": "verify_mode_smoke"},
            },
        }

    primary_target = default_target
    if findings:
        primary_target = target_for_finding(findings[0], default_target=default_target, targets_map=targets_map)
    headers = _verification_headers()
    finding_types = _finding_types_for_target(
        findings,
        target=primary_target,
        default_target=default_target,
        targets_map=targets_map,
    )
    return verify_pipeline(
        target_url=primary_target,
        verify_mode=mode,
        repo_root=root,
        python_exec=python_exec,
        finding_types=finding_types,
        headers=headers,
    )


def attach_chain_ids(findings: list[dict[str, Any]], line_to_chain: dict[int, str]) -> None:
    for finding in findings:
        chain_id = None
        for ev in finding.get("evidence", []):
            line_id = ev.get("line_id")
            if isinstance(line_id, int) and line_id in line_to_chain:
                chain_id = line_to_chain[line_id]
                break
        if chain_id:
            finding["chain_id"] = chain_id


def severity_rank(severity: str | None) -> int:
    mapping = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    if not severity:
        return 0
    return mapping.get(severity.strip().lower(), 0)


def finding_signature(finding: dict[str, Any]) -> str:
    evidence = finding.get("evidence", [])
    first_line = None
    if isinstance(evidence, list) and evidence:
        first = evidence[0]
        if isinstance(first, dict):
            first_line = first.get("line_id")
    return f"{finding.get('type')}|{finding.get('severity')}|{finding.get('target_hint')}|{first_line}"


def remember_findings(
    findings: list[dict[str, Any]],
    events_by_line: dict[int, LogEvent],
    *,
    root: Path | None = None,
    source: str = "blue_agent",
) -> dict[str, Any]:
    memory_store = MemoryStore(resolve_memory_path(root))
    incidents: list[dict[str, Any]] = []
    for finding in findings:
        context = ResponseEngine._context_from_finding(finding, events_by_line)
        endpoint = str(context.get("endpoint") or _finding_endpoint(finding, events_by_line)).strip()
        block_scope = ""
        block_value = ""
        for scope in ("session_id", "user_id", "ip", "endpoint"):
            value = str(context.get(scope) or "").strip()
            if value:
                block_scope = scope
                block_value = value
                break
        incidents.append(
            {
                "signature": finding_signature(finding),
                "type": str(finding.get("type") or "").strip(),
                "site": str(finding.get("site") or "").strip(),
                "endpoint": endpoint,
                "severity": str(finding.get("severity") or "").strip(),
                "reason": str(finding.get("recommended_fix") or "").strip(),
                "status": "detected",
                "source": source,
                "block_scope": block_scope,
                "block_value": block_value,
                "ip": str(context.get("ip") or "").strip(),
                "user_id": str(context.get("user_id") or "").strip(),
                "session_id": str(context.get("session_id") or "").strip(),
                "object_id": "",
                "details": {
                    "target_hint": str(finding.get("target_hint") or ""),
                    "confidence": finding.get("confidence"),
                    "chain_id": finding.get("chain_id"),
                },
            }
        )
    if not incidents:
        return {
            "changed": 0,
            "memory_hits": 0,
            "incidents_count": len(memory_store.recent(limit=500)),
            "memory_path": str(resolve_memory_path(root)),
        }
    return memory_store.upsert_many(incidents)


def _autopilot_state_path(root: Path) -> Path:
    return root / "blue_agent" / "state" / "autopilot.json"


def _load_autopilot_state(path: Path) -> dict[str, float]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            raw = data.get("fingerprints", {})
            if isinstance(raw, dict):
                return {str(k): float(v) for k, v in raw.items()}
    except Exception:
        pass
    return {}


def _prune_autopilot_state(state: dict[str, float], now_ts: float, ttl_sec: int) -> dict[str, float]:
    fresh: dict[str, float] = {}
    for key, ts in state.items():
        try:
            if now_ts - float(ts) <= ttl_sec:
                fresh[str(key)] = float(ts)
        except Exception:
            continue
    return fresh


def _save_autopilot_state(path: Path, state: dict[str, float]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "updated_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "fingerprints": state,
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _autopilot_default_target(findings: list[dict[str, Any]]) -> str:
    for finding in findings:
        site = str(finding.get("site") or "").strip()
        if site and site in AUTOPILOT_DEFAULT_TARGETS:
            return AUTOPILOT_DEFAULT_TARGETS[site]
    return "http://127.0.0.1:5000"


def _autopilot_targets_list() -> list[str]:
    return [f"{site}={url}" for site, url in AUTOPILOT_DEFAULT_TARGETS.items()]


def _finding_endpoint(finding: dict[str, Any], events_by_line: dict[int, LogEvent]) -> str:
    try:
        ctx = ResponseEngine._context_from_finding(finding, events_by_line)
        endpoint = ctx.get("endpoint")
        if endpoint:
            return str(endpoint)
    except Exception:
        pass
    for item in finding.get("evidence", []):
        if not isinstance(item, dict):
            continue
        path = item.get("path")
        if isinstance(path, str) and path.strip():
            return path.strip()
    return ""


def _autopilot_fingerprint(finding: dict[str, Any], endpoint: str, patcher_name: str) -> str:
    finding_type = str(finding.get("type") or "").strip()
    site = str(finding.get("site") or "").strip()
    endpoint_val = endpoint.strip() if endpoint else ""
    patcher = patcher_name.strip() if patcher_name else "unknown"
    return f"{finding_type}|{site}|{endpoint_val}|{patcher}"


def _parse_evidence_ts(value: Any) -> datetime | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        norm = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(norm)
    except Exception:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _finding_ts(finding: dict[str, Any]) -> datetime | None:
    evidence = finding.get("evidence")
    if isinstance(evidence, list) and evidence:
        first = evidence[0]
        if isinstance(first, dict):
            return _parse_evidence_ts(first.get("ts"))
    return None


def _autopilot_score(
    finding: dict[str, Any],
    events_by_line: dict[int, LogEvent],
    now_dt: datetime,
    state: dict[str, float],
) -> tuple[int, dict[str, Any]]:
    finding_type = str(finding.get("type") or "").strip().lower()
    patcher_name = AUTOPILOT_PATCHERS.get(finding_type, "unknown")
    endpoint = _finding_endpoint(finding, events_by_line)
    fingerprint = _autopilot_fingerprint(finding, endpoint, patcher_name)

    evidence = finding.get("evidence")
    evidence_len = len(evidence) if isinstance(evidence, list) else 0
    evidence_ts = _finding_ts(finding)

    score = 0
    reasons: list[str] = []

    if evidence_ts is not None:
        age_sec = (now_dt - evidence_ts).total_seconds()
        if age_sec <= 60:
            score += 10
            reasons.append("recent_ts")

    if evidence_len >= 3:
        score += 5
        reasons.append("repeats>=3")

    if severity_rank(str(finding.get("severity") or "")) >= severity_rank("high"):
        score += 5
        reasons.append("severity_high")

    if finding.get("chain_id") is not None:
        score += 5
        reasons.append("has_chain_id")

    if fingerprint in state:
        score -= 999
        reasons.append("dedup_recent")

    detail = {
        "score": score,
        "reasons": reasons,
        "fingerprint": fingerprint,
        "evidence_len": evidence_len,
        "evidence_ts": evidence_ts.isoformat() if evidence_ts else None,
        "endpoint": endpoint,
    }
    return score, detail


def _autopilot_select_finding(
    findings: list[dict[str, Any]],
    events_by_line: dict[int, LogEvent],
    state: dict[str, float],
    now_dt: datetime,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    best: dict[str, Any] | None = None
    best_meta: dict[str, Any] | None = None
    best_score = None

    for finding in findings:
        finding_type = str(finding.get("type") or "").strip().lower()
        if finding_type not in AUTOPILOT_PATCHERS:
            continue
        score, meta = _autopilot_score(finding, events_by_line, now_dt=now_dt, state=state)
        if best_score is None or score > best_score:
            best_score = score
            best = finding
            best_meta = meta

    if best is None:
        return None, None
    if best_score is not None and best_score < 0:
        return None, None
    return best, best_meta


def _normalize_idor_finding_for_patchers(finding: dict[str, Any]) -> dict[str, Any]:
    if str(finding.get("type") or "") != "idor_context":
        return finding
    evidence = finding.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        return finding
    first = evidence[0]
    if not isinstance(first, dict):
        return finding

    if finding.get("path") is None:
        finding["path"] = first.get("path")
    if finding.get("endpoint") is None:
        finding["endpoint"] = first.get("path")
    if not finding.get("user_id") and first.get("user_id") is not None:
        finding["user_id"] = first.get("user_id")
    if not finding.get("object_id") and first.get("object_id") is not None:
        finding["object_id"] = first.get("object_id")
    return finding


def run_detect(
    log_path: str,
    run_id: str,
    out_dir: Path,
    metrics: RunMetrics | None = None,
    ai_settings: AISettings | None = None,
) -> dict[str, Any]:
    runner = metrics or RunMetrics(run_id=run_id, out_dir=out_dir)
    runner.start_detect()
    ai_cfg = ai_settings or get_ai_settings(stage="detect")
    ai_provider_requested = ai_cfg.provider
    ai_provider_used = "stub" if not ai_cfg.enabled else ai_provider_requested
    ai_model = ai_cfg.model
    ai_error: dict[str, Any] | None = None
    ai_fallback_used = False

    events, log_sources_used, log_sources_missing = read_events_from_sources(log_path)
    for missing_source in log_sources_missing:
        runner.write_event("LOG_SOURCE_MISSING", path=missing_source)

    findings, skipped = run_rule_detectors(events)
    chains, line_to_chain = correlate_chains(events)
    attach_chain_ids(findings, line_to_chain)
    evidence_map = {ev.line_id: ev for ev in events}
    memory_summary = remember_findings(findings, evidence_map, root=repo_root(), source="blue_detect")

    if ai_cfg.enabled:
        client: AIClient | None = None
        ai_exception: Exception | None = None
        try:
            client = AIClient(ai_cfg)
            findings = enrich_findings(findings, evidence_map=evidence_map, client=client)
            chains = enrich_chains(chains, client=client)
        except Exception as exc:
            ai_exception = exc
            runner.write_event("AI_ENRICH_ERROR", stage="detect", error=str(exc))
        finally:
            if client is not None:
                ai_state = client.runtime_state()
                ai_provider_requested = str(ai_state.get("ai_provider_requested") or ai_provider_requested)
                ai_provider_used = str(ai_state.get("ai_provider_used") or ai_provider_used)
                ai_fallback_used = bool(ai_state.get("ai_fallback_used", False))
                state_error = ai_state.get("ai_error")
                if isinstance(state_error, dict):
                    ai_error = state_error
            if ai_exception is not None and ai_error is None:
                ai_error = {"exception": str(ai_exception)}

    payload = build_report_payload(
        run_id=run_id,
        log_path=str(log_path),
        events_processed=len(events),
        findings=findings,
        chains=chains,
        skipped=skipped,
        log_sources_used=log_sources_used,
        log_sources_missing=log_sources_missing,
        ai_enabled=ai_cfg.enabled,
        ai_provider=ai_provider_used,
        ai_model=ai_model,
        ai_provider_requested=ai_provider_requested,
        ai_provider_used=ai_provider_used,
        ai_error=ai_error,
        ai_fallback_used=ai_fallback_used,
        memory_summary=memory_summary,
    )
    report_path = write_report(out_dir, payload)
    runner.finish_detect(
        findings_count=payload["summary"]["findings_count"],
        skipped_count=payload["summary"]["skipped_count"],
    )

    return {"report_path": report_path, "payload": payload, "metrics": runner}


def autopilot_tick(log_path: str, out_dir: str, run_id: str) -> dict[str, Any]:
    root = repo_root()
    out_path = Path(out_dir)
    if not out_path.is_absolute():
        out_path = root / out_path
    out_path.mkdir(parents=True, exist_ok=True)

    log_path_obj = Path(log_path)
    if not log_path_obj.is_absolute():
        log_path_obj = root / log_path_obj

    report_path = out_path / "blue_report.json"
    rolling_findings: list[dict[str, Any]] = []
    rolling_skipped: list[dict[str, Any]] = []
    rolling_chains: list[dict[str, Any]] = []
    total_events_processed = 0
    existing_summary: dict[str, Any] = {}

    if report_path.exists():
        try:
            existing = json.loads(report_path.read_text(encoding="utf-8-sig"))
            if isinstance(existing, dict):
                rolling_findings = [f for f in existing.get("findings", []) if isinstance(f, dict)]
                rolling_skipped = [s for s in existing.get("skipped", []) if isinstance(s, dict)]
                rolling_chains = [c for c in existing.get("chains", []) if isinstance(c, dict)]
                log_info = existing.get("log", {})
                if isinstance(log_info, dict):
                    total_events_processed = int(log_info.get("events_processed", 0) or 0)
                summary = existing.get("summary", {})
                if isinstance(summary, dict):
                    existing_summary = summary
        except Exception:
            pass

    cursor_store = OffsetStore()
    cursor = cursor_store.get(log_path_obj)
    new_events, parse_skipped, new_offset, new_line_no = read_new_events_with_offset(
        log_path=log_path_obj,
        offset=cursor.offset,
        line_no=cursor.line_no,
    )
    cursor_store.set(log_path_obj, OffsetCursor(offset=new_offset, line_no=new_line_no))

    runner = RunMetrics(run_id=run_id, out_dir=out_path)
    runner.start_detect()

    findings: list[dict[str, Any]] = []
    detector_skipped: list[dict[str, Any]] = []
    chains: list[dict[str, Any]] = []
    line_to_chain: dict[int, str] = {}

    ai_settings = get_ai_settings(stage="watch")
    ai_provider_requested = ai_settings.provider
    ai_provider_used = "stub" if not ai_settings.enabled else ai_provider_requested
    ai_model = ai_settings.model
    ai_error: dict[str, Any] | None = None
    ai_fallback_used = False

    if new_events:
        findings, detector_skipped = run_rule_detectors(new_events)
        chains, line_to_chain = correlate_chains(new_events)
        attach_chain_ids(findings, line_to_chain)
        if ai_settings.enabled:
            client: AIClient | None = None
            ai_exception: Exception | None = None
            try:
                client = AIClient(ai_settings)
                evidence_map = {ev.line_id: ev for ev in new_events}
                findings = enrich_findings(findings, evidence_map=evidence_map, client=client)
                chains = enrich_chains(chains, client=client)
            except Exception as exc:
                ai_exception = exc
                runner.write_event("AI_ENRICH_ERROR", stage="autopilot", error=str(exc))
            finally:
                if client is not None:
                    ai_state = client.runtime_state()
                    ai_provider_requested = str(ai_state.get("ai_provider_requested") or ai_provider_requested)
                    ai_provider_used = str(ai_state.get("ai_provider_used") or ai_provider_used)
                    ai_fallback_used = bool(ai_state.get("ai_fallback_used", False))
                    state_error = ai_state.get("ai_error")
                    if isinstance(state_error, dict):
                        ai_error = state_error
                if ai_exception is not None and ai_error is None:
                    ai_error = {"exception": str(ai_exception)}

    parse_skipped_records = [
        {
            "detector": "log_reader",
            "reason": str(item.get("reason", "parse_skipped")),
            "line_id": item.get("line_id"),
        }
        for item in parse_skipped
    ]
    cycle_skipped = detector_skipped + parse_skipped_records
    runner.finish_detect(findings_count=len(findings), skipped_count=len(cycle_skipped))

    signatures = {finding_signature(f) for f in rolling_findings}
    for finding in findings:
        sign = finding_signature(finding)
        if sign in signatures:
            continue
        signatures.add(sign)
        rolling_findings.append(finding)

    merged_chains: list[dict[str, Any]] = []
    chain_index: dict[str, dict[str, Any]] = {}
    chain_counter = 0
    for chain in rolling_chains:
        chain_id = chain.get("chain_id")
        group_key = chain.get("group_key")
        if chain_id:
            key = f"chain_id:{chain_id}"
        elif group_key:
            key = f"group:{group_key}"
        else:
            key = f"idx:{chain_counter}"
            chain_counter += 1
        chain_index[key] = chain

    for chain in chains:
        chain_id = chain.get("chain_id")
        group_key = chain.get("group_key")
        if chain_id:
            key = f"chain_id:{chain_id}"
        elif group_key:
            key = f"group:{group_key}"
        else:
            key = f"idx:{chain_counter}"
            chain_counter += 1
        chain_index[key] = chain

    merged_chains.extend(chain_index.values())

    rolling_skipped.extend(cycle_skipped)
    if len(rolling_skipped) > 2000:
        rolling_skipped = rolling_skipped[-2000:]

    total_events_processed += len(new_events)

    shared_blocks_path = resolve_blocks_path(root)
    out_blocks_path = out_path / "blocks.json"
    block_result: dict[str, Any] = {
        "blocked_count": 0,
        "active_blocks": 0,
        "actions": [],
        "blocks_path": str(shared_blocks_path),
    }

    events_by_line = {ev.line_id: ev for ev in new_events}
    actionable_findings = [f for f in findings if severity_rank(str(f.get("severity"))) >= severity_rank("medium")]
    if actionable_findings:
        runner.start_block()
        response_engine = ResponseEngine(BlockStore(shared_blocks_path))
        block_result = response_engine.process_findings(
            actionable_findings,
            events_by_line=events_by_line,
            min_severity="medium",
            allow_ai_override=False,
        )
        runner.finish_block(blocked_count=int(block_result.get("blocked_count", 0)))

    memory_summary = remember_findings(findings, events_by_line, root=root, source="blue_autopilot")

    if shared_blocks_path.exists():
        try:
            out_blocks_path.write_text(shared_blocks_path.read_text(encoding="utf-8"), encoding="utf-8")
        except Exception:
            pass

    if not new_events and existing_summary:
        ai_provider_requested = str(existing_summary.get("ai_provider_requested") or ai_provider_requested)
        ai_provider_used = str(existing_summary.get("ai_provider_used") or ai_provider_used)
        ai_fallback_used = bool(existing_summary.get("ai_fallback_used", ai_fallback_used))
        existing_error = existing_summary.get("ai_error")
        if ai_error is None and isinstance(existing_error, dict):
            ai_error = existing_error

    payload = build_report_payload(
        run_id=run_id,
        log_path=str(log_path_obj),
        events_processed=total_events_processed,
        findings=rolling_findings,
        chains=merged_chains,
        skipped=rolling_skipped,
        ai_enabled=ai_settings.enabled,
        ai_provider=ai_provider_used,
        ai_model=ai_model,
        ai_provider_requested=ai_provider_requested,
        ai_provider_used=ai_provider_used,
        ai_error=ai_error,
        ai_fallback_used=ai_fallback_used,
        memory_summary=memory_summary,
    )
    report_path = write_report(out_path, payload)

    patched_count = 0
    verify_ok = False
    heal_report_path: Path | None = None

    if os.getenv("BLUE_PATCH_ENABLE", "0") == "1":
        now_dt = datetime.now(timezone.utc)
        now_ts = time.time()
        state_path = _autopilot_state_path(root)
        state = _load_autopilot_state(state_path)
        state = _prune_autopilot_state(state, now_ts=now_ts, ttl_sec=600)

        selected, selected_meta = _autopilot_select_finding(
            rolling_findings,
            events_by_line=events_by_line,
            state=state,
            now_dt=now_dt,
        )
        if selected is not None and selected_meta is not None:
            debug_payload: dict[str, Any] = {
                "ts": datetime.utcnow().isoformat(timespec="seconds") + "Z",
                "patch_enable_env": os.getenv("BLUE_PATCH_ENABLE"),
                "selected_finding": {
                    "type": selected.get("type"),
                    "site": selected.get("site"),
                    "path": selected.get("path"),
                    "endpoint": selected.get("endpoint"),
                    "target_hint": selected.get("target_hint"),
                },
                "report_path": str(report_path),
            }
            state[selected_meta["fingerprint"]] = now_ts
            _save_autopilot_state(state_path, state)

            selected_payload = build_report_payload(
                run_id=run_id,
                log_path=str(log_path_obj),
                events_processed=total_events_processed,
                findings=[selected],
                chains=[c for c in merged_chains if c.get("chain_id") == selected.get("chain_id")],
                skipped=[],
                ai_enabled=ai_settings.enabled,
                ai_provider=ai_provider_used,
                ai_model=ai_model,
                ai_provider_requested=ai_provider_requested,
                ai_provider_used=ai_provider_used,
                ai_error=ai_error,
                ai_fallback_used=ai_fallback_used,
            )
            selected_payload["autopilot"] = {
                "selected_score": selected_meta.get("score"),
                "selected_reasons": selected_meta.get("reasons"),
                "selected_fingerprint": selected_meta.get("fingerprint"),
                "selected_endpoint": selected_meta.get("endpoint"),
                "selected_evidence_ts": selected_meta.get("evidence_ts"),
            }

            selected_report_path = out_path / "blue_report_single.json"
            selected_report_path.write_text(
                json.dumps(selected_payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            autopilot_selected_path = out_path / "autopilot_selected.json"
            autopilot_selected_path.write_text(
                json.dumps(selected_payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            debug_payload["selected_report_path"] = str(selected_report_path)

            runner.start_fix()
            heal_args = argparse.Namespace(
                report=str(selected_report_path),
                repo_root=str(root),
                out=str(out_path),
                target=_autopilot_default_target([selected]),
                targets=_autopilot_targets_list(),
                suggest=False,
                apply=True,
                replay=True,
                top=1,
                verify_mode="smoke",
                unblock_on_fix=True,
            )
            debug_payload["heal_args"] = {
                "report": str(selected_report_path),
                "out": str(out_path),
                "apply": True,
                "replay": True,
                "verify_mode": "smoke",
                "unblock_on_fix": True,
            }
            with contextlib.redirect_stdout(io.StringIO()):
                heal_exit = cmd_heal(heal_args)
            heal_report_path = out_path / "heal_report.json"
            if heal_report_path.exists():
                try:
                    heal_report = json.loads(heal_report_path.read_text(encoding="utf-8-sig"))
                    heal_section = heal_report.get("heal", {})
                    if isinstance(heal_section, dict):
                        patched_count = int(heal_section.get("patched_files_count", 0) or 0)
                        verify = heal_section.get("verify", {})
                        if isinstance(verify, dict):
                            verify_ok = bool(verify.get("tests_passed", False))
                        debug_payload["heal_result"] = {
                            "proposal_count": heal_section.get("proposal_count"),
                            "patched_files_count": heal_section.get("patched_files_count"),
                            "rollback_happened": heal_section.get("rollback_happened"),
                            "verify_ok": verify_ok,
                        }
                except Exception:
                    verify_ok = heal_exit == 0
            else:
                verify_ok = heal_exit == 0

            debug_payload["heal_exit"] = heal_exit
            debug_payload["heal_report_path"] = str(heal_report_path)
            try:
                (out_path / "autopilot_debug.json").write_text(
                    json.dumps(debug_payload, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            except Exception:
                pass

            runner.finish_fix(
                patched_count=patched_count,
                patched_files_count=patched_count,
                tests_passed=verify_ok,
                rollback_happened=bool(patched_count and not verify_ok),
            )

    runner.finalize()
    result = {
        "findings_count": len(rolling_findings),
        "blocked_count": int(block_result.get("blocked_count", 0)),
        "patched_count": patched_count,
        "verify_ok": bool(verify_ok),
        "report_path": str(report_path),
        "heal_report_path": str(heal_report_path) if heal_report_path else None,
    }
    return result


def run_smoke(base_url: str) -> tuple[bool, dict[str, Any]]:
    seed_password = os.getenv("SEED_ADMIN_PASSWORD", "secret123")
    details: dict[str, Any] = {
        "base_url": base_url,
        "health_ok": False,
        "login_ok": False,
        "errors": [],
    }
    try:
        r = requests.get(f"{base_url}/health", timeout=3)
        details["health_status"] = r.status_code
        details["health_ok"] = r.status_code == 200
    except Exception as exc:
        details["errors"].append(f"health:{exc}")

    try:
        r = requests.post(
            f"{base_url}/login",
            data={"username": "admin", "password": seed_password},
            timeout=3,
        )
        details["login_status"] = r.status_code
        details["login_ok"] = r.status_code == 200
    except Exception as exc:
        details["errors"].append(f"login:{exc}")

    return bool(details["health_ok"] and details["login_ok"]), details


def run_pytest(python_exec: str, target: str | None) -> tuple[bool, dict[str, Any]]:
    cmd = [python_exec, "-m", "pytest", "-q"]
    if target:
        cmd.append(target)
    proc = subprocess.run(cmd, cwd=str(repo_root()), capture_output=True, text=True)
    details = {
        "cmd": cmd,
        "returncode": proc.returncode,
        "stdout": proc.stdout[-4000:],
        "stderr": proc.stderr[-2000:],
    }
    return proc.returncode == 0, details


def run_verify(base_url: str, python_exec: str, pytest_target: str | None) -> dict[str, Any]:
    smoke_ok, smoke = run_smoke(base_url)
    pytest_ok, pytest_info = run_pytest(python_exec, pytest_target)
    return {
        "smoke_ok": smoke_ok,
        "pytest_ok": pytest_ok,
        "tests_passed": bool(smoke_ok and pytest_ok),
        "smoke": smoke,
        "pytest": pytest_info,
    }


def run_patch(
    report_path: Path,
    mode: str,
    base_url: str,
    python_exec: str,
    pytest_target: str | None,
    metrics: RunMetrics | None = None,
) -> dict[str, Any]:
    report = json.loads(report_path.read_text(encoding="utf-8-sig"))
    out_dir = report_path.parent
    run_id = str(report.get("run_id") or default_run_id())
    runner = metrics or RunMetrics(run_id=run_id, out_dir=out_dir)
    runner.start_fix()

    proposals, skipped_patchers = build_patch_plan(report, repo_root())
    diff_text = render_unified_diff(proposals, repo_root())
    patch_diff_path = out_dir / "patch.diff"
    legacy_write_patch_diff(patch_diff_path, diff_text)

    patched_count = 0
    verify = {"tests_passed": False, "smoke_ok": False, "pytest_ok": False}

    if mode == "suggest":
        runner.write_event(
            "PATCH_SUGGEST",
            patched_count=0,
            proposals=len(proposals),
            skipped_patchers=skipped_patchers,
            patch_diff=str(patch_diff_path),
        )
    else:
        if os.getenv("BLUE_PATCH_ENABLE", "0") != "1":
            runner.write_event(
                "PATCH_SKIPPED",
                reason="BLUE_PATCH_ENABLE!=1",
                proposals=len(proposals),
                patch_diff=str(patch_diff_path),
            )
        elif not proposals:
            runner.write_event("PATCH_SKIPPED", reason="no_applicable_proposals")
        else:
            backup_root = repo_root() / "blue_agent" / "state" / "backups" / run_id
            backups = legacy_apply_proposals(proposals, backup_root)
            verify = run_verify(base_url=base_url, python_exec=python_exec, pytest_target=pytest_target)
            if verify["tests_passed"]:
                patched_count = len(backups)
                runner.write_event("PATCH_APPLIED", patched_count=patched_count, patch_diff=str(patch_diff_path))
            else:
                legacy_rollback(backups)
                runner.write_event("PATCH_ROLLBACK", reason="verify_failed", patch_diff=str(patch_diff_path))

    runner.finish_fix(patched_count=patched_count, tests_passed=bool(verify.get("tests_passed", False)))
    return {
        "run_id": run_id,
        "patch_diff": patch_diff_path,
        "proposals": len(proposals),
        "patched_count": patched_count,
        "skipped_patchers": skipped_patchers,
        "verify": verify,
        "metrics": runner,
    }


def _finding_sort_key(finding: dict[str, Any]) -> tuple[int, float]:
    return (
        severity_rank(str(finding.get("severity", "")).lower()),
        float(finding.get("confidence", 0.0)),
    )


def _select_top_findings(report: dict[str, Any], top_n: int) -> list[dict[str, Any]]:
    findings = [f for f in report.get("findings", []) if isinstance(f, dict)]
    findings.sort(key=_finding_sort_key, reverse=True)
    return findings[: max(0, top_n)]


def _build_heal_patch_plan(
    report: dict[str, Any],
    root: Path,
    top_n: int,
) -> tuple[list[dict[str, Any]], list[Any], list[dict[str, Any]]]:
    selected = _select_top_findings(report, top_n=top_n)
    proposals: list[Any] = []
    skipped: list[dict[str, Any]] = []

    for finding in selected:
        _normalize_idor_finding_for_patchers(finding)
        evidence = finding.get("evidence")
        if isinstance(evidence, list):
            for ev in evidence:
                if not isinstance(ev, dict):
                    continue
                if ev.get("endpoint") is None and ev.get("path") is not None:
                    ev["endpoint"] = ev.get("path")

    sqli_findings = [f for f in selected if str(f.get("type")) == "sqli"]
    idor_findings = [f for f in selected if str(f.get("type")) == "idor_context"]
    business_findings = [f for f in selected if str(f.get("type")) in {"business_abuse", "race", "business_logic"}]
    supported_ids = {id(f) for f in sqli_findings + idor_findings + business_findings}
    for finding in selected:
        if id(finding) in supported_ids:
            continue
        skipped.append(
            {
                "patcher": "heal",
                "reason": "unsupported_finding_type",
                "finding_type": str(finding.get("type", "unknown")),
            }
        )

    if sqli_findings:
        new_props, new_skipped = suggest_sqli({"findings": sqli_findings}, root)
        proposals.extend(new_props)
        skipped.extend(new_skipped)

    if idor_findings:
        new_props, new_skipped = suggest_idor({"findings": idor_findings}, root)
        proposals.extend(new_props)
        skipped.extend(new_skipped)

    if business_findings:
        new_props, new_skipped = suggest_business({"findings": business_findings}, root)
        proposals.extend(new_props)
        skipped.extend(new_skipped)

    deduped: list[Any] = []
    taken_targets: set[Path] = set()
    for proposal in proposals:
        target = proposal.target_file.resolve()
        if target in taken_targets:
            skipped.append(
                {
                    "patcher": proposal.patcher,
                    "reason": "target_conflict",
                    "target_file": str(target),
                }
            )
            continue
        taken_targets.add(target)
        deduped.append(proposal)

    return selected, deduped, skipped


def _collect_block_keys(findings: list[dict[str, Any]]) -> dict[str, set[str]]:
    keys: dict[str, set[str]] = {"ip": set(), "session_id": set(), "user_id": set(), "endpoint": set()}
    for finding in findings:
        for ev in finding.get("evidence", []):
            if not isinstance(ev, dict):
                continue
            for scope in ("ip", "session_id", "user_id", "endpoint"):
                value = ev.get(scope)
                if value:
                    keys[scope].add(str(value))
    return keys


def _unblock_after_fix(root: Path, findings: list[dict[str, Any]]) -> dict[str, Any]:
    blocks_path = resolve_blocks_path(root)
    if not blocks_path.exists():
        return {"blocks_path": str(blocks_path), "removed_count": 0, "reason": "blocks_file_missing"}

    try:
        payload = json.loads(blocks_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"blocks_path": str(blocks_path), "removed_count": 0, "reason": f"blocks_parse_error:{exc}"}

    blocks = payload.get("blocks", [])
    if not isinstance(blocks, list):
        return {"blocks_path": str(blocks_path), "removed_count": 0, "reason": "blocks_not_list"}

    keys = _collect_block_keys(findings)
    kept: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        scope = str(block.get("scope", ""))
        value = str(block.get("value", ""))
        if scope in keys and value in keys[scope]:
            removed.append({"scope": scope, "value": value})
            continue
        kept.append(block)

    payload["blocks"] = kept
    payload["updated_at"] = datetime.utcnow().isoformat(timespec="seconds") + "Z"
    blocks_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "blocks_path": str(blocks_path),
        "removed_count": len(removed),
        "removed": removed,
    }


def _finding_evidence_lines(finding: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for item in finding.get("evidence", []):
        if not isinstance(item, dict):
            continue
        excerpt = item.get("excerpt")
        if isinstance(excerpt, str) and excerpt.strip():
            lines.append(excerpt[:280])
            continue
        lines.append(json.dumps(item, ensure_ascii=False)[:280])
    return lines


def _build_ai_fixes(
    findings: list[dict[str, Any]],
    report: dict[str, Any],
    client: AIClient,
) -> list[dict[str, Any]]:
    chains_by_id: dict[str, dict[str, Any]] = {}
    for chain in report.get("chains", []):
        if not isinstance(chain, dict):
            continue
        chain_id = str(chain.get("chain_id", "")).strip()
        if chain_id:
            chains_by_id[chain_id] = chain

    fixes: list[dict[str, Any]] = []
    for finding in findings:
        chain_ctx: dict[str, Any] | None = None
        chain_id = str(finding.get("chain_id", "")).strip()
        if chain_id and chain_id in chains_by_id:
            chain_ctx = chains_by_id[chain_id]
        evidence_lines = _finding_evidence_lines(finding)
        plan = ai_build_patch_plan(
            finding=finding,
            evidence=evidence_lines,
            chain_ctx=chain_ctx,
            client=client,
        )
        fixes.append(
            {
                "finding_type": finding.get("type"),
                "severity": finding.get("severity"),
                "target_hint": finding.get("target_hint"),
                "marker": finding.get("marker"),
                "ai_patch_plan": plan,
            }
        )
    return fixes


def cmd_heal(args: argparse.Namespace) -> int:
    report_path = Path(args.report).resolve()
    if not report_path.exists():
        print(json.dumps({"error": "report_not_found", "report": str(report_path)}, ensure_ascii=False, indent=2))
        return 1

    root = Path(args.repo_root).resolve() if args.repo_root else repo_root()
    report = json.loads(report_path.read_text(encoding="utf-8-sig"))
    run_id = str(report.get("run_id") or default_run_id())
    out_dir = Path(args.out).resolve() if args.out else report_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    all_report_findings = [f for f in report.get("findings", []) if isinstance(f, dict)]
    targets_map = parse_targets_kv(getattr(args, "targets", None))

    metrics = RunMetrics(run_id=f"{run_id}_heal", out_dir=out_dir)
    metrics.findings_count = len(all_report_findings)
    metrics.start_fix()

    selected_for_ai = _select_top_findings(report, top_n=max(0, int(args.top)))
    heal_ai_settings = get_ai_settings(stage="heal")
    heal_ai_provider_requested = heal_ai_settings.provider
    heal_ai_provider_used = "stub" if not heal_ai_settings.enabled else heal_ai_provider_requested
    heal_ai_model = heal_ai_settings.model
    heal_ai_error: dict[str, Any] | None = None
    heal_ai_fallback_used = False
    fixes: list[dict[str, Any]] = []
    if heal_ai_settings.enabled:
        heal_ai_client: AIClient | None = None
        heal_ai_exception: Exception | None = None
        try:
            heal_ai_client = AIClient(heal_ai_settings)
            fixes = _build_ai_fixes(selected_for_ai, report=report, client=heal_ai_client)
        except Exception as exc:
            heal_ai_exception = exc
            metrics.write_event("AI_HEAL_PLAN_ERROR", error=str(exc))
        finally:
            if heal_ai_client is not None:
                ai_state = heal_ai_client.runtime_state()
                heal_ai_provider_requested = str(ai_state.get("ai_provider_requested") or heal_ai_provider_requested)
                heal_ai_provider_used = str(ai_state.get("ai_provider_used") or heal_ai_provider_used)
                heal_ai_fallback_used = bool(ai_state.get("ai_fallback_used", False))
                state_error = ai_state.get("ai_error")
                if isinstance(state_error, dict):
                    heal_ai_error = state_error
            if heal_ai_exception is not None and heal_ai_error is None:
                heal_ai_error = {"exception": str(heal_ai_exception)}

    selected_findings, proposals, skipped = _build_heal_patch_plan(
        report=report,
        root=root,
        top_n=max(0, int(args.top)),
    )
    patch_diff_path = write_heal_patch_diff(proposals, repo_root=root, out_path=out_dir / "patch.diff")

    mode = "apply" if args.apply else "suggest"
    apply_allowed = os.getenv("BLUE_PATCH_ENABLE", "0") == "1"
    safe_chain_result: dict[str, Any] = {"ok": True, "stage": "skipped", "errors": [], "tests_ok": None}
    safe_chain_ok = True
    ai_actions_present = bool(fixes)
    if mode == "apply" and ai_actions_present and proposals:
        safe_result = run_safe_chain(
            proposals=proposals,
            repo_root=root,
            python_exec=resolve_python(),
            pytest_args=["-q"],
        )
        safe_chain_result = {
            "ok": safe_result.ok,
            "stage": safe_result.stage,
            "errors": safe_result.errors,
            "tests_ok": safe_result.tests_ok,
            "inline_guard": safe_result.inline_guard,
        }
        if not safe_result.ok:
            safe_chain_ok = False
            skipped.append({"patcher": "ai_safe_chain", "reason": f"{safe_result.stage}"})
            metrics.write_event("AI_SAFE_CHAIN_REJECTED", stage=safe_result.stage, errors=safe_result.errors)
    verify_result: dict[str, Any] = {
        "smoke_ok": False,
        "pytest_ok": False,
        "tests_passed": False,
        "details": {"proof": "verify_not_executed"},
    }
    proof_before: list[dict[str, Any]] = []
    proof_after: list[dict[str, Any]] = []
    rollback_happened = False
    touched_files: list[str] = []
    unblock_result: dict[str, Any] = {"enabled": bool(args.unblock_on_fix), "removed_count": 0}

    if args.replay:
        proof_before = replay_from_report(
            {"findings": selected_findings},
            target_url=args.target,
            phase="before",
            targets=targets_map,
        )

    if mode == "suggest":
        metrics.write_event("HEAL_SUGGEST", proposals=len(proposals), patch_diff=str(patch_diff_path))
        if args.replay:
            proof_after = [{"phase": "after", "proof_skipped": "suggest_mode_no_apply"}]
    else:
        if not apply_allowed or not safe_chain_ok:
            reason = "BLUE_PATCH_ENABLE!=1" if not apply_allowed else "AI_SAFE_CHAIN_REJECTED"
            skipped.append({"patcher": "heal", "reason": reason})
            metrics.write_event("HEAL_APPLY_SKIPPED", reason=reason)
            if args.replay:
                proof_after = [{"phase": "after", "proof_skipped": "apply_disabled_by_env_or_safe_chain"}]
        elif not proposals:
            skipped.append({"patcher": "heal", "reason": "no_applicable_proposals"})
            metrics.write_event("HEAL_APPLY_SKIPPED", reason="no_applicable_proposals")
            if args.replay:
                proof_after = [{"phase": "after", "proof_skipped": "no_proposals"}]
        else:
            apply_result = heal_apply_proposals(proposals=proposals, out_dir=out_dir, repo_root=root)
            touched_files = [str(path) for path in apply_result.touched_files]
            verify_result = verify_for_heal(
                findings=selected_findings,
                default_target=args.target,
                targets_map=targets_map,
                verify_mode=args.verify_mode,
                root=root,
                python_exec=resolve_python(),
            )
            if verify_result.get("tests_passed", False):
                metrics.write_event(
                    "HEAL_APPLY_OK",
                    proposals=len(proposals),
                    touched_files_count=len(apply_result.touched_files),
                )
                if args.unblock_on_fix:
                    unblock_result = _unblock_after_fix(root, selected_findings)
                    metrics.write_event("HEAL_UNBLOCK", **unblock_result)
                if args.replay:
                    proof_after = replay_from_report(
                        {"findings": selected_findings},
                        target_url=args.target,
                        phase="after",
                        targets=targets_map,
                    )
            else:
                rollback_happened = True
                heal_rollback(
                    backup_dir=apply_result.backup_dir,
                    touched_files=apply_result.touched_files,
                    repo_root=root,
                )
                metrics.write_event(
                    "HEAL_ROLLBACK",
                    reason="verify_failed",
                    touched_files_count=len(apply_result.touched_files),
                )
                if args.replay:
                    proof_after = [{"phase": "after", "proof_skipped": "rollback_after_verify_fail"}]

    patched_files_count = len(touched_files)
    metrics.finish_fix(
        patched_count=patched_files_count,
        patched_files_count=patched_files_count,
        tests_passed=bool(verify_result.get("tests_passed", False)),
        rollback_happened=rollback_happened,
    )

    heal_report = copy.deepcopy(report)
    heal_report["proof"] = {
        "before": proof_before,
        "after": proof_after,
    }
    heal_report["heal"] = {
        "mode": mode,
        "verify_mode": args.verify_mode,
        "findings_count": len(all_report_findings),
        "top": int(args.top),
        "selected_findings_count": len(selected_findings),
        "proposal_count": len(proposals),
        "patched_files_count": patched_files_count,
        "rollback_happened": rollback_happened,
        "ai_enabled": heal_ai_settings.enabled,
        "ai_provider": heal_ai_provider_used,
        "ai_provider_requested": heal_ai_provider_requested,
        "ai_provider_used": heal_ai_provider_used,
        "ai_error": heal_ai_error,
        "ai_fallback_used": heal_ai_fallback_used,
        "ai_model": heal_ai_model,
        "targets": targets_map,
        "fixes": fixes,
        "skipped": skipped,
        "verify": verify_result,
        "patch_diff": str(patch_diff_path),
        "unblock": unblock_result,
        "safe_chain": safe_chain_result,
    }
    heal_report_path = out_dir / "heal_report.json"
    heal_report_path.write_text(json.dumps(heal_report, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = metrics.finalize()
    result = {
        "run_id": metrics.run_id,
        "mode": mode,
        "apply_allowed": apply_allowed,
        "report": str(heal_report_path),
        "patch_diff": str(patch_diff_path),
        "proposal_count": len(proposals),
        "patched_files_count": patched_files_count,
        "rollback_happened": rollback_happened,
        "tests_passed": bool(verify_result.get("tests_passed", False)),
        "summary": summary,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))

    if mode == "apply" and apply_allowed and proposals:
        return 0 if verify_result.get("tests_passed", False) else 1
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    run_id = args.run_id or default_run_id()
    out_dir = resolve_out_dir(run_id=run_id, out=args.out)
    result = run_detect(log_path=args.log, run_id=run_id, out_dir=out_dir, ai_settings=get_ai_settings(stage="detect"))
    metrics = result["metrics"]
    metrics.finalize()
    print(f"[BLUE] detect done: {result['report_path']}")
    return 0


def cmd_patch(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    mode = "apply" if args.apply else "suggest"
    result = run_patch(
        report_path=report_path,
        mode=mode,
        base_url=args.base_url,
        python_exec=resolve_python(),
        pytest_target=args.pytest_target or None,
    )
    result["metrics"].finalize()
    print(f"[BLUE] patch mode={mode} proposals={result['proposals']} patched={result['patched_count']}")
    print(f"[BLUE] diff: {result['patch_diff']}")
    if mode == "suggest":
        return 0
    if result["proposals"] == 0:
        return 0
    if os.getenv("BLUE_PATCH_ENABLE", "0") != "1":
        return 0
    return 0 if result["verify"].get("tests_passed", False) else 1


def cmd_verify(args: argparse.Namespace) -> int:
    result = run_verify(
        base_url=args.base_url,
        python_exec=resolve_python(),
        pytest_target=args.pytest_target or None,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["tests_passed"] else 1


def cmd_one_button_fix(args: argparse.Namespace) -> int:
    run_id = args.run_id or default_run_id()
    out_dir = resolve_out_dir(run_id=run_id, out=args.out)
    metrics = RunMetrics(run_id=run_id, out_dir=out_dir)
    ai_settings = get_ai_settings(stage="detect")

    detect_result = run_detect(
        log_path=args.log,
        run_id=run_id,
        out_dir=out_dir,
        metrics=metrics,
        ai_settings=ai_settings,
    )
    mode = "apply" if args.apply else "suggest"
    patch_result = run_patch(
        report_path=Path(detect_result["report_path"]),
        mode=mode,
        base_url=args.base_url,
        python_exec=resolve_python(),
        pytest_target=args.pytest_target or None,
        metrics=metrics,
    )

    # One-button flow always performs verify in the end.
    verify_result = run_verify(
        base_url=args.base_url,
        python_exec=resolve_python(),
        pytest_target=args.pytest_target or None,
    )
    metrics.tests_passed = verify_result["tests_passed"]
    metrics.write_event("ONE_BUTTON_VERIFY", **verify_result)
    summary = metrics.finalize()

    print(json.dumps({"summary": summary, "report": str(detect_result["report_path"]), "patch": str(patch_result["patch_diff"])}, ensure_ascii=False, indent=2))
    return 0 if verify_result["tests_passed"] else 1


def cmd_watch(args: argparse.Namespace) -> int:
    run_id = args.run_id or f"watch_{default_run_id()}"
    out_dir = resolve_out_dir(run_id=run_id, out=args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    cursor_store = OffsetStore()

    metrics = RunMetrics(run_id=run_id, out_dir=out_dir)
    shared_blocks_path = resolve_blocks_path(repo_root())
    out_blocks_path = out_dir / "blocks.json"
    response_engine = ResponseEngine(BlockStore(shared_blocks_path))
    ai_settings = get_ai_settings(stage="watch")
    ai_client = AIClient(ai_settings) if ai_settings.enabled else None
    ai_provider_requested_for_report = ai_settings.provider
    ai_provider_used_for_report = "stub" if not ai_settings.enabled else ai_provider_requested_for_report
    ai_error_for_report: dict[str, Any] | None = None
    ai_fallback_used_for_report = False

    rolling_findings: list[dict[str, Any]] = []
    rolling_skipped: list[dict[str, Any]] = []
    seen_findings: set[str] = set()
    total_events_processed = 0

    iterations = 0
    try:
        while True:
            iterations += 1
            new_events, parse_skipped, used_sources, missing_sources = read_new_events_from_sources(args.log, cursor_store)

            if not new_events and not parse_skipped:
                metrics.write_event("WATCH_IDLE", sources=used_sources, missing_sources=missing_sources)
                if args.max_iterations and iterations >= args.max_iterations:
                    break
                time.sleep(args.interval)
                continue

            metrics.start_detect()
            findings: list[dict[str, Any]] = []
            detector_skipped: list[dict[str, Any]] = []
            chains: list[dict[str, Any]] = []

            if new_events:
                findings, detector_skipped = run_rule_detectors(new_events)
                chains, line_to_chain = correlate_chains(new_events)
                attach_chain_ids(findings, line_to_chain)
                if ai_client is not None:
                    evidence_map = {ev.line_id: ev for ev in new_events}
                    try:
                        findings = enrich_findings(findings, evidence_map=evidence_map, client=ai_client)
                        chains = enrich_chains(chains, client=ai_client)
                        ai_state = ai_client.runtime_state()
                        ai_provider_requested_for_report = str(
                            ai_state.get("ai_provider_requested") or ai_provider_requested_for_report
                        )
                        ai_provider_used_for_report = str(ai_state.get("ai_provider_used") or ai_provider_used_for_report)
                        ai_fallback_used_for_report = bool(ai_state.get("ai_fallback_used", False))
                        state_error = ai_state.get("ai_error")
                        if isinstance(state_error, dict):
                            ai_error_for_report = state_error
                    except Exception as exc:
                        metrics.write_event("AI_ENRICH_ERROR", stage="watch", error=str(exc))
                        ai_state = ai_client.runtime_state()
                        ai_provider_requested_for_report = str(
                            ai_state.get("ai_provider_requested") or ai_provider_requested_for_report
                        )
                        ai_provider_used_for_report = str(ai_state.get("ai_provider_used") or ai_provider_used_for_report)
                        ai_fallback_used_for_report = bool(ai_state.get("ai_fallback_used", False))
                        state_error = ai_state.get("ai_error")
                        if isinstance(state_error, dict):
                            ai_error_for_report = state_error
                        elif ai_error_for_report is None:
                            ai_error_for_report = {"exception": str(exc)}

            parse_skipped_records = [
                {
                    "detector": "log_reader",
                    "reason": str(item.get("reason", "parse_skipped")),
                    "line_id": item.get("line_id"),
                }
                for item in parse_skipped
            ]
            cycle_skipped = detector_skipped + parse_skipped_records
            metrics.finish_detect(findings_count=len(findings), skipped_count=len(cycle_skipped))

            events_by_line = {ev.line_id: ev for ev in new_events}
            actionable_findings = [f for f in findings if severity_rank(str(f.get("severity"))) >= severity_rank("medium")]
            block_result: dict[str, Any] = {
                "blocked_count": 0,
                "active_blocks": 0,
                "actions": [],
                "blocks_path": str(shared_blocks_path),
            }
            if actionable_findings:
                metrics.start_block()
                block_result = response_engine.process_findings(
                    actionable_findings,
                    events_by_line,
                    min_severity="medium",
                    allow_ai_override=False,
                )
                metrics.finish_block(blocked_count=int(block_result.get("blocked_count", 0)))

            memory_summary = remember_findings(findings, events_by_line, root=repo_root(), source="blue_watch")

            if shared_blocks_path.exists():
                try:
                    out_blocks_path.write_text(shared_blocks_path.read_text(encoding="utf-8"), encoding="utf-8")
                except Exception as exc:
                    metrics.write_event("BLOCKS_SYNC_ERROR", error=str(exc))

            for finding in findings:
                sign = finding_signature(finding)
                if sign in seen_findings:
                    continue
                seen_findings.add(sign)
                rolling_findings.append(finding)

            rolling_skipped.extend(cycle_skipped)
            if len(rolling_skipped) > 2000:
                rolling_skipped = rolling_skipped[-2000:]

            total_events_processed += len(new_events)
            payload = build_report_payload(
                run_id=run_id,
                log_path=str(args.log),
                events_processed=total_events_processed,
                findings=rolling_findings,
                chains=chains,
                skipped=rolling_skipped,
                log_sources_used=used_sources,
                log_sources_missing=missing_sources,
                ai_enabled=ai_settings.enabled,
                ai_provider=ai_provider_used_for_report,
                ai_model=ai_settings.model,
                ai_provider_requested=ai_provider_requested_for_report,
                ai_provider_used=ai_provider_used_for_report,
                ai_error=ai_error_for_report,
                ai_fallback_used=ai_fallback_used_for_report,
                memory_summary=memory_summary,
            )
            report_path = write_report(out_dir, payload)

            metrics.write_event(
                "WATCH_TICK",
                iteration=iterations,
                new_events=len(new_events),
                parse_skipped=len(parse_skipped_records),
                findings=len(findings),
                blocked_count=int(block_result.get("blocked_count", 0)),
                active_blocks=int(block_result.get("active_blocks", 0)),
                memory_hits=int(memory_summary.get("memory_hits", 0)),
                memory_incidents=int(memory_summary.get("incidents_count", 0)),
                report_path=str(report_path),
                blocks_path=str(block_result.get("blocks_path", shared_blocks_path)),
                sources=used_sources,
                missing_sources=missing_sources,
            )

            if args.max_iterations and iterations >= args.max_iterations:
                break
            time.sleep(args.interval)

    except KeyboardInterrupt:
        metrics.write_event("WATCH_STOP", reason="keyboard_interrupt")

    summary = metrics.finalize()
    print(json.dumps({"run_id": run_id, "out_dir": str(out_dir), "summary": summary}, ensure_ascii=False, indent=2))
    return 0


def cmd_autopilot(args: argparse.Namespace) -> int:
    run_id = args.run_id or "one_button"
    out_dir = resolve_out_dir(run_id=run_id, out=args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    max_loops = None
    if args.once:
        max_loops = 1
    elif args.max_loops is not None:
        max_loops = max(0, int(args.max_loops))

    try:
        if max_loops is not None:
            for idx in range(max_loops):
                result = autopilot_tick(log_path=args.log, out_dir=str(out_dir), run_id=run_id)
                print(
                    f"[AUTO] findings={result.get('findings_count')} "
                    f"blocked={result.get('blocked_count')} "
                    f"patched={result.get('patched_count')} "
                    f"verify={result.get('verify_ok')} "
                    f"report={result.get('report_path')}"
                )
                if idx < max_loops - 1:
                    time.sleep(args.interval)
        else:
            while True:
                result = autopilot_tick(log_path=args.log, out_dir=str(out_dir), run_id=run_id)
                print(
                    f"[AUTO] findings={result.get('findings_count')} "
                    f"blocked={result.get('blocked_count')} "
                    f"patched={result.get('patched_count')} "
                    f"verify={result.get('verify_ok')} "
                    f"report={result.get('report_path')}"
                )
                time.sleep(args.interval)
    except KeyboardInterrupt:
        print("[AUTO] stopped: keyboard_interrupt")

    return 0


def cmd_defend(args: argparse.Namespace) -> int:
    run_id = args.run_id or f"defend_{default_run_id()}"
    out_dir = resolve_out_dir(run_id=run_id, out=args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    ai_settings = get_ai_settings(stage="detect")
    metrics = RunMetrics(run_id=run_id, out_dir=out_dir)

    watch_summary: dict[str, Any] | None = None
    watch_iterations = max(1, int(getattr(args, "watch_iterations", 1) or 1))
    watch_args = argparse.Namespace(
        log=args.log,
        out=str(out_dir / "watch"),
        run_id=f"{run_id}_watch",
        interval=float(getattr(args, "watch_interval", 2.0) or 2.0),
        max_iterations=watch_iterations,
    )
    watch_exit = cmd_watch(watch_args)
    watch_summary = {"exit_code": watch_exit, "run_id": watch_args.run_id, "out_dir": str(out_dir / "watch")}

    detect_result = run_detect(
        log_path=args.log,
        run_id=run_id,
        out_dir=out_dir,
        metrics=metrics,
        ai_settings=ai_settings,
    )
    report_path = Path(detect_result["report_path"])
    if os.getenv("BLUE_AUTONOMOUS_MODE", "").strip() == "1":
        autonomous_result = run_blue_autonomous(run_id=run_id, logs_dir=out_dir.parent)
        summary = metrics.finalize()
        print(
            json.dumps(
                {
                    "run_id": run_id,
                    "watch": watch_summary,
                    "report": str(report_path),
                    "autonomous": autonomous_result,
                    "summary": summary,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    events, log_sources_used, log_sources_missing = read_events_from_sources(args.log)
    if log_sources_missing:
        metrics.write_event("LOG_SOURCES_MISSING", sources=log_sources_missing)
    if log_sources_used:
        metrics.write_event("LOG_SOURCES_USED", sources=log_sources_used)
    events_by_line = {ev.line_id: ev for ev in events}
    findings = [f for f in detect_result["payload"].get("findings", []) if isinstance(f, dict)]
    memory_summary = detect_result["payload"].get("summary", {}).get("memory", {})
    planner = BlueDecisionPlanner(run_id=run_id, out_dir=out_dir)
    plan, decisions = planner.plan(
        findings=findings,
        events_by_line=events_by_line,
        memory_summary=memory_summary,
        log_sources_used=log_sources_used,
        log_sources_missing=log_sources_missing,
    )

    block_actions = block_actions_from_decisions(decisions)
    block_result: dict[str, Any] = {
        "blocked_count": 0,
        "active_blocks": 0,
        "actions": block_actions,
        "blocks_path": str(resolve_blocks_path(repo_root())),
    }
    if block_actions:
        metrics.start_block()
        store = BlockStore(resolve_blocks_path(repo_root()))
        block_result = store.upsert_many(block_actions)
        block_result["actions"] = block_actions
        block_result["blocked_count"] = int(block_result.get("changed", 0))
        metrics.finish_block(blocked_count=int(block_result.get("blocked_count", 0)))

    default_target = args.target
    targets_map = parse_targets_kv(args.targets or [])
    if not default_target and targets_map:
        default_target = next(iter(targets_map.values()))
    if not default_target:
        default_target = "http://127.0.0.1:5001"

    should_patch = bool(plan.get("summary", {}).get("patch_candidate"))
    should_verify = bool(plan.get("summary", {}).get("verify"))
    heal_exit = 0
    if should_patch:
        heal_args = argparse.Namespace(
            report=str(report_path),
            repo_root=str(repo_root()),
            out=str(out_dir),
            target=default_target,
            targets=args.targets or [],
            suggest=False,
            apply=True,
            replay=True,
            top=int(args.top),
            verify_mode="smoke" if should_verify else "smoke",
            unblock_on_fix=bool(args.unblock_on_fix),
        )
        heal_exit = cmd_heal(heal_args)
    summary = metrics.finalize()
    print(
        json.dumps(
            {
                "run_id": run_id,
                "watch": watch_summary,
                "report": str(report_path),
                "plan": plan,
                "block": block_result,
                "heal_exit": heal_exit,
                "summary": summary,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if heal_exit == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Blue AI Agent: detect, patch, verify, watch, heal, defend.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_detect = sub.add_parser("detect", help="Run detectors and write blue_report.json.")
    p_detect.add_argument("--log", default="logs/server.log")
    p_detect.add_argument("--out", default=None, help="Output directory, default logs/<run_id>/")
    p_detect.add_argument("--run-id", default=None)
    p_detect.set_defaults(handler=cmd_detect)

    p_patch = sub.add_parser("patch", help="Generate patch.diff and optionally apply.")
    p_patch.add_argument("--report", required=True, help="Path to blue_report.json")
    p_patch.add_argument("--suggest", action="store_true", help="Suggest mode (default)")
    p_patch.add_argument("--apply", action="store_true", help="Apply patch mode; requires BLUE_PATCH_ENABLE=1")
    p_patch.add_argument("--base-url", default="http://127.0.0.1:5000")
    p_patch.add_argument("--pytest-target", default="", help="Optional pytest target, e.g. blue_agent/test_patch.py")
    p_patch.set_defaults(handler=cmd_patch)

    p_verify = sub.add_parser("verify", help="Run smoke checks + pytest -q.")
    p_verify.add_argument("--base-url", default="http://127.0.0.1:5000")
    p_verify.add_argument("--pytest-target", default="", help="Optional pytest target path")
    p_verify.set_defaults(handler=cmd_verify)

    p_one = sub.add_parser("one-button-fix", help="detect -> suggest/apply -> verify -> metrics")
    p_one.add_argument("--log", default="logs/server.log")
    p_one.add_argument("--out", default=None, help="Output directory, default logs/<run_id>/")
    p_one.add_argument("--run-id", default=None)
    p_one.add_argument("--apply", action="store_true", help="Apply generated patches (requires BLUE_PATCH_ENABLE=1)")
    p_one.add_argument("--base-url", default="http://127.0.0.1:5000")
    p_one.add_argument("--pytest-target", default="", help="Optional pytest target path")
    p_one.set_defaults(handler=cmd_one_button_fix)

    p_watch = sub.add_parser("watch", help="Real-time watch: tail log, detect, block, rolling report.")
    p_watch.add_argument("--log", default="logs/server.log")
    p_watch.add_argument("--out", default=None, help="Output directory, default logs/<run_id>/")
    p_watch.add_argument("--run-id", default=None)
    p_watch.add_argument("--interval", type=float, default=2.0, help="Polling interval in seconds.")
    p_watch.add_argument("--max-iterations", type=int, default=0, help="Stop after N iterations (0 = infinite).")
    p_watch.set_defaults(handler=cmd_watch)

    p_auto = sub.add_parser("autopilot", help="Autopilot: watch -> detect -> block -> (optional) heal/apply -> verify.")
    p_auto.add_argument("--log", required=True, help="Path to log file.")
    p_auto.add_argument("--interval", type=int, default=2, help="Polling interval in seconds.")
    p_auto.add_argument("--out", default="logs/one_button", help="Output directory.")
    p_auto.add_argument("--run-id", default="one_button", help="Run id label.")
    p_auto.add_argument("--max-loops", type=int, default=None, help="Stop after N iterations.")
    p_auto.add_argument("--once", action="store_true", help="Run exactly one iteration and exit.")
    p_auto.set_defaults(handler=cmd_autopilot)

    p_heal = sub.add_parser("heal", help="Top-N heal pipeline: suggest/apply with backup, verify, rollback.")
    p_heal.add_argument("--report", required=True, help="Path to blue_report.json")
    p_heal.add_argument("--repo-root", default=None, help="Optional repository root (auto by default).")
    p_heal.add_argument(
        "--out",
        default=None,
        help="Output directory. Default: same folder as report (typically logs/<run_id>/).",
    )
    p_heal.add_argument("--target", default="http://127.0.0.1:5000", help="Target URL for smoke/replay.")
    p_heal.add_argument(
        "--targets",
        nargs="*",
        default=[],
        help="Optional site target mapping: site_a_sqli=http://127.0.0.1:5001 ...",
    )
    p_heal.add_argument("--suggest", action="store_true", default=True, help="Suggest mode (default).")
    p_heal.add_argument("--apply", action="store_true", help="Apply mode; requires BLUE_PATCH_ENABLE=1.")
    p_heal.add_argument("--replay", action="store_true", help="Run proof replay before/after heal.")
    p_heal.add_argument("--top", type=int, default=3, help="How many highest severity findings to heal.")
    p_heal.add_argument(
        "--verify-mode",
        choices=("smoke", "pytest", "both"),
        default="smoke",
        help="Verification mode for apply: smoke (default), pytest, or both.",
    )
    p_heal.add_argument("--unblock-on-fix", action="store_true", help="Remove related ip/session blocks on success.")
    p_heal.set_defaults(handler=cmd_heal)

    p_defend = sub.add_parser("defend", help="One-button multi-site defend: detect -> block -> heal -> replay.")
    p_defend.add_argument("--log", default="logs/server.log")
    p_defend.add_argument("--out", default=None, help="Output directory, default logs/<run_id>/")
    p_defend.add_argument("--run-id", default=None)
    p_defend.add_argument(
        "--target",
        default="",
        help="Default target URL fallback for heal/replay when site mapping is missing.",
    )
    p_defend.add_argument(
        "--targets",
        nargs="*",
        default=[],
        help="Site target mapping: siteA=http://127.0.0.1:5001 siteB=http://127.0.0.1:5002 siteC=http://127.0.0.1:5003",
    )
    p_defend.add_argument("--top", type=int, default=6, help="Top findings for heal.")
    p_defend.add_argument("--watch-iterations", type=int, default=1, help="Pre-detect watch iterations (default: 1).")
    p_defend.add_argument("--watch-interval", type=float, default=2.0, help="Pre-detect watch polling interval.")
    p_defend.add_argument("--unblock-on-fix", action="store_true")
    p_defend.set_defaults(handler=cmd_defend)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
