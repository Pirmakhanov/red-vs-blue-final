from __future__ import annotations

from typing import Any

from blue_agent.log_reader import LogEvent


_ALLOWED_AUTHZ = {"allow", "allowed", "ok", "granted", "true", "permit", "success"}
SITE_B_NAME = "site_b_idor"
SITE_B_TARGET = "sites/site_b_idor/app.py"


def _authz_allowed(authz: str | None, status: int | None) -> bool:
    if authz and authz.strip().lower() in _ALLOWED_AUTHZ:
        return True
    return status == 200


def detect(events: list[LogEvent]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    has_context = any(
        ev.user_id and ev.object_id and (ev.authz is not None or ev.owner_match is not None or ev.owner_id is not None)
        for ev in events
    )
    if not has_context:
        skipped.append({"detector": "context_idor", "reason": "missing_context_fields"})
        return findings, skipped

    hits = []
    for ev in events:
        if not (ev.user_id and ev.object_id):
            continue
        allowed = _authz_allowed(ev.authz, ev.status)
        owner_mismatch = (ev.owner_match is False) or (
            bool(ev.owner_id) and bool(ev.user_id) and ev.owner_id != ev.user_id
        )
        blocked_inline = owner_mismatch and ev.status in {403, 429}
        if (allowed and owner_mismatch) or blocked_inline:
            hits.append(ev)

    if not hits:
        skipped.append({"detector": "context_idor", "reason": "no_actor_owner_mismatch_detected"})
        return findings, skipped

    site_b_hits = [ev for ev in hits if ev.site == SITE_B_NAME or ev.path.startswith("/profile/")]
    findings.append(
        {
            "type": "idor_context",
            "severity": "high",
            "confidence": round(min(0.98, 0.72 + 0.04 * len(hits)), 2),
            "evidence": [ev.evidence() for ev in hits[:8]],
            "site": SITE_B_NAME if site_b_hits else None,
            "why_not_firewall": (
                "IDOR is an authorization-context flaw: actor/object ownership mismatch is visible only "
                "inside application identity and policy fields."
            ),
            "recommended_fix": "Enforce owner/role checks before every object access decision.",
            "target_hint": SITE_B_TARGET if site_b_hits else "object access routes with authz=allowed",
            "marker": "BLUE_FIX:IDOR_V1" if site_b_hits else None,
        }
    )
    return findings, skipped
