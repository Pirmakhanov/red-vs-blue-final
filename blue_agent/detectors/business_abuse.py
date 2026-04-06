from __future__ import annotations

from collections import defaultdict
from typing import Any

from blue_agent.log_reader import LogEvent


SITE_C_NAME = "site_c_business"
SITE_C_TARGET = "sites/site_c_business/app.py"
SITE_C_MARKER = "BLUE_FIX:BUSINESS_RULE_V1"


def detect(events: list[LogEvent], min_reuse: int = 2) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    coupon_events: list[LogEvent] = []
    blocked_reuse_events: list[LogEvent] = []
    for ev in events:
        action = str(ev.action or ev.data.get("action") or "").strip().lower()
        coupon_id = ev.data.get("coupon_id")
        if ev.site != SITE_C_NAME:
            continue
        if action == "coupon_reuse_blocked":
            if ev.user_id and coupon_id is not None:
                blocked_reuse_events.append(ev)
            continue
        if action != "apply_coupon":
            continue
        if ev.status is not None and ev.status >= 400:
            continue
        if not ev.user_id or coupon_id is None:
            continue
        coupon_events.append(ev)

    if not coupon_events and not blocked_reuse_events:
        skipped.append({"detector": "business_abuse", "reason": "missing_coupon_apply_signals"})
        return findings, skipped

    grouped: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for ev in coupon_events:
        grouped[(str(ev.user_id), str(ev.data.get("coupon_id")))].append(ev)

    hits: list[LogEvent] = []
    for (_, _), rows in grouped.items():
        if len(rows) >= min_reuse:
            rows.sort(key=lambda x: x.line_id)
            hits.extend(rows[: min(len(rows), 4)])

    if not hits and blocked_reuse_events:
        hits = blocked_reuse_events[:4]

    if not hits:
        skipped.append({"detector": "business_abuse", "reason": "coupon_reuse_not_detected"})
        return findings, skipped

    findings.append(
        {
            "type": "business_abuse",
            "severity": "high",
            "confidence": round(min(0.99, 0.78 + 0.04 * len(hits)), 2),
            "site": SITE_C_NAME,
            "target_hint": SITE_C_TARGET,
            "marker": SITE_C_MARKER,
            "evidence": [ev.evidence() for ev in hits[:8]],
            "why_not_firewall": (
                "Business abuse depends on per-user state transitions across multiple valid requests, "
                "which static network rules cannot reliably infer."
            ),
            "recommended_fix": "Enforce single-use coupon policy per user on server side with durable state.",
        }
    )
    return findings, skipped
