from __future__ import annotations

from typing import Any

from blue_agent.log_reader import LogEvent


SQLI_SIGNATURES = [
    "' or '1'='1",
    "\" or \"1\"=\"1",
    " union select ",
    " information_schema ",
    " sleep(",
    " benchmark(",
    " --",
    "/*",
    "*/",
    " xp_cmdshell",
]
SITE_A_NAME = "site_a_sqli"
SITE_A_TARGET = "sites/site_a_sqli/app.py"
SITE_A_MARKER = "BLUE_FIX:SQLI_V1"


def detect(events: list[LogEvent]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    sig_hits = []
    for ev in events:
        text = ev.searchable_text()
        if any(sig in text for sig in SQLI_SIGNATURES):
            sig_hits.append(ev)

    if sig_hits:
        site_a_hits = [ev for ev in sig_hits if ev.site == SITE_A_NAME or ev.marker == SITE_A_MARKER]
        target_hint = SITE_A_TARGET if site_a_hits else "/login"
        marker = SITE_A_MARKER if site_a_hits else None
        confidence = min(0.99, 0.6 + 0.03 * len(sig_hits))
        findings.append(
            {
                "type": "sqli",
                "severity": "high",
                "confidence": round(confidence, 2),
                "evidence": [ev.evidence() for ev in sig_hits[:8]],
                "site": SITE_A_NAME if site_a_hits else None,
                "why_not_firewall": (
                    "Firewall sees payloads but not DB query construction paths. "
                    "This finding links payload patterns with application execution context."
                ),
                "recommended_fix": "Use parameterized SQL queries and strict input validation.",
                "target_hint": target_hint,
                "marker": marker,
            }
        )

    login_500 = [ev for ev in events if ev.path == "/login" and ev.status is not None and ev.status >= 500]
    if len(login_500) >= 3:
        findings.append(
            {
                "type": "sqli",
                "severity": "medium",
                "confidence": 0.75,
                "evidence": [ev.evidence() for ev in login_500[:8]],
                "why_not_firewall": (
                    "Repeated server errors on one auth endpoint indicate backend query failures, "
                    "which a firewall cannot confirm from packet content alone."
                ),
                "recommended_fix": "Audit login DB queries and sanitize/parameterize backend SQL calls.",
                "target_hint": "/login",
            }
        )
    elif not any(ev.path == "/login" for ev in events):
        skipped.append({"detector": "rules_sqli", "reason": "login_endpoint_not_seen_in_log"})

    return findings, skipped
