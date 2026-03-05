from __future__ import annotations

from typing import Any

from blue_agent.log_reader import LogEvent


XSS_SIGNATURES = [
    "<script",
    "onerror=",
    "onload=",
    "javascript:",
    "<img",
    "</script>",
]


def detect(events: list[LogEvent]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    matches = []
    for ev in events:
        text = ev.searchable_text()
        if any(sig in text for sig in XSS_SIGNATURES):
            matches.append(ev)

    if not matches:
        return [], []

    return (
        [
            {
                "type": "xss",
                "severity": "high",
                "confidence": round(min(0.95, 0.58 + 0.04 * len(matches)), 2),
                "evidence": [ev.evidence() for ev in matches[:8]],
                "why_not_firewall": (
                    "Firewall can block obvious payloads, but XSS risk depends on how the app renders "
                    "stored/reflected fields and output encoding context."
                ),
                "recommended_fix": "Escape output by context and sanitize user-controlled HTML/JS input.",
                "target_hint": "input rendering endpoints",
            }
        ],
        [],
    )
