from __future__ import annotations

from typing import Any

from blue_agent.log_reader import LogEvent


TRAVERSAL_SIGNATURES = [
    "../",
    "..\\",
    "%2e%2e%2f",
    "%2e%2e/",
    "..%2f",
    "..%5c",
]


def detect(events: list[LogEvent]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    matches = []
    for ev in events:
        text = ev.searchable_text()
        if any(sig in text for sig in TRAVERSAL_SIGNATURES):
            matches.append(ev)

    if not matches:
        return [], []

    return (
        [
            {
                "type": "traversal",
                "severity": "high",
                "confidence": round(min(0.96, 0.62 + 0.04 * len(matches)), 2),
                "evidence": [ev.evidence() for ev in matches[:8]],
                "why_not_firewall": (
                    "Path traversal impact depends on server-side path normalization and file access logic, "
                    "which perimeter filters cannot reliably infer."
                ),
                "recommended_fix": "Canonicalize paths, enforce allowlists, and block parent-directory segments.",
                "target_hint": "file download/read endpoints",
            }
        ],
        [],
    )
