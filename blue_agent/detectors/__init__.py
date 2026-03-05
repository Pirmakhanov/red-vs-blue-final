from __future__ import annotations

from typing import Any

from blue_agent.detectors import business_abuse, bruteforce, context_idor, rules_sqli, rules_traversal, rules_xss, scan
from blue_agent.log_reader import LogEvent


def run_rule_detectors(events: list[LogEvent]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for detector in (
        rules_sqli.detect,
        rules_xss.detect,
        rules_traversal.detect,
        scan.detect,
        bruteforce.detect,
        context_idor.detect,
        business_abuse.detect,
    ):
        f, s = detector(events)
        findings.extend(f)
        skipped.extend(s)

    return findings, skipped
