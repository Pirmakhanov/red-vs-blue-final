from __future__ import annotations

from collections import Counter, defaultdict, deque
from typing import Any

from blue_agent.log_reader import LogEvent


def _event_time_key(ev: LogEvent) -> float:
    if ev.ts is not None:
        return ev.ts.timestamp()
    return float(ev.line_id)


def detect(
    events: list[LogEvent],
    window_sec: int = 60,
    min_requests: int = 12,
    min_unique_paths: int = 8,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    candidates = [ev for ev in events if ev.status == 404 and ev.path]
    if not candidates:
        skipped.append({"detector": "scan", "reason": "missing_404_path_signals"})
        return findings, skipped

    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in candidates:
        by_ip[ev.ip or "unknown"].append(ev)

    use_ts = any(ev.ts is not None for ev in candidates)
    effective_window = float(window_sec if use_ts else 120)

    for ip, rows in by_ip.items():
        rows.sort(key=_event_time_key)
        q: deque[LogEvent] = deque()
        path_counts: Counter[str] = Counter()

        for ev in rows:
            now = _event_time_key(ev)
            q.append(ev)
            path_counts[ev.path] += 1

            while q and (now - _event_time_key(q[0])) > effective_window:
                old = q.popleft()
                path_counts[old.path] -= 1
                if path_counts[old.path] <= 0:
                    del path_counts[old.path]

            if len(q) >= min_requests and len(path_counts) >= min_unique_paths:
                findings.append(
                    {
                        "type": "scan",
                        "severity": "medium",
                        "confidence": 0.78,
                        "evidence": [item.evidence() for item in list(q)[:8]],
                        "why_not_firewall": (
                            "Chain-level endpoint discovery behavior emerges from request tempo and diversity, "
                            "not from single-packet signatures."
                        ),
                        "recommended_fix": "Apply route-level throttling and anomaly-based blocking per client.",
                        "target_hint": f"ip={ip}",
                    }
                )
                break

    if not findings:
        skipped.append({"detector": "scan", "reason": "threshold_not_reached"})

    return findings, skipped
