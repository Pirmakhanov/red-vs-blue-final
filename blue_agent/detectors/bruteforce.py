from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from blue_agent.log_reader import LogEvent


def _event_time_key(ev: LogEvent) -> float:
    if ev.ts is not None:
        return ev.ts.timestamp()
    return float(ev.line_id)


def detect(
    events: list[LogEvent],
    window_sec: int = 120,
    min_attempts: int = 5,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    login_401 = [
        ev
        for ev in events
        if ev.path == "/login" and ev.status == 401
    ]
    if not login_401:
        skipped.append({"detector": "bruteforce", "reason": "missing_login_401_signals"})
        return findings, skipped

    by_actor: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in login_401:
        key = ev.session_id or ev.ip or "unknown"
        by_actor[key].append(ev)

    use_ts = any(ev.ts is not None for ev in login_401)
    effective_window = float(window_sec if use_ts else 120)

    for actor, rows in by_actor.items():
        rows.sort(key=_event_time_key)
        q: deque[LogEvent] = deque()

        for ev in rows:
            now = _event_time_key(ev)
            q.append(ev)
            while q and (now - _event_time_key(q[0])) > effective_window:
                q.popleft()

            if len(q) >= min_attempts:
                findings.append(
                    {
                        "type": "bruteforce",
                        "severity": "medium",
                        "confidence": 0.82,
                        "evidence": [item.evidence() for item in list(q)[:8]],
                        "why_not_firewall": (
                            "Bruteforce detection relies on correlated identity/session behavior over time, "
                            "not isolated request signatures."
                        ),
                        "recommended_fix": "Add per-account and per-session lockouts with adaptive delay.",
                        "target_hint": f"/login actor={actor}",
                    }
                )
                break

    if not findings:
        skipped.append({"detector": "bruteforce", "reason": "threshold_not_reached"})

    return findings, skipped
