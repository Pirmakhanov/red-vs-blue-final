from __future__ import annotations

from typing import Any

from blue_agent.log_reader import LogEvent


def _event_time_key(ev: LogEvent) -> float:
    if ev.ts is not None:
        return ev.ts.timestamp()
    return float(ev.line_id)


def _stage(ev: LogEvent) -> str | None:
    if ev.status == 404:
        return "scan"
    if ev.path == "/login" and (ev.status in {200, 401, 403, 429} or ev.event == "login"):
        return "login_attempts"
    if ev.method == "GET" and ev.path and ev.path not in {"/", "/health", "/login"}:
        return "access"
    if ev.object_id and ev.path and ev.path not in {"/", "/health"}:
        return "access"
    if ev.method in {"POST", "PUT", "PATCH", "DELETE"} and ev.path not in {"/login"}:
        return "sensitive_action"
    return None


def correlate(
    events: list[LogEvent],
    window_sec: int = 300,
) -> tuple[list[dict[str, Any]], dict[int, str]]:
    chains: list[dict[str, Any]] = []
    line_to_chain: dict[int, str] = {}

    if not events:
        return chains, line_to_chain

    buckets: dict[str, list[LogEvent]] = {}
    for ev in events:
        key = ev.session_id or f"{ev.ip or 'unknown'}|{ev.user_id or 'anon'}"
        buckets.setdefault(key, []).append(ev)

    use_ts = any(ev.ts is not None for ev in events)
    effective_window = float(window_sec if use_ts else 150)

    chain_num = 1
    for bucket_key, bucket_events in buckets.items():
        bucket_events.sort(key=_event_time_key)
        n = len(bucket_events)
        for i in range(n):
            start = bucket_events[i]
            start_t = _event_time_key(start)
            stage_hits: dict[str, LogEvent] = {}
            for j in range(i, n):
                ev = bucket_events[j]
                if _event_time_key(ev) - start_t > effective_window:
                    break
                st = _stage(ev)
                if st and st not in stage_hits:
                    stage_hits[st] = ev

            has_chain = "scan" in stage_hits and "login_attempts" in stage_hits and (
                "access" in stage_hits or "sensitive_action" in stage_hits
            )
            if not has_chain:
                continue

            ordered = []
            for name in ("scan", "login_attempts", "access", "sensitive_action"):
                if name in stage_hits:
                    hit = stage_hits[name]
                    ordered.append(
                        {
                            "stage": name,
                            "line_id": hit.line_id,
                            "ts": hit.ts_raw,
                            "path": hit.path,
                            "method": hit.method,
                        }
                    )

            if len(ordered) < 3:
                continue

            chain_id = f"chain-{chain_num:03d}"
            chain_num += 1
            chains.append(
                {
                    "chain_id": chain_id,
                    "group_key": bucket_key,
                    "steps": ordered,
                }
            )
            for step in ordered:
                line_to_chain[step["line_id"]] = chain_id
            break

    return chains, line_to_chain
