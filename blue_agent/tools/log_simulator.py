from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def write_events(log_path: Path, events: list[dict[str, Any]], delay_ms: int = 0) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
            f.flush()
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)


def build_sqli_events(ip: str) -> list[dict[str, Any]]:
    return [
        {
            "ts": now_iso(),
            "site": "site_a_sqli",
            "event": "login",
            "ip": ip,
            "method": "POST",
            "path": "/login",
            "status": 200,
            "session_id": "sim-session-01",
            "marker": "BLUE_FIX:SQLI_V1",
            "body": "username=admin&password=' OR 1=1 --",
            "query": "SELECT id FROM users WHERE username='admin' AND password='' OR 1=1 --'",
        }
    ]


def build_idor_events(ip: str) -> list[dict[str, Any]]:
    return [
        {
            "ts": now_iso(),
            "site": "site_b_idor",
            "event": "profile_view",
            "ip": ip,
            "method": "GET",
            "path": "/profile/2",
            "status": 200,
            "session_id": "idor-session-777",
            "user_id": "1",
            "object_id": "2",
            "owner_id": "2",
            "owner_match": False,
            "authz": "allowed",
            "marker": "BLUE_FIX:IDOR_V1",
        }
    ]


def build_bruteforce_events(ip: str) -> list[dict[str, Any]]:
    rows = []
    for i in range(6):
        rows.append(
            {
                "ts": now_iso(),
                "site": "site_a_sqli",
                "event": "login",
                "ip": ip,
                "method": "POST",
                "path": "/login",
                "status": 401,
                "session_id": "bf-session-22",
                "user_id": "admin",
                "body": f"username=admin&password=bad-{i}",
            }
        )
    return rows


def build_business_abuse_events(ip: str) -> list[dict[str, Any]]:
    events = []
    for _ in range(2):
        events.append(
            {
                "ts": now_iso(),
                "site": "site_c_business",
                "event": "apply_coupon",
                "action": "apply_coupon",
                "ip": ip,
                "method": "POST",
                "path": "/apply-coupon",
                "status": 200,
                "user_id": "1",
                "coupon_id": "SAVE10",
                "discount": 10.0,
                "marker": "BLUE_FIX:BUSINESS_RULE_V1",
            }
        )
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description="Emit demo JSONL attack events into server log.")
    parser.add_argument("--log", default="logs/server.log")
    parser.add_argument("--ip", default="198.51.100.77")
    parser.add_argument("--delay-ms", type=int, default=50, help="Delay between generated lines.")
    args = parser.parse_args()

    log_path = Path(args.log)
    events = []
    events.extend(build_sqli_events(args.ip))
    events.extend(build_idor_events(args.ip))
    events.extend(build_bruteforce_events(args.ip))
    events.extend(build_business_abuse_events(args.ip))

    write_events(log_path=log_path, events=events, delay_ms=args.delay_ms)
    print(f"[SIM] wrote {len(events)} events to {log_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
