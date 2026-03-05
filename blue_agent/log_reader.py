from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


_LOGIN_QUERY_RE = re.compile(r"SQL-\w+:\s*(?P<query>.+)$", re.IGNORECASE)


def _parse_ts(raw: Any) -> tuple[str | None, datetime | None]:
    if raw is None:
        return None, None
    text = str(raw).strip()
    if not text:
        return None, None
    try:
        norm = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return text, dt
    except Exception:
        return text, None


def _to_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except Exception:
        return None


def _to_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in {"true", "1", "yes", "y"}:
        return True
    if text in {"false", "0", "no", "n"}:
        return False
    return None


def _to_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


def _parse_structured_line(line: str) -> dict[str, Any] | None:
    text = line.strip()
    if not text.startswith("{"):
        return None
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    try:
        obj = ast.literal_eval(text)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    return None


@dataclass
class LogEvent:
    line_id: int
    ts_raw: str | None
    ts: datetime | None
    method: str
    path: str
    status: int | None
    ip: str
    user_id: str | None
    object_id: str | None
    authz: str | None
    owner_match: bool | None
    owner_id: str | None
    session_id: str | None
    event: str | None
    site: str | None
    marker: str | None
    action: str | None
    query: str
    body: str
    raw_line: str
    data: dict[str, Any]

    def searchable_text(self) -> str:
        parts = [
            self.method,
            self.path,
            self.query,
            self.body,
            _to_str(self.user_id),
            _to_str(self.object_id),
            _to_str(self.authz),
            self.raw_line,
        ]
        return " ".join(p for p in parts if p).lower()

    def evidence(self, max_chars: int = 220) -> dict[str, Any]:
        excerpt = self.raw_line[:max_chars]
        payload = {
            "line_id": self.line_id,
            "ts": self.ts_raw,
            "excerpt": excerpt,
            "site": self.site,
            "path": self.path,
            "method": self.method,
            "status": self.status,
            "user_id": self.user_id,
            "object_id": self.object_id,
            "session_id": self.session_id,
            "marker": self.marker,
            "action": self.action,
        }
        if self.query:
            payload["query"] = self.query[:160]
        if self.body:
            payload["payload"] = self.body[:160]
        if "coupon_id" in self.data:
            payload["coupon_id"] = _to_str(self.data.get("coupon_id")) or None
        if "discount" in self.data:
            payload["discount"] = self.data.get("discount")
        return payload


def _event_from_line(line: str, line_id: int) -> LogEvent:
    raw_line = line.rstrip("\n")
    obj = _parse_structured_line(raw_line) or {}
    ts_raw, ts = _parse_ts(obj.get("ts") or obj.get("timestamp") or obj.get("@timestamp"))

    method = _to_str(obj.get("method")).upper()
    path = _to_str(obj.get("path") or obj.get("uri") or obj.get("url"))
    status = _to_int(obj.get("status") or obj.get("code") or obj.get("http_status"))
    ip = _to_str(obj.get("ip") or obj.get("remote_addr") or obj.get("client_ip"))

    user_id = _to_str(obj.get("user_id") or obj.get("actor_id") or obj.get("uid") or obj.get("username")) or None
    object_id = _to_str(obj.get("object_id") or obj.get("resource_id") or obj.get("obj_id")) or None
    authz = _to_str(obj.get("authz") or obj.get("authorization") or obj.get("decision")) or None
    owner_match = _to_bool(obj.get("owner_match"))
    owner_id = _to_str(obj.get("owner_id") or obj.get("resource_owner")) or None
    session_id = _to_str(obj.get("session_id") or obj.get("session") or obj.get("request_id")) or None
    event = _to_str(obj.get("event")) or None
    site = _to_str(obj.get("site")) or None
    marker = _to_str(obj.get("marker")) or None
    action = _to_str(obj.get("action")) or None

    query = _to_str(obj.get("query"))
    body = _to_str(obj.get("body") or obj.get("payload") or obj.get("params"))

    # Tolerant parsing for legacy plain-text login logs.
    if not obj and raw_line.startswith("[LOGIN]"):
        method = "POST"
        path = "/login"
        event = "login"
        m = _LOGIN_QUERY_RE.search(raw_line)
        if m:
            query = m.group("query")

    return LogEvent(
        line_id=line_id,
        ts_raw=ts_raw,
        ts=ts,
        method=method,
        path=path,
        status=status,
        ip=ip,
        user_id=user_id,
        object_id=object_id,
        authz=authz,
        owner_match=owner_match,
        owner_id=owner_id,
        session_id=session_id,
        event=event,
        site=site,
        marker=marker,
        action=action,
        query=query,
        body=body,
        raw_line=raw_line,
        data=obj,
    )


def read_events(log_path: str | Path) -> list[LogEvent]:
    path = Path(log_path)
    if not path.exists():
        return []

    events: list[LogEvent] = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for idx, line in enumerate(f, start=1):
            if not line.strip():
                continue
            events.append(_event_from_line(line, line_id=idx))
    return events


def parse_line_tolerant(line: str, line_id: int) -> tuple[LogEvent | None, str | None]:
    raw = line.strip()
    if not raw:
        return None, "empty_line"

    is_login_legacy = raw.startswith("[LOGIN]")
    is_structured = raw.startswith("{")
    if is_structured and _parse_structured_line(raw) is None:
        return None, "broken_structured_line"
    if not is_structured and not is_login_legacy:
        return None, "unrecognized_format"

    try:
        return _event_from_line(line, line_id=line_id), None
    except Exception as exc:
        return None, f"parse_error:{exc.__class__.__name__}"


def read_new_events_with_offset(
    log_path: str | Path,
    offset: int,
    line_no: int,
) -> tuple[list[LogEvent], list[dict[str, Any]], int, int]:
    path = Path(log_path)
    if not path.exists():
        return [], [], 0, 0

    current_size = path.stat().st_size
    if current_size < offset:
        offset = 0
        line_no = 0

    events: list[LogEvent] = []
    skipped: list[dict[str, Any]] = []

    with path.open("rb") as f:
        f.seek(offset)
        while True:
            pos = f.tell()
            raw_line = f.readline()
            if not raw_line:
                break
            if not raw_line.endswith(b"\n"):
                # Keep partial line for next polling cycle.
                f.seek(pos)
                break

            decoded = raw_line.decode("utf-8", errors="ignore")
            next_line_no = line_no + 1
            ev, reason = parse_line_tolerant(decoded, line_id=next_line_no)
            line_no = next_line_no
            if ev is None:
                skipped.append({"line_id": next_line_no, "reason": reason or "parse_skipped"})
            else:
                events.append(ev)

        new_offset = f.tell()

    return events, skipped, new_offset, line_no
