from __future__ import annotations

from typing import Any

from blue_agent.log_reader import LogEvent
from blue_agent.response.block_store import BlockStore


SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _severity_rank(value: str | None) -> int:
    if not value:
        return 0
    return SEVERITY_RANK.get(value.strip().lower(), 0)


class ResponseEngine:
    def __init__(self, store: BlockStore):
        self.store = store

    @staticmethod
    def _context_from_finding(finding: dict[str, Any], events_by_line: dict[int, LogEvent]) -> dict[str, Any]:
        ctx = {"ip": None, "user_id": None, "session_id": None, "endpoint": None}
        for item in finding.get("evidence", []):
            line_id = item.get("line_id")
            if not isinstance(line_id, int):
                continue
            ev = events_by_line.get(line_id)
            if ev is None:
                continue
            if not ctx["ip"] and ev.ip:
                ctx["ip"] = ev.ip
            if not ctx["user_id"] and ev.user_id:
                ctx["user_id"] = ev.user_id
            if not ctx["session_id"] and ev.session_id:
                ctx["session_id"] = ev.session_id
            if not ctx["endpoint"] and ev.path:
                ctx["endpoint"] = ev.path
        return ctx

    @staticmethod
    def _dedupe_actions(actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for action in actions:
            scope = str(action.get("scope", ""))
            value = str(action.get("value", ""))
            key = (scope, value)
            if not scope or not value or key in seen:
                continue
            seen.add(key)
            out.append(action)
        return out

    def _actions_for_finding(self, finding: dict[str, Any], context: dict[str, Any]) -> list[dict[str, Any]]:
        finding_type = str(finding.get("type", "")).strip().lower()
        severity = str(finding.get("severity", "")).strip().lower()
        reason = f"auto_block:{finding_type}"

        actions: list[dict[str, Any]] = []

        if finding_type in {"sqli", "xss", "traversal", "scan"}:
            if context.get("ip"):
                actions.append(
                    {
                        "scope": "ip",
                        "value": context["ip"],
                        "ttl_sec": 600,
                        "reason": reason,
                        "finding_type": finding_type,
                        "severity": severity,
                        "meta": {"target_hint": finding.get("target_hint", "")},
                    }
                )

        elif finding_type == "bruteforce":
            if context.get("ip"):
                actions.append(
                    {
                        "scope": "ip",
                        "value": context["ip"],
                        "ttl_sec": 900,
                        "reason": reason,
                        "finding_type": finding_type,
                        "severity": severity,
                        "meta": {"user_id": context.get("user_id")},
                    }
                )
            if context.get("user_id"):
                actions.append(
                    {
                        "scope": "user_id",
                        "value": context["user_id"],
                        "ttl_sec": 900,
                        "reason": reason,
                        "finding_type": finding_type,
                        "severity": severity,
                        "meta": {"ip": context.get("ip")},
                    }
                )

        elif finding_type in {"idor_context", "idor"}:
            if context.get("endpoint"):
                actions.append(
                    {
                        "scope": "endpoint",
                        "value": context["endpoint"],
                        "ttl_sec": 900,
                        "reason": reason,
                        "finding_type": finding_type,
                        "severity": severity,
                        "meta": {"user_id": context.get("user_id"), "ip": context.get("ip")},
                    }
                )
            elif context.get("session_id"):
                actions.append(
                    {
                        "scope": "session_id",
                        "value": context["session_id"],
                        "ttl_sec": 900,
                        "reason": reason,
                        "finding_type": finding_type,
                        "severity": severity,
                        "meta": {"user_id": context.get("user_id"), "ip": context.get("ip")},
                    }
                )
            elif context.get("user_id"):
                actions.append(
                    {
                        "scope": "user_id",
                        "value": context["user_id"],
                        "ttl_sec": 900,
                        "reason": reason,
                        "finding_type": finding_type,
                        "severity": severity,
                        "meta": {"ip": context.get("ip")},
                    }
                )
            elif context.get("ip"):
                actions.append(
                    {
                        "scope": "ip",
                        "value": context["ip"],
                        "ttl_sec": 900,
                        "reason": reason,
                        "finding_type": finding_type,
                        "severity": severity,
                        "meta": {},
                    }
                )

        elif finding_type in {"business_logic", "business_abuse", "race", "race_condition"}:
            if context.get("endpoint"):
                actions.append(
                    {
                        "scope": "endpoint",
                        "value": context["endpoint"],
                        "ttl_sec": 300,
                        "reason": reason,
                        "finding_type": finding_type,
                        "severity": severity,
                        "meta": {"ip": context.get("ip")},
                    }
                )
            if context.get("ip"):
                actions.append(
                    {
                        "scope": "ip",
                        "value": context["ip"],
                        "ttl_sec": 600,
                        "reason": reason,
                        "finding_type": finding_type,
                        "severity": severity,
                        "meta": {"endpoint": context.get("endpoint")},
                    }
                )

        return actions

    def _actions_from_ai_recommendation(self, finding: dict[str, Any], context: dict[str, Any]) -> list[dict[str, Any]]:
        rec = finding.get("ai_recommended_block")
        if not isinstance(rec, dict):
            return []
        scope = str(rec.get("scope", "")).strip()
        if scope not in {"ip", "user_id", "session_id", "endpoint"}:
            return []

        value = rec.get("value")
        if not value:
            value = context.get(scope)
        if not value:
            return []

        ttl = rec.get("ttl_seconds", rec.get("ttl_sec", 0))
        try:
            ttl_sec = int(ttl)
        except Exception:
            ttl_sec = 0
        if ttl_sec <= 0:
            return []

        finding_type = str(finding.get("type", "")).strip().lower()
        severity = str(finding.get("severity", "")).strip().lower()
        reason = str(rec.get("reason") or f"ai_block:{finding_type}")
        return [
            {
                "scope": scope,
                "value": str(value),
                "ttl_sec": ttl_sec,
                "reason": reason,
                "finding_type": finding_type,
                "severity": severity,
                "meta": {"source": "ai_override"},
            }
        ]

    def process_findings(
        self,
        findings: list[dict[str, Any]],
        events_by_line: dict[int, LogEvent],
        min_severity: str = "medium",
        allow_ai_override: bool = False,
    ) -> dict[str, Any]:
        threshold = _severity_rank(min_severity)
        actions: list[dict[str, Any]] = []

        for finding in findings:
            if _severity_rank(str(finding.get("severity"))) < threshold:
                continue
            context = self._context_from_finding(finding, events_by_line)
            if allow_ai_override:
                ai_actions = self._actions_from_ai_recommendation(finding, context)
                if ai_actions:
                    actions.extend(ai_actions)
                    continue
            actions.extend(self._actions_for_finding(finding, context))

        actions = self._dedupe_actions(actions)
        result = self.store.upsert_many(actions)
        result["actions"] = actions
        result["blocked_count"] = int(result.get("changed", 0))
        return result
