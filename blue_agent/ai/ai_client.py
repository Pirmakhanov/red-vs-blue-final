from __future__ import annotations

import json
import os
from typing import Any

import requests

from blue_agent.ai.sanitize import sanitize_payload
from blue_agent.config import AISettings


def _safe_confidence(value: Any, default: float = 0.7) -> float:
    try:
        num = float(value)
    except Exception:
        return default
    if num < 0.0:
        return 0.0
    if num > 1.0:
        return 1.0
    return num


class AIClient:
    def __init__(self, settings: AISettings):
        self.settings = settings
        self.provider_in_use = settings.provider
        self._responses_url = os.getenv("OPENAI_RESPONSES_URL", "https://api.openai.com/v1/responses")

    def complete_json(
        self,
        task: str,
        payload: dict[str, Any],
        schema: dict[str, Any] | None = None,
        system_prompt: str = "",
    ) -> dict[str, Any]:
        if not self.settings.enabled:
            self.provider_in_use = "stub"
            return self._reason_stub(task=task, payload=payload)

        provider = self.settings.provider
        if provider == "openai":
            result = self._reason_openai(task=task, payload=payload, schema=schema, system_prompt=system_prompt)
            if isinstance(result, dict):
                self.provider_in_use = "openai"
                return result

        self.provider_in_use = "stub"
        return self._reason_stub(task=task, payload=payload)

    def reason(self, payload: dict[str, Any], task: str = "finding") -> dict[str, Any]:
        return self.complete_json(task=task, payload=payload)

    def _default_prompt(self, task: str) -> str:
        task_name = (task or "finding").strip().lower()
        if task_name == "chain":
            return (
                "You are Blue SOC assistant. Return strict JSON only. "
                "Summarize multi-step attack chain in concise, actionable language."
            )
        if task_name == "patch_plan":
            return (
                "You are secure code remediation assistant. Return strict JSON only. "
                "Provide deterministic patch plan and verification ideas."
            )
        return (
            "You are Blue SOC incident analyst. Return strict JSON only. "
            "Explain root cause, impact, why firewall is insufficient, and recommend block scope."
        )

    @staticmethod
    def _extract_text(data: dict[str, Any]) -> str:
        output_text = data.get("output_text")
        if isinstance(output_text, str) and output_text.strip():
            return output_text.strip()

        chunks: list[str] = []
        for item in data.get("output", []):
            if not isinstance(item, dict):
                continue
            for content in item.get("content", []):
                if not isinstance(content, dict):
                    continue
                text = content.get("text")
                if isinstance(text, str) and text.strip():
                    chunks.append(text.strip())
        return "\n".join(chunks).strip()

    @staticmethod
    def _parse_json_strict(text: str) -> dict[str, Any] | None:
        if not text:
            return None
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass

        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(text[start : end + 1])
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                return None
        return None

    def _reason_openai(
        self,
        task: str,
        payload: dict[str, Any],
        schema: dict[str, Any] | None,
        system_prompt: str,
    ) -> dict[str, Any] | None:
        api_key = os.getenv("OPENAI_API_KEY", "").strip()
        if not api_key:
            return None

        timeout = max(1, int(self.settings.timeout_sec))
        prompt = system_prompt or self._default_prompt(task)
        safe_payload = sanitize_payload(payload)

        request_body: dict[str, Any] = {
            "model": self.settings.model,
            "input": [
                {
                    "role": "system",
                    "content": [{"type": "input_text", "text": prompt}],
                },
                {
                    "role": "user",
                    "content": [{"type": "input_text", "text": json.dumps(safe_payload, ensure_ascii=False)}],
                },
            ],
        }
        if schema:
            request_body["text"] = {
                "format": {
                    "type": "json_schema",
                    "name": f"blue_{task}_schema",
                    "schema": schema,
                    "strict": True,
                }
            }

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        try:
            response = requests.post(
                self._responses_url,
                headers=headers,
                json=request_body,
                timeout=timeout,
            )
            if response.status_code >= 400:
                return None
            data = response.json()
            text = self._extract_text(data)
            return self._parse_json_strict(text)
        except Exception:
            return None

    def _reason_stub(self, task: str, payload: dict[str, Any]) -> dict[str, Any]:
        task_name = (task or "finding").strip().lower()
        finding_type = str(payload.get("finding_type", "unknown")).lower()
        severity = str(payload.get("severity", "low")).lower()
        target = str(payload.get("target_hint", "")).strip() or "unknown_target"
        evidence = payload.get("evidence_lines", []) or []
        context = payload.get("context", {}) or {}

        if task_name == "chain":
            stages = payload.get("chain_context", {}).get("stages") or []
            if not isinstance(stages, list):
                stages = []
            return {
                "ai_narrative": (
                    f"Attack chain observed: {' -> '.join(str(s) for s in stages) if stages else 'unknown stages'}; "
                    "sequence suggests coordinated probing then exploitation attempts."
                ),
                "ai_kill_chain_steps": [str(s) for s in stages if str(s).strip()],
            }

        if task_name == "patch_plan":
            return {
                "target_file_hint": target,
                "fix_steps": [
                    "Patch only code section near BLUE_FIX marker.",
                    "Keep logic deterministic and add minimal auth/validation checks.",
                    "Do not change unrelated routes or shared behavior.",
                ],
                "tests_to_add": [
                    "before/after regression for vulnerable endpoint",
                    "negative test for blocked exploit path",
                ],
                "logging_to_add": [
                    "security decision field (allowed/blocked) with actor/object context",
                ],
                "rollback_risks": [
                    "Potential behavior change for borderline valid requests.",
                ],
                "expected_after_fix": [
                    "Exploit payload no longer succeeds.",
                    "Endpoint returns 4xx for unauthorized abusive requests.",
                ],
            }

        recommended_scope = "ip"
        ttl = 600
        if finding_type == "bruteforce":
            recommended_scope = "user_id"
            ttl = 900
        elif finding_type in {"idor_context", "idor"}:
            recommended_scope = "session_id"
            ttl = 900
        elif finding_type in {"business_logic", "business_abuse", "race", "race_condition"}:
            recommended_scope = "endpoint"
            ttl = 300

        root_cause = f"Likely insecure handling for {finding_type} in {target}."
        impact = f"{severity.upper()} risk of unauthorized behavior and data exposure."
        why_not_firewall = (
            "Firewall does not have full application context (actor/object ownership, authz decisions, "
            "and multi-step state transitions)."
        )
        notes = f"Evidence count={len(evidence)}."

        if finding_type in {"idor_context", "idor"}:
            actor = context.get("user_id") or "unknown_actor"
            obj = context.get("object_id") or "unknown_object"
            owner_match = context.get("owner_match")
            root_cause = (
                f"Authorization context mismatch: actor={actor}, object={obj}, owner_match={owner_match}."
            )
            impact = "Horizontal privilege escalation / cross-tenant data exposure."

        if finding_type in {"business_logic", "business_abuse", "race", "race_condition"}:
            notes = "Validate server-side rules: coupon once, refund<=paid, idempotency keys."

        return {
            "ai_root_cause": root_cause,
            "ai_impact": impact,
            "why_not_firewall": why_not_firewall,
            "ai_confidence": _safe_confidence(0.74 if severity in {"medium", "high", "critical"} else 0.62),
            "ai_notes": notes,
            "ai_recommended_block": {
                "scope": recommended_scope,
                "ttl_seconds": ttl,
                "reason": f"ai_recommendation:{finding_type}",
            },
        }

