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


class AIProviderError(RuntimeError):
    def __init__(self, error: dict[str, Any]):
        self.error = error
        message = (
            str(error.get("message") or "")
            or str(error.get("text") or "")
            or str(error.get("exception") or "")
            or "ai_provider_error"
        )
        super().__init__(message)


class AIClient:
    def __init__(self, settings: AISettings):
        self.settings = settings
        self.provider_requested = settings.provider
        self.provider_in_use = "stub" if not settings.enabled else settings.provider
        self.fallback_used = False
        self.last_error: dict[str, Any] | None = None
        self._responses_url = os.getenv("OPENAI_RESPONSES_URL", "https://api.openai.com/v1/responses")
        self._ollama_chat_url = os.getenv("BLUE_OLLAMA_CHAT_URL", "http://localhost:11434/v1/chat/completions")

    def runtime_state(self) -> dict[str, Any]:
        provider_used = self.provider_in_use
        if provider_used not in {"openai", "ollama", "stub"}:
            provider_used = "stub"
        return {
            "ai_provider_requested": self.provider_requested,
            "ai_provider_used": provider_used,
            "ai_fallback_used": bool(self.fallback_used),
            "ai_error": dict(self.last_error) if isinstance(self.last_error, dict) else None,
        }

    def _remember_error(
        self,
        *,
        status: int | None = None,
        message: str | None = None,
        text: str | None = None,
        exception: Exception | str | None = None,
    ) -> dict[str, Any]:
        error: dict[str, Any] = {}
        if status is not None:
            error["status"] = int(status)
        if message:
            error["message"] = str(message)
        if text:
            error["text"] = str(text)[:1000]
        if exception is not None:
            error["exception"] = str(exception)
        if not error:
            error["message"] = "ai_provider_error"
        self.last_error = error
        return error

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
            try:
                result = self._reason_openai(task=task, payload=payload, schema=schema, system_prompt=system_prompt)
                self.provider_in_use = "openai"
                return result
            except AIProviderError:
                if self.settings.allow_stub_fallback:
                    self.provider_in_use = "stub"
                    self.fallback_used = True
                    return self._reason_stub(task=task, payload=payload)
                self.provider_in_use = "openai"
                raise

        if provider == "ollama":
            try:
                result = self._reason_ollama(task=task, payload=payload, schema=schema, system_prompt=system_prompt)
                self.provider_in_use = "ollama"
                return result
            except AIProviderError:
                if self.settings.allow_stub_fallback:
                    self.provider_in_use = "stub"
                    self.fallback_used = True
                    return self._reason_stub(task=task, payload=payload)
                self.provider_in_use = "ollama"
                raise

        if provider == "stub":
            self.provider_in_use = "stub"
            return self._reason_stub(task=task, payload=payload)

        error = self._remember_error(message=f"unsupported_provider:{provider}")
        if self.settings.allow_stub_fallback:
            self.provider_in_use = "stub"
            self.fallback_used = True
            return self._reason_stub(task=task, payload=payload)
        raise AIProviderError(error)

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

    @staticmethod
    def _extract_chat_text(data: dict[str, Any]) -> str:
        choices = data.get("choices")
        if not isinstance(choices, list):
            return ""
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue
            content = message.get("content")
            if isinstance(content, str) and content.strip():
                return content.strip()
        return ""

    def _reason_openai(
        self,
        task: str,
        payload: dict[str, Any],
        schema: dict[str, Any] | None,
        system_prompt: str,
    ) -> dict[str, Any]:
        api_key = os.getenv("OPENAI_API_KEY", "").strip()
        if not api_key:
            raise AIProviderError(self._remember_error(message="OPENAI_API_KEY is missing"))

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
        except requests.Timeout as exc:
            raise AIProviderError(self._remember_error(message="openai_timeout", exception=exc)) from exc
        except requests.RequestException as exc:
            raise AIProviderError(self._remember_error(message="openai_request_error", exception=exc)) from exc
        except Exception as exc:
            raise AIProviderError(self._remember_error(message="openai_request_exception", exception=exc)) from exc

        if response.status_code >= 400:
            message = ""
            try:
                body = response.json()
                if isinstance(body, dict):
                    error_block = body.get("error", {})
                    if isinstance(error_block, dict):
                        message = str(error_block.get("message", "")).strip()
            except Exception:
                pass
            if not message:
                message = f"openai_http_{response.status_code}"
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message=message,
                    text=response.text,
                )
            )

        try:
            data = response.json()
        except ValueError as exc:
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message="openai_invalid_json_response",
                    text=response.text,
                    exception=exc,
                )
            ) from exc

        text = self._extract_text(data)
        if not text:
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message="openai_empty_output_text",
                    text=response.text,
                )
            )
        parsed = self._parse_json_strict(text)
        if not isinstance(parsed, dict):
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message="openai_invalid_json_payload",
                    text=text,
                )
            )
        return parsed

    def _reason_ollama(
        self,
        task: str,
        payload: dict[str, Any],
        schema: dict[str, Any] | None,
        system_prompt: str,
    ) -> dict[str, Any]:
        timeout = max(1, int(self.settings.timeout_sec))
        prompt = system_prompt or self._default_prompt(task)
        safe_payload = sanitize_payload(payload)

        if schema:
            prompt = (
                f"{prompt}\n"
                "Return only a JSON object that follows this schema exactly:\n"
                f"{json.dumps(schema, ensure_ascii=False)}"
            )

        request_body: dict[str, Any] = {
            "model": self.settings.model,
            "messages": [
                {"role": "system", "content": prompt},
                {"role": "user", "content": json.dumps(safe_payload, ensure_ascii=False)},
            ],
            "stream": False,
            "temperature": 0,
            "response_format": {"type": "json_object"},
        }

        headers = {"Content-Type": "application/json"}
        ollama_api_key = os.getenv("OLLAMA_API_KEY", "").strip()
        if ollama_api_key:
            headers["Authorization"] = f"Bearer {ollama_api_key}"

        try:
            response = requests.post(
                self._ollama_chat_url,
                headers=headers,
                json=request_body,
                timeout=timeout,
            )
        except requests.Timeout as exc:
            raise AIProviderError(self._remember_error(message="ollama_timeout", exception=exc)) from exc
        except requests.RequestException as exc:
            raise AIProviderError(self._remember_error(message="ollama_request_error", exception=exc)) from exc
        except Exception as exc:
            raise AIProviderError(self._remember_error(message="ollama_request_exception", exception=exc)) from exc

        if response.status_code >= 400:
            message = ""
            try:
                body = response.json()
                if isinstance(body, dict):
                    message = str(body.get("error", "")).strip()
            except Exception:
                pass
            if not message:
                message = f"ollama_http_{response.status_code}"
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message=message,
                    text=response.text,
                )
            )

        try:
            data = response.json()
        except ValueError as exc:
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message="ollama_invalid_json_response",
                    text=response.text,
                    exception=exc,
                )
            ) from exc

        text = self._extract_chat_text(data)
        if not text:
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message="ollama_empty_output_text",
                    text=response.text,
                )
            )

        parsed = self._parse_json_strict(text)
        if not isinstance(parsed, dict):
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message="ollama_invalid_json_payload",
                    text=text,
                )
            )
        return parsed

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
