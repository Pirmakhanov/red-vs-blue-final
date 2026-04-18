from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

DEFAULT_PROMPT_PATH = Path(__file__).resolve().parent / "assets" / "red_planner_prompt.md"


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    return value in {"1", "true", "yes", "y", "on"}


@dataclass
class RedAISettings:
    enabled: bool
    provider: str
    model: str
    timeout_sec: int


def get_red_ai_settings() -> RedAISettings:
    enabled = _env_bool("RED_AI_ENABLE", False)
    provider = os.getenv("RED_AI_PROVIDER", "ollama").strip().lower() or "ollama"
    model = os.getenv("RED_AI_MODEL", "").strip()
    if not model:
        if provider == "ollama":
            model = "qwen2.5-coder:7b"
        elif provider == "openai":
            model = "gpt-5-mini"
        else:
            model = "stub"
    timeout_sec = 20 if provider == "ollama" else 8
    if timeout_sec <= 0:
        timeout_sec = 8
    return RedAISettings(
        enabled=enabled,
        provider=provider,
        model=model,
        timeout_sec=timeout_sec,
    )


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


def plan_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "strategy": {"type": "string"},
            "steps": {
                "type": "array",
                "minItems": 1,
                "maxItems": 3,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "scenario_id": {"type": "string"},
                        "action_type": {"type": "string"},
                        "selected_action": {"type": "object"},
                        "replay": {"type": "boolean"},
                    },
                    "required": ["scenario_id", "action_type", "selected_action"],
                },
            },
        },
        "required": ["steps"],
    }


def validate_plan_schema(payload: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return False, ["payload_not_object"]

    steps = payload.get("steps")
    if not isinstance(steps, list) or not steps:
        errors.append("steps_missing_or_empty")
        return False, errors
    if len(steps) > 3:
        errors.append("too_many_steps")

    allowed_keys = {"scenario_id", "action_type", "selected_action", "replay"}
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            errors.append(f"step_{idx}_not_object")
            continue
        extra = set(step.keys()) - allowed_keys
        if extra:
            errors.append(f"step_{idx}_extra_keys")
        scenario_id = step.get("scenario_id")
        action_type = step.get("action_type")
        selected_action = step.get("selected_action")
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            errors.append(f"step_{idx}_scenario_id")
        if not isinstance(action_type, str) or not action_type.strip():
            errors.append(f"step_{idx}_action_type")
        if not isinstance(selected_action, dict):
            errors.append(f"step_{idx}_selected_action")
        replay = step.get("replay")
        if replay is not None and not isinstance(replay, bool):
            errors.append(f"step_{idx}_replay")

    return len(errors) == 0, errors


class RedAIPlanner:
    def __init__(self, settings: RedAISettings | None = None, prompt_path: Path | None = None):
        self.settings = settings or get_red_ai_settings()
        self.prompt_path = Path(prompt_path) if prompt_path else DEFAULT_PROMPT_PATH
        self._responses_url = os.getenv("OPENAI_RESPONSES_URL", "https://api.openai.com/v1/responses")
        self._ollama_chat_url = os.getenv("BLUE_OLLAMA_CHAT_URL", "http://localhost:11434/v1/chat/completions")
        self.last_error: dict[str, Any] | None = None

    def load_prompt(self) -> str:
        try:
            text = self.prompt_path.read_text(encoding="utf-8")
        except Exception:
            return "Return strict JSON only."
        return text.strip() or "Return strict JSON only."

    def build_payload(
        self,
        *,
        run_mode: str,
        scenarios: list[dict[str, Any]],
        previous_attempts: list[dict[str, Any]],
        memory_summary: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "run_mode": run_mode,
            "scenarios": scenarios,
            "previous_attempts": previous_attempts,
            "memory_summary": memory_summary,
        }

    def request_plan(
        self,
        *,
        run_mode: str,
        scenarios: list[dict[str, Any]],
        previous_attempts: list[dict[str, Any]],
        memory_summary: dict[str, Any],
    ) -> dict[str, Any] | None:
        if not self.settings.enabled:
            return None

        payload = self.build_payload(
            run_mode=run_mode,
            scenarios=scenarios,
            previous_attempts=previous_attempts,
            memory_summary=memory_summary,
        )
        schema = plan_schema()
        prompt = self.load_prompt()

        try:
            result = self._request_json(payload=payload, schema=schema, system_prompt=prompt)
        except AIProviderError as exc:
            self.last_error = getattr(exc, "error", {"message": str(exc)})
            return None
        except Exception as exc:
            self.last_error = {"message": "ai_request_failed", "exception": str(exc)}
            return None

        if not isinstance(result, dict):
            self.last_error = {"message": "ai_invalid_payload"}
            return None

        ok, errors = validate_plan_schema(result)
        if not ok:
            self.last_error = {"message": "ai_schema_invalid", "errors": errors}
            return None

        return result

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

    @staticmethod
    def _parse_json_strict(text: str) -> dict[str, Any] | None:
        if not text or not text.strip():
            return None
        try:
            parsed = json.loads(text)
        except Exception:
            return None
        if isinstance(parsed, dict):
            return parsed
        return None

    @staticmethod
    def _extract_openai_text(data: dict[str, Any]) -> str:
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
    def _extract_ollama_text(data: dict[str, Any]) -> str:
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

    def _request_json(
        self,
        *,
        payload: dict[str, Any],
        schema: dict[str, Any],
        system_prompt: str,
    ) -> dict[str, Any]:
        provider = (self.settings.provider or "ollama").strip().lower()
        if provider == "openai":
            return self._request_openai(payload=payload, schema=schema, system_prompt=system_prompt)
        if provider == "ollama":
            return self._request_ollama(payload=payload, schema=schema, system_prompt=system_prompt)
        if provider == "stub":
            raise AIProviderError(self._remember_error(message="ai_provider_stub"))
        raise AIProviderError(self._remember_error(message=f"unsupported_provider:{provider}"))

    def _request_openai(
        self,
        *,
        payload: dict[str, Any],
        schema: dict[str, Any],
        system_prompt: str,
    ) -> dict[str, Any]:
        api_key = os.getenv("OPENAI_API_KEY", "").strip()
        if not api_key:
            raise AIProviderError(self._remember_error(message="OPENAI_API_KEY is missing"))

        request_body: dict[str, Any] = {
            "model": self.settings.model,
            "input": [
                {
                    "role": "system",
                    "content": [{"type": "input_text", "text": system_prompt}],
                },
                {
                    "role": "user",
                    "content": [{"type": "input_text", "text": json.dumps(payload, ensure_ascii=False)}],
                },
            ],
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": "red_planner_schema",
                    "schema": schema,
                    "strict": True,
                }
            },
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
                timeout=max(1, int(self.settings.timeout_sec)),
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

        text = self._extract_openai_text(data)
        parsed = self._parse_json_strict(text)
        if not parsed:
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message="openai_invalid_json_payload",
                    text=text,
                )
            )
        return parsed

    def _request_ollama(
        self,
        *,
        payload: dict[str, Any],
        schema: dict[str, Any],
        system_prompt: str,
    ) -> dict[str, Any]:
        prompt = system_prompt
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
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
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
                timeout=max(1, int(self.settings.timeout_sec)),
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

        text = self._extract_ollama_text(data)
        parsed = self._parse_json_strict(text)
        if not parsed:
            raise AIProviderError(
                self._remember_error(
                    status=response.status_code,
                    message="ollama_invalid_json_payload",
                    text=text,
                )
            )
        return parsed
