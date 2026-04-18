from __future__ import annotations

import os
import re
import time
from typing import Any

import requests


class OllamaError(RuntimeError):
    pass


def build_messages(system_prompt: str, initial_user_msg: str, history: list[dict[str, str]]) -> list[dict[str, str]]:
    messages: list[dict[str, str]] = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    if initial_user_msg:
        messages.append({"role": "user", "content": initial_user_msg})
    for entry in history:
        if not isinstance(entry, dict):
            continue
        role = str(entry.get("role") or "").strip()
        content = str(entry.get("content") or "")
        if role and content is not None:
            messages.append({"role": role, "content": content})
    return messages


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(str(raw).strip())
    except Exception:
        return default
    return value if value > 0 else default


def _call_groq(
    messages: list[dict[str, Any]],
    model: str | None = None,
    timeout: int | None = None,
    temperature: float = 0.2,
) -> str:
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key:
        raise OllamaError("groq_missing_api_key")

    model_name = model or os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
    model_name = str(model_name).strip() or "llama-3.3-70b-versatile"
    timeout_sec = timeout if timeout is not None else _env_int("GROQ_TIMEOUT", 30)

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    body = {
        "model": model_name,
        "messages": messages,
        "temperature": float(temperature),
        "max_tokens": 4096,
    }

    max_retries = 3
    for attempt in range(max_retries + 1):
        try:
            response = requests.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers=headers,
                json=body,
                timeout=timeout_sec,
            )
        except requests.Timeout as exc:
            raise OllamaError("groq_timeout") from exc
        except requests.RequestException as exc:
            raise OllamaError(f"groq_request_error:{exc}") from exc

        if response.status_code >= 400:
            try:
                error_payload = response.json()
            except ValueError:
                error_payload = None

            message = ""
            if isinstance(error_payload, dict):
                error_obj = error_payload.get("error")
                if isinstance(error_obj, dict):
                    message = str(error_obj.get("message") or "").strip()

            if response.status_code == 429 and attempt < max_retries:
                match = re.search(r"try again in\s+([0-9]+(?:\.[0-9]+)?)s", message, flags=re.IGNORECASE)
                delay = float(match.group(1)) if match else 45.0
                print(f"Groq rate limit hit, waiting {delay}s...", flush=True)
                time.sleep(delay)
                continue

            if message:
                raise OllamaError(f"groq_http_{response.status_code}:{message}")
            raise OllamaError(f"groq_http_{response.status_code}")
        break

    try:
        data = response.json()
    except ValueError as exc:
        raise OllamaError("groq_invalid_json_response") from exc

    choices = data.get("choices") if isinstance(data, dict) else None
    if not isinstance(choices, list) or not choices:
        raise OllamaError("groq_missing_choices")
    first_choice = choices[0]
    if not isinstance(first_choice, dict):
        raise OllamaError("groq_invalid_choice")
    message = first_choice.get("message")
    if not isinstance(message, dict):
        raise OllamaError("groq_missing_message")
    content = message.get("content")
    if not isinstance(content, str) or not content.strip():
        raise OllamaError("groq_missing_content")
    return content


def call_ollama(
    messages: list[dict[str, Any]],
    model: str | None = None,
    timeout: int | None = None,
    temperature: float = 0.2,
) -> str:
    host = os.getenv("OLLAMA_HOST", "http://localhost:11434").strip() or "http://localhost:11434"
    host = host.rstrip("/")
    model_name = model or os.getenv("OLLAMA_MODEL", "llama3.1:8b")
    model_name = str(model_name).strip() or "llama3.1:8b"
    timeout_sec = timeout if timeout is not None else _env_int("OLLAMA_TIMEOUT", 60)

    body = {
        "model": model_name,
        "messages": messages,
        "stream": False,
        "options": {"temperature": float(temperature)},
    }

    try:
        response = requests.post(
            f"{host}/api/chat",
            json=body,
            timeout=timeout_sec,
        )
    except requests.Timeout as exc:
        raise OllamaError("ollama_timeout") from exc
    except requests.RequestException as exc:
        raise OllamaError(f"ollama_request_error:{exc}") from exc

    if response.status_code >= 400:
        raise OllamaError(f"ollama_http_{response.status_code}")

    try:
        data = response.json()
    except ValueError as exc:
        raise OllamaError("ollama_invalid_json_response") from exc

    message = data.get("message") if isinstance(data, dict) else None
    if not isinstance(message, dict):
        raise OllamaError("ollama_missing_message")
    content = message.get("content")
    if not isinstance(content, str) or not content.strip():
        raise OllamaError("ollama_missing_content")
    return content


def call_llm(
    messages: list[dict[str, Any]],
    model: str | None = None,
    timeout: int | None = None,
    temperature: float = 0.2,
) -> str:
    provider = str(os.getenv("LLM_PROVIDER", "ollama") or "ollama").strip().lower() or "ollama"
    if provider == "ollama":
        return call_ollama(messages, model=model, timeout=timeout, temperature=temperature)
    if provider == "groq":
        return _call_groq(messages, model=model, timeout=timeout, temperature=temperature)
    raise OllamaError(f"unsupported_llm_provider:{provider}")
