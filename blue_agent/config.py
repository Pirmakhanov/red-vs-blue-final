from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    return value in {"1", "true", "yes", "y", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw.strip())
    except Exception:
        return default


@dataclass
class AISettings:
    enabled: bool
    provider: str
    model: str
    profile: str
    timeout_sec: int
    allow_stub_fallback: bool
    override: bool
    stage: str


def _normalize_ai_profile(value: str | None) -> str:
    profile = str(value or "balanced").strip().lower()
    if profile not in {"balanced", "fast-demo"}:
        return "balanced"
    return profile


def get_ai_settings(stage: str = "watch") -> AISettings:
    stage_name = (stage or "watch").strip().lower()
    if stage_name not in {"watch", "detect", "heal"}:
        stage_name = "watch"

    provider = os.getenv("BLUE_AI_PROVIDER", "ollama").strip().lower() or "ollama"
    profile = _normalize_ai_profile(os.getenv("BLUE_AI_PROFILE", "balanced"))

    model = os.getenv("BLUE_AI_MODEL", "").strip()
    if not model:
        if provider == "ollama":
            model = "qwen2:7b" if profile == "fast-demo" else "qwen2.5-coder:7b"
        else:
            if stage_name == "heal":
                model = "gpt-5.2"
            else:
                model = "gpt-5-mini"

    timeout_default = 20 if provider == "ollama" else 8
    timeout_sec = _env_int("BLUE_AI_TIMEOUT", timeout_default)
    if timeout_sec <= 0:
        timeout_sec = timeout_default

    return AISettings(
        enabled=_env_bool("BLUE_AI_ENABLE", True),
        provider=provider,
        model=model,
        profile=profile,
        timeout_sec=timeout_sec,
        allow_stub_fallback=_env_bool("BLUE_AI_ALLOW_STUB_FALLBACK", False),
        override=_env_bool("BLUE_AI_OVERRIDE", False),
        stage=stage_name,
    )
