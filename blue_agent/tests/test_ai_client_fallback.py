from __future__ import annotations

import pytest

from blue_agent.ai.ai_client import AIClient, AIProviderError
from blue_agent.config import AISettings, get_ai_settings


def _settings(allow_stub_fallback: bool) -> AISettings:
    return AISettings(
        enabled=True,
        provider="openai",
        model="gpt-5-mini",
        timeout_sec=1,
        allow_stub_fallback=allow_stub_fallback,
        override=False,
        stage="detect",
    )


def _payload() -> dict[str, object]:
    return {
        "finding_type": "sqli",
        "severity": "high",
        "target_hint": "sites/site_a_sqli/app.py",
        "evidence_lines": ["SELECT * FROM users WHERE username='admin'"],
        "context": {},
    }


def test_openai_missing_key_fallback_enabled_uses_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    client = AIClient(_settings(allow_stub_fallback=True))

    result = client.complete_json(task="finding", payload=_payload())

    assert isinstance(result, dict)
    assert client.provider_in_use == "stub"
    assert client.fallback_used is True
    assert isinstance(client.last_error, dict)
    assert "OPENAI_API_KEY" in str(client.last_error.get("message", ""))


def test_openai_missing_key_fallback_disabled_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    client = AIClient(_settings(allow_stub_fallback=False))

    with pytest.raises(AIProviderError):
        client.complete_json(task="finding", payload=_payload())

    assert client.provider_in_use == "openai"
    assert client.fallback_used is False
    assert isinstance(client.last_error, dict)
    assert "OPENAI_API_KEY" in str(client.last_error.get("message", ""))


def test_get_ai_settings_keeps_openai_provider_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("BLUE_AI_PROVIDER", "openai")
    monkeypatch.delenv("BLUE_AI_ALLOW_STUB_FALLBACK", raising=False)

    settings = get_ai_settings(stage="detect")

    assert settings.provider == "openai"
    assert settings.allow_stub_fallback is False
