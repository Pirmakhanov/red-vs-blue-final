from __future__ import annotations

import json

import pytest

from blue_agent.ai.ai_client import AIClient, AIProviderError
from blue_agent.config import AISettings, get_ai_settings


def _settings(allow_stub_fallback: bool) -> AISettings:
    return AISettings(
        enabled=True,
        provider="openai",
        model="gpt-5-mini",
        profile="balanced",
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


def _ollama_settings() -> AISettings:
    return AISettings(
        enabled=True,
        provider="ollama",
        model="qwen2.5-coder:7b",
        profile="balanced",
        timeout_sec=1,
        allow_stub_fallback=False,
        override=False,
        stage="detect",
    )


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


def test_get_ai_settings_defaults_for_ollama(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLUE_AI_PROVIDER", "ollama")
    monkeypatch.delenv("BLUE_AI_MODEL", raising=False)
    monkeypatch.delenv("BLUE_AI_PROFILE", raising=False)

    detect_settings = get_ai_settings(stage="detect")
    heal_settings = get_ai_settings(stage="heal")

    assert detect_settings.provider == "ollama"
    assert detect_settings.model == "qwen2.5-coder:7b"
    assert heal_settings.provider == "ollama"
    assert heal_settings.model == "qwen2.5-coder:7b"


def test_get_ai_settings_defaults_to_ollama_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BLUE_AI_PROVIDER", raising=False)
    monkeypatch.delenv("BLUE_AI_MODEL", raising=False)
    monkeypatch.delenv("BLUE_AI_PROFILE", raising=False)

    settings = get_ai_settings(stage="detect")

    assert settings.provider == "ollama"
    assert settings.model == "qwen2.5-coder:7b"


def test_get_ai_settings_fast_demo_profile_for_ollama(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLUE_AI_PROVIDER", "ollama")
    monkeypatch.setenv("BLUE_AI_PROFILE", "fast-demo")
    monkeypatch.delenv("BLUE_AI_MODEL", raising=False)
    monkeypatch.delenv("BLUE_AI_TIMEOUT", raising=False)

    settings = get_ai_settings(stage="detect")

    assert settings.provider == "ollama"
    assert settings.profile == "fast-demo"
    assert settings.model == "qwen2:7b"
    assert settings.timeout_sec == 20


def test_ollama_provider_works_without_openai_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    class _DummyResponse:
        status_code = 200
        text = ""

        def json(self):
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "ai_root_cause": "test_root",
                                    "ai_impact": "test_impact",
                                    "why_not_firewall": "test_reason",
                                    "ai_confidence": 0.7,
                                    "ai_notes": "test_notes",
                                    "ai_recommended_block": {
                                        "scope": "ip",
                                        "ttl_seconds": 600,
                                        "reason": "test",
                                    },
                                }
                            )
                        }
                    }
                ]
            }

    def _fake_post(*args, **kwargs):
        return _DummyResponse()

    monkeypatch.setattr("blue_agent.ai.ai_client.requests.post", _fake_post)
    client = AIClient(_ollama_settings())

    result = client.complete_json(task="finding", payload=_payload())

    assert isinstance(result, dict)
    assert result.get("ai_root_cause") == "test_root"
    assert client.provider_in_use == "ollama"
    assert client.fallback_used is False
