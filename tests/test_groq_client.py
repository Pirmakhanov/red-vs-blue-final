from __future__ import annotations

import pytest

from common.ollama_client import OllamaError, call_llm


class FakeResponse:
    def __init__(self, status_code: int = 200, payload: dict | None = None):
        self.status_code = status_code
        self._payload = payload or {"choices": [{"message": {"content": "ok"}}]}

    def json(self):
        return self._payload


def test_call_llm_groq_provider(monkeypatch):
    captured = {}

    def fake_post(url, headers=None, json=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json
        captured["timeout"] = timeout
        return FakeResponse(payload={"choices": [{"message": {"content": "groq ok"}}]})

    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setenv("GROQ_TIMEOUT", "17")
    monkeypatch.setattr("common.ollama_client.requests.post", fake_post)

    result = call_llm([{"role": "user", "content": "hello"}], temperature=0.3)

    assert result == "groq ok"
    assert captured["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer test-key"
    assert captured["headers"]["Content-Type"] == "application/json"
    assert captured["json"]["model"] == "llama-3.3-70b-versatile"
    assert captured["json"]["messages"] == [{"role": "user", "content": "hello"}]
    assert captured["json"]["temperature"] == 0.3
    assert captured["json"]["max_tokens"] == 4096
    assert captured["timeout"] == 17


def test_call_llm_groq_retries_on_429(monkeypatch, capsys):
    responses = [
        FakeResponse(status_code=429, payload={"error": {"message": "Rate limit hit, try again in 1.25s"}}),
        FakeResponse(payload={"choices": [{"message": {"content": "groq ok"}}]}),
    ]
    sleeps = []

    def fake_post(url, headers=None, json=None, timeout=None):
        return responses.pop(0)

    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setattr("common.ollama_client.requests.post", fake_post)
    monkeypatch.setattr("common.ollama_client.time.sleep", lambda delay: sleeps.append(delay))

    result = call_llm([{"role": "user", "content": "hello"}])

    assert result == "groq ok"
    assert sleeps == [1.25]
    assert "Groq rate limit hit, waiting 1.25s..." in capsys.readouterr().out


def test_call_llm_groq_raises_after_three_retries(monkeypatch, capsys):
    calls = {"count": 0}
    sleeps = []

    def fake_post(url, headers=None, json=None, timeout=None):
        calls["count"] += 1
        return FakeResponse(status_code=429, payload={"error": {"message": "Rate limit hit"}})

    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setattr("common.ollama_client.requests.post", fake_post)
    monkeypatch.setattr("common.ollama_client.time.sleep", lambda delay: sleeps.append(delay))

    with pytest.raises(OllamaError, match="groq_http_429:Rate limit hit"):
        call_llm([{"role": "user", "content": "hello"}])

    assert calls["count"] == 4
    assert sleeps == [45.0, 45.0, 45.0]
    assert capsys.readouterr().out.count("Groq rate limit hit, waiting 45.0s...") == 3


def test_call_llm_ollama_fallback(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setattr(
        "common.ollama_client.call_ollama",
        lambda messages, model=None, timeout=None, temperature=0.2: "ollama ok",
    )

    result = call_llm([{"role": "user", "content": "hello"}], model="x", timeout=9, temperature=0.4)

    assert result == "ollama ok"


def test_call_llm_groq_missing_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    with pytest.raises(OllamaError, match="groq_missing_api_key"):
        call_llm([{"role": "user", "content": "hello"}])
