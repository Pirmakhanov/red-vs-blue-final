from __future__ import annotations

import pytest

from common.ollama_client import OllamaError, build_messages, call_ollama


class FakeResponse:
    def __init__(self, status_code: int = 200, payload: dict | None = None):
        self.status_code = status_code
        self._payload = payload or {"message": {"content": "ok"}}

    def json(self):
        return self._payload


def test_build_messages():
    messages = build_messages(
        "system",
        "user",
        [{"role": "assistant", "content": "reply"}],
    )
    assert messages == [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "user"},
        {"role": "assistant", "content": "reply"},
    ]


def test_call_ollama_sends_payload(monkeypatch):
    captured = {}

    def fake_post(url, json=None, timeout=None):
        captured["url"] = url
        captured["json"] = json
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setenv("OLLAMA_HOST", "http://localhost:11434")
    monkeypatch.setenv("OLLAMA_MODEL", "llama3.1:8b")
    monkeypatch.setenv("OLLAMA_TIMEOUT", "12")
    monkeypatch.setattr("common.ollama_client.requests.post", fake_post)

    result = call_ollama([{"role": "user", "content": "hi"}], temperature=0.2)
    assert result == "ok"
    assert captured["url"] == "http://localhost:11434/api/chat"
    assert captured["json"]["model"] == "llama3.1:8b"
    assert captured["json"]["messages"][0]["role"] == "user"
    assert captured["json"]["stream"] is False
    assert captured["json"]["options"]["temperature"] == 0.2
    assert captured["timeout"] == 12


def test_call_ollama_http_error_raises(monkeypatch):
    def fake_post(_url, json=None, timeout=None):
        return FakeResponse(status_code=500)

    monkeypatch.setattr("common.ollama_client.requests.post", fake_post)

    with pytest.raises(OllamaError):
        call_ollama([{"role": "user", "content": "hi"}])


def test_call_ollama_missing_content_raises(monkeypatch):
    def fake_post(_url, json=None, timeout=None):
        return FakeResponse(payload={"message": {}})

    monkeypatch.setattr("common.ollama_client.requests.post", fake_post)

    with pytest.raises(OllamaError):
        call_ollama([{"role": "user", "content": "hi"}])
