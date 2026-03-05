from __future__ import annotations

from typing import Any


REDACTED = "***REDACTED***"
MAX_STRING_LEN = 2000
SENSITIVE_KEY_MARKERS = (
    "password",
    "token",
    "authorization",
    "cookie",
    "secret",
    "api_key",
)


def _is_sensitive_key(key: str) -> bool:
    key_l = key.strip().lower()
    return any(marker in key_l for marker in SENSITIVE_KEY_MARKERS)


def _clip_string(value: str, max_len: int) -> str:
    if len(value) <= max_len:
        return value
    suffix = "...<truncated>"
    head = max_len - len(suffix)
    if head <= 0:
        return suffix
    return value[:head] + suffix


def sanitize_payload(value: Any, max_string_len: int = MAX_STRING_LEN) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for raw_key, raw_val in value.items():
            key = str(raw_key)
            if _is_sensitive_key(key):
                cleaned[key] = REDACTED
            else:
                cleaned[key] = sanitize_payload(raw_val, max_string_len=max_string_len)
        return cleaned

    if isinstance(value, list):
        return [sanitize_payload(item, max_string_len=max_string_len) for item in value]

    if isinstance(value, tuple):
        return tuple(sanitize_payload(item, max_string_len=max_string_len) for item in value)

    if isinstance(value, str):
        return _clip_string(value, max_len=max_string_len)

    return value

