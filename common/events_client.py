from typing import Any

import requests


def emit_event(base_url: str, event: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    endpoint = base_url.rstrip("/") + "/events"
    response = requests.post(endpoint, json=event, timeout=timeout)
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("Metrics service returned non-object JSON")
    return payload

