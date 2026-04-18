from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blue_agent.response.block_store import BlockStore
from blue_agent.response.memory_store import MemoryStore


DEFAULT_BLOCKS_PATH = Path(__file__).resolve().parents[1] / "blue_agent" / "state" / "blocks.json"
DEFAULT_MEMORY_PATH = Path(__file__).resolve().parents[1] / "blue_agent" / "state" / "attack_memory.json"
CACHE_TTL_SEC = 1.5

_CACHE: dict[str, Any] = {
    "path": None,
    "mtime": None,
    "loaded_at": 0.0,
    "entries": [],
}


def _resolve_blocks_path(blocks_path: str | Path | None = None) -> Path:
    if blocks_path:
        return Path(blocks_path)
    env_path = os.getenv("BLUE_BLOCKS_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return DEFAULT_BLOCKS_PATH


def resolve_memory_path(memory_path: str | Path | None = None) -> Path:
    if memory_path:
        return Path(memory_path)
    env_path = os.getenv("BLUE_MEMORY_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return DEFAULT_MEMORY_PATH


def _guard_enabled() -> bool:
    return os.getenv("BLUE_GUARD_ENABLE", "1").strip().lower() not in {"0", "false", "off", "no"}


def guard_enabled() -> bool:
    return _guard_enabled()


def _to_iso_from_epoch(epoch: int | None) -> str | None:
    if not epoch:
        return None
    try:
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).isoformat(timespec="seconds")
    except Exception:
        return None


def _parse_expires_at_epoch(entry: dict[str, Any]) -> int | None:
    raw_epoch = entry.get("expires_at_epoch")
    if raw_epoch is not None:
        try:
            return int(raw_epoch)
        except Exception:
            pass

    raw_iso = entry.get("expires_at")
    if raw_iso:
        try:
            dt = datetime.fromisoformat(str(raw_iso).replace("Z", "+00:00"))
            return int(dt.timestamp())
        except Exception:
            return None
    return None


def load_blocks(blocks_path: str | Path | None = None) -> list[dict[str, Any]]:
    if not _guard_enabled():
        return []

    path = _resolve_blocks_path(blocks_path)
    now = time.time()
    now_epoch = int(now)

    cached_path = _CACHE.get("path")
    cached_mtime = _CACHE.get("mtime")
    cached_loaded_at = float(_CACHE.get("loaded_at", 0.0))
    cached_entries = _CACHE.get("entries", [])

    if path.exists():
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = None
    else:
        mtime = None

    if (
        cached_path == str(path)
        and (now - cached_loaded_at) <= CACHE_TTL_SEC
        and cached_mtime == mtime
    ):
        return list(cached_entries)

    active: list[dict[str, Any]] = []
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            blocks = raw.get("blocks", []) if isinstance(raw, dict) else []
            if isinstance(blocks, list):
                for entry in blocks:
                    if not isinstance(entry, dict):
                        continue
                    scope = str(entry.get("scope", "")).strip()
                    value = str(entry.get("value", "")).strip()
                    if scope not in {"ip", "user_id", "session_id", "endpoint"}:
                        continue
                    if not value:
                        continue

                    exp_epoch = _parse_expires_at_epoch(entry)
                    if exp_epoch is not None and exp_epoch <= now_epoch:
                        continue

                    active.append(
                        {
                            "scope": scope,
                            "value": value,
                            "reason": str(entry.get("reason", "")),
                            "severity": str(entry.get("severity", "")),
                            "expires_at": str(entry.get("expires_at") or _to_iso_from_epoch(exp_epoch) or ""),
                        }
                    )
        except Exception:
            active = []

    _CACHE["path"] = str(path)
    _CACHE["mtime"] = mtime
    _CACHE["loaded_at"] = now
    _CACHE["entries"] = list(active)
    return active


def _request_ip(request: Any) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return str(getattr(request, "remote_addr", "") or "")


def remember_incident(
    *,
    request: Any,
    attack_type: str,
    site: str,
    endpoint: str,
    signature: str,
    severity: str = "high",
    reason: str = "",
    status: str = "detected",
    source: str = "inline_guard",
    user_id: str | None = None,
    session_id: str | None = None,
    object_id: str | None = None,
    details: dict[str, Any] | None = None,
    block_scope: str | None = None,
    block_value: str | None = None,
    ttl_sec: int = 900,
    blocks_path: str | Path | None = None,
    memory_path: str | Path | None = None,
) -> dict[str, Any]:
    ip = _request_ip(request)
    memory_store = MemoryStore(resolve_memory_path(memory_path))
    memory_result = memory_store.upsert_many(
        [
            {
                "signature": signature,
                "type": attack_type,
                "site": site,
                "endpoint": endpoint,
                "severity": severity,
                "reason": reason,
                "status": status,
                "source": source,
                "block_scope": block_scope or "",
                "block_value": block_value or "",
                "ip": ip,
                "user_id": str(user_id or "").strip(),
                "session_id": str(session_id or "").strip(),
                "object_id": str(object_id or "").strip(),
                "details": details or {},
            }
        ]
    )

    block_result: dict[str, Any] = {
        "changed": 0,
        "active_blocks": len(load_blocks(blocks_path=blocks_path)),
        "blocks_path": str(_resolve_blocks_path(blocks_path)),
    }
    if block_scope and block_value and ttl_sec > 0:
        block_result = BlockStore(_resolve_blocks_path(blocks_path)).upsert_many(
            [
                {
                    "scope": block_scope,
                    "value": str(block_value),
                    "ttl_sec": int(ttl_sec),
                    "reason": reason or f"inline_block:{attack_type}",
                    "finding_type": attack_type,
                    "severity": severity,
                    "meta": {
                        "site": site,
                        "endpoint": endpoint,
                        "source": source,
                        "memory_signature": signature,
                    },
                }
            ]
        )

    updated = memory_result.get("updated", [])
    latest = updated[-1] if updated else {}
    return {
        "memory_hit": int(latest.get("times_seen", 1) or 1) > 1,
        "times_seen": int(latest.get("times_seen", 1) or 1),
        "memory_result": memory_result,
        "block_result": block_result,
    }


def is_blocked(
    request: Any,
    user_id: str | None = None,
    session_id: str | None = None,
    blocks_path: str | Path | None = None,
) -> tuple[bool, dict[str, Any]]:
    if not _guard_enabled():
        return False, {}

    ip = _request_ip(request)
    endpoint = str(getattr(request, "path", "") or "")
    user = str(user_id or "").strip()
    sess = str(session_id or "").strip()

    for entry in load_blocks(blocks_path=blocks_path):
        scope = entry.get("scope")
        value = str(entry.get("value", ""))
        matched = False

        if scope == "ip" and ip and value == ip:
            matched = True
        elif scope == "user_id" and user and value == user:
            matched = True
        elif scope == "session_id" and sess and value == sess:
            matched = True
        elif scope == "endpoint" and endpoint and value == endpoint:
            matched = True

        if matched:
            info = {
                "scope": scope,
                "value": value,
                "reason": entry.get("reason", ""),
                "severity": entry.get("severity", ""),
                "expires_at": entry.get("expires_at", ""),
            }
            return True, info

    return False, {}
