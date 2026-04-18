from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blue_agent.response.block_store import BlockStore


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def resolve_blocks_path(path: str | Path | None = None) -> Path:
    if path:
        return Path(path)
    env_path = os.getenv("BLUE_BLOCKS_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return Path(__file__).resolve().parent / "state" / "blocks.json"


def _normalize_block(block: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(block)
    key = str(normalized.get("block_id") or normalized.get("key") or "").strip()
    if not key:
        scope = str(normalized.get("scope") or "").strip()
        value = str(normalized.get("value") or "").strip()
        if scope and value:
            key = f"{scope}:{value}"
    if key:
        normalized["key"] = key
        normalized["block_id"] = key
    return normalized


def _prune_expired(blocks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    now_epoch = int(time.time())
    fresh: list[dict[str, Any]] = []
    for block in blocks:
        try:
            expires_at = int(block.get("expires_at_epoch", 0) or 0)
        except Exception:
            expires_at = 0
        if expires_at and expires_at <= now_epoch:
            continue
        fresh.append(_normalize_block(block))
    return fresh


def load_active_blocks(path: str | Path | None = None) -> list[dict[str, Any]]:
    blocks_path = resolve_blocks_path(path)
    if not blocks_path.exists():
        return []
    try:
        payload = json.loads(blocks_path.read_text(encoding="utf-8"))
    except Exception:
        return []
    raw_blocks = payload.get("blocks") if isinstance(payload, dict) else []
    if not isinstance(raw_blocks, list):
        return []
    return _prune_expired([block for block in raw_blocks if isinstance(block, dict)])


def save_active_blocks(blocks: list[dict[str, Any]], path: str | Path | None = None) -> Path:
    blocks_path = resolve_blocks_path(path)
    normalized = [_normalize_block(block) for block in blocks if isinstance(block, dict)]
    payload = {
        "updated_at": _now_iso(),
        "blocks": _prune_expired(normalized),
    }
    blocks_path.parent.mkdir(parents=True, exist_ok=True)
    blocks_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return blocks_path


def upsert_block(block: dict[str, Any], path: str | Path | None = None) -> dict[str, Any]:
    blocks_path = resolve_blocks_path(path)
    store = BlockStore(blocks_path)
    result = store.upsert_many([block])
    active_blocks = load_active_blocks(blocks_path)
    target_id = str(block.get("block_id") or block.get("key") or f"{block.get('scope')}:{block.get('value')}")
    stored = next((entry for entry in active_blocks if str(entry.get("block_id")) == target_id), None)
    return {
        **result,
        "block": stored,
        "active_blocks_list": active_blocks,
    }


def remove_block(block_id: str, path: str | Path | None = None) -> bool:
    target_id = str(block_id or "").strip()
    if not target_id:
        return False
    active_blocks = load_active_blocks(path)
    remaining = [
        block
        for block in active_blocks
        if str(block.get("block_id") or block.get("key") or "").strip() != target_id
    ]
    if len(remaining) == len(active_blocks):
        return False
    save_active_blocks(remaining, path)
    return True
