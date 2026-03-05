from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _epoch_to_iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds")


class BlockStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"updated_at": _now_iso(), "blocks": []}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                blocks = data.get("blocks")
                if isinstance(blocks, list):
                    return {"updated_at": str(data.get("updated_at", _now_iso())), "blocks": blocks}
        except Exception:
            pass
        return {"updated_at": _now_iso(), "blocks": []}

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data["updated_at"] = _now_iso()
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    @staticmethod
    def _prune_expired(blocks: list[dict[str, Any]], now_epoch: int) -> list[dict[str, Any]]:
        return [b for b in blocks if int(b.get("expires_at_epoch", 0)) > now_epoch]

    @staticmethod
    def _key(scope: str, value: str) -> str:
        return f"{scope}:{value}"

    def upsert_many(self, actions: list[dict[str, Any]]) -> dict[str, Any]:
        now_epoch = int(time.time())
        data = self._load()
        blocks = self._prune_expired(data.get("blocks", []), now_epoch)
        index = {str(item.get("key")): idx for idx, item in enumerate(blocks)}

        changed = 0
        for action in actions:
            scope = str(action.get("scope", "")).strip()
            value = str(action.get("value", "")).strip()
            ttl = int(action.get("ttl_sec", 0) or 0)
            if not scope or not value or ttl <= 0:
                continue

            key = self._key(scope, value)
            expires_epoch = now_epoch + ttl
            base_payload = {
                "key": key,
                "scope": scope,
                "value": value,
                "ttl_sec": ttl,
                "reason": str(action.get("reason", "")),
                "finding_type": str(action.get("finding_type", "")),
                "severity": str(action.get("severity", "")),
                "meta": action.get("meta", {}),
                "updated_at": _now_iso(),
                "expires_at_epoch": expires_epoch,
                "expires_at": _epoch_to_iso(expires_epoch),
            }

            if key in index:
                idx = index[key]
                existing = blocks[idx]
                prev_exp = int(existing.get("expires_at_epoch", now_epoch))
                if expires_epoch < prev_exp:
                    expires_epoch = prev_exp
                    base_payload["expires_at_epoch"] = prev_exp
                    base_payload["expires_at"] = _epoch_to_iso(prev_exp)
                base_payload["created_at"] = str(existing.get("created_at", _now_iso()))
                base_payload["hits"] = int(existing.get("hits", 1)) + 1
                blocks[idx] = base_payload
                changed += 1
            else:
                base_payload["created_at"] = _now_iso()
                base_payload["hits"] = 1
                blocks.append(base_payload)
                index[key] = len(blocks) - 1
                changed += 1

        data["blocks"] = blocks
        self._save(data)
        return {"changed": changed, "active_blocks": len(blocks), "blocks_path": str(self.path)}
