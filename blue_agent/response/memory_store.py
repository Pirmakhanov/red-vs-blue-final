from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class MemoryStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"updated_at": _now_iso(), "incidents": []}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                incidents = data.get("incidents")
                if isinstance(incidents, list):
                    return {"updated_at": str(data.get("updated_at", _now_iso())), "incidents": incidents}
        except Exception:
            pass
        return {"updated_at": _now_iso(), "incidents": []}

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data["updated_at"] = _now_iso()
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    @staticmethod
    def _key(entry: dict[str, Any]) -> str:
        signature = str(entry.get("signature", "")).strip()
        if signature:
            return signature
        attack_type = str(entry.get("type", "")).strip()
        site = str(entry.get("site", "")).strip()
        endpoint = str(entry.get("endpoint", "")).strip()
        scope = str(entry.get("block_scope", "")).strip()
        value = str(entry.get("block_value", "")).strip()
        return "|".join([attack_type, site, endpoint, scope, value])

    def upsert_many(self, incidents: list[dict[str, Any]]) -> dict[str, Any]:
        data = self._load()
        rows = [row for row in data.get("incidents", []) if isinstance(row, dict)]
        index = {str(row.get("key", "")): idx for idx, row in enumerate(rows) if str(row.get("key", "")).strip()}

        changed = 0
        memory_hits = 0
        updated_rows: list[dict[str, Any]] = []

        for incident in incidents:
            key = self._key(incident)
            if not key:
                continue

            now_iso = _now_iso()
            base = {
                "key": key,
                "signature": str(incident.get("signature", "")).strip(),
                "type": str(incident.get("type", "")).strip(),
                "site": str(incident.get("site", "")).strip(),
                "endpoint": str(incident.get("endpoint", "")).strip(),
                "severity": str(incident.get("severity", "")).strip(),
                "reason": str(incident.get("reason", "")).strip(),
                "status": str(incident.get("status", "")).strip(),
                "source": str(incident.get("source", "")).strip(),
                "block_scope": str(incident.get("block_scope", "")).strip(),
                "block_value": str(incident.get("block_value", "")).strip(),
                "ip": str(incident.get("ip", "")).strip(),
                "user_id": str(incident.get("user_id", "")).strip(),
                "session_id": str(incident.get("session_id", "")).strip(),
                "object_id": str(incident.get("object_id", "")).strip(),
                "details": incident.get("details", {}),
                "last_seen": now_iso,
            }

            if key in index:
                idx = index[key]
                existing = rows[idx]
                base["first_seen"] = str(existing.get("first_seen", now_iso))
                base["times_seen"] = int(existing.get("times_seen", 1)) + 1
                rows[idx] = base
                memory_hits += 1
            else:
                base["first_seen"] = now_iso
                base["times_seen"] = 1
                rows.append(base)
                index[key] = len(rows) - 1
            changed += 1
            updated_rows.append(base)

        data["incidents"] = rows
        self._save(data)
        return {
            "changed": changed,
            "memory_hits": memory_hits,
            "incidents_count": len(rows),
            "memory_path": str(self.path),
            "updated": updated_rows,
        }

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        data = self._load()
        rows = [row for row in data.get("incidents", []) if isinstance(row, dict)]
        rows.sort(key=lambda row: str(row.get("last_seen", "")), reverse=True)
        return rows[:limit]
