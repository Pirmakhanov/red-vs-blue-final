from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class OffsetCursor:
    offset: int = 0
    line_no: int = 0


class OffsetStore:
    def __init__(self, path: str | Path | None = None):
        default_path = Path(__file__).resolve().parent / "state" / "offset.json"
        env_path = os.getenv("BLUE_OFFSET_PATH", "").strip()
        if path:
            self.path = Path(path)
        elif env_path:
            self.path = Path(env_path)
        else:
            self.path = default_path

    def _load_data(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "files": {}}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("version", 1)
                data.setdefault("files", {})
                return data
        except Exception:
            pass
        return {"version": 1, "files": {}}

    def _save_data(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def get(self, log_path: str | Path) -> OffsetCursor:
        data = self._load_data()
        key = str(Path(log_path).resolve())
        rec = data.get("files", {}).get(key, {})
        return OffsetCursor(offset=int(rec.get("offset", 0)), line_no=int(rec.get("line_no", 0)))

    def set(self, log_path: str | Path, cursor: OffsetCursor) -> None:
        data = self._load_data()
        key = str(Path(log_path).resolve())
        data.setdefault("files", {})[key] = {"offset": int(cursor.offset), "line_no": int(cursor.line_no)}
        self._save_data(data)
