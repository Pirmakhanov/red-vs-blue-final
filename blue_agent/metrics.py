from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _append_jsonl(path: Path, rec: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


@dataclass
class RunMetrics:
    run_id: str
    out_dir: Path
    ts_start: str = field(default_factory=now_iso)
    findings_count: int = 0
    patched_count: int = 0
    patched_files_count: int = 0
    skipped_count: int = 0
    blocked_count: int = 0
    tests_passed: bool = False
    rollback_happened: bool = False
    time_to_detect_ms: int | None = None
    time_to_block_ms: int | None = None
    time_to_fix_ms: int | None = None
    _detect_started: float = field(default_factory=time.perf_counter, repr=False)
    _block_started: float | None = field(default=None, repr=False)
    _fix_started: float | None = field(default=None, repr=False)

    @property
    def metrics_path(self) -> Path:
        return self.out_dir / "metrics.jsonl"

    def write_event(self, event: str, **payload: Any) -> None:
        rec = {"run_id": self.run_id, "ts": now_iso(), "event": event, **payload}
        _append_jsonl(self.metrics_path, rec)

    def start_detect(self) -> None:
        self._detect_started = time.perf_counter()
        self.write_event("DETECT_START")

    def finish_detect(self, findings_count: int, skipped_count: int) -> None:
        self.findings_count += int(findings_count)
        self.skipped_count += int(skipped_count)
        self.time_to_detect_ms = int((time.perf_counter() - self._detect_started) * 1000)
        self.write_event(
            "DETECT_DONE",
            findings_count=self.findings_count,
            skipped_count=self.skipped_count,
            time_to_detect_ms=self.time_to_detect_ms,
        )

    def start_fix(self) -> None:
        self._fix_started = time.perf_counter()
        self.write_event("FIX_START")

    def start_block(self) -> None:
        self._block_started = time.perf_counter()
        self.write_event("BLOCK_START")

    def finish_block(self, blocked_count: int) -> None:
        self.blocked_count += int(blocked_count)
        if self._block_started is not None:
            self.time_to_block_ms = int((time.perf_counter() - self._block_started) * 1000)
        self.write_event(
            "BLOCK_DONE",
            blocked_count=self.blocked_count,
            time_to_block_ms=self.time_to_block_ms,
        )

    def finish_fix(
        self,
        patched_count: int,
        tests_passed: bool,
        patched_files_count: int | None = None,
        rollback_happened: bool = False,
    ) -> None:
        self.patched_count = patched_count
        self.patched_files_count = int(patched_files_count if patched_files_count is not None else patched_count)
        self.tests_passed = tests_passed
        self.rollback_happened = bool(rollback_happened)
        if self._fix_started is not None:
            self.time_to_fix_ms = int((time.perf_counter() - self._fix_started) * 1000)
        self.write_event(
            "FIX_DONE",
            patched_count=self.patched_count,
            patched_files_count=self.patched_files_count,
            tests_passed=self.tests_passed,
            rollback_happened=self.rollback_happened,
            time_to_fix_ms=self.time_to_fix_ms,
        )

    def finalize(self) -> dict[str, Any]:
        summary = {
            "run_id": self.run_id,
            "ts_start": self.ts_start,
            "ts_end": now_iso(),
            "time_to_detect_ms": self.time_to_detect_ms,
            "time_to_block_ms": self.time_to_block_ms,
            "time_to_fix_ms": self.time_to_fix_ms,
            "tests_passed": self.tests_passed,
            "findings_count": self.findings_count,
            "blocked_count": self.blocked_count,
            "patched_count": self.patched_count,
            "patched_files_count": self.patched_files_count,
            "skipped_count": self.skipped_count,
            "rollback_happened": self.rollback_happened,
        }
        _append_jsonl(self.metrics_path, summary)
        return summary


def write_metric(run_id: str, event: str, out_dir: str | Path | None = None, **payload: Any) -> None:
    """
    Backward-compatible helper.
    If out_dir is omitted, writes into logs/run_<run_id>/metrics.jsonl.
    """
    target_dir = Path(out_dir) if out_dir else (Path("logs") / f"run_{run_id}")
    rec = {"run_id": run_id, "ts": now_iso(), "event": event, **payload}
    _append_jsonl(target_dir / "metrics.jsonl", rec)
