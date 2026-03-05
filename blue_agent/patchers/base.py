from __future__ import annotations

import difflib
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class PatchProposal:
    patcher: str
    target_file: Path
    original_text: str
    patched_text: str
    reason: str
    finding_types: list[str]
    touched_files: list[str] = field(default_factory=list)
    risks: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.touched_files:
            self.touched_files = [str(self.target_file)]

    @property
    def rationale(self) -> str:
        return self.reason

    def to_diff(self, repo_root: Path) -> str:
        rel = self.target_file.resolve().relative_to(repo_root.resolve())
        diff = difflib.unified_diff(
            self.original_text.splitlines(keepends=True),
            self.patched_text.splitlines(keepends=True),
            fromfile=f"a/{rel.as_posix()}",
            tofile=f"b/{rel.as_posix()}",
        )
        return "".join(diff)


def render_unified_diff(proposals: list[PatchProposal], repo_root: Path) -> str:
    chunks = [p.to_diff(repo_root) for p in proposals if p.original_text != p.patched_text]
    return "\n".join(chunk for chunk in chunks if chunk.strip())


def write_patch_diff(out_path: Path, diff_text: str) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(diff_text, encoding="utf-8")


def apply_proposals(proposals: list[PatchProposal], backup_dir: Path) -> dict[Path, Path]:
    backups: dict[Path, Path] = {}
    backup_dir.mkdir(parents=True, exist_ok=True)

    for proposal in proposals:
        target = proposal.target_file
        if proposal.original_text == proposal.patched_text:
            continue
        rel = str(target).replace(":", "").replace("\\", "_").replace("/", "_")
        backup = backup_dir / f"{rel}.bak"
        backup.write_text(proposal.original_text, encoding="utf-8")
        target.write_text(proposal.patched_text, encoding="utf-8")
        backups[target] = backup
    return backups


def rollback(backups: dict[Path, Path]) -> None:
    for target, backup in backups.items():
        if backup.exists():
            shutil.copy2(backup, target)
