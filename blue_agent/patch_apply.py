from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from blue_agent.patchers.base import PatchProposal


@dataclass
class ApplyResult:
    backup_dir: Path
    touched_files: list[Path] = field(default_factory=list)


def _backup_path(target: Path, backup_dir: Path, root: Path) -> Path:
    rel = target.resolve().relative_to(root.resolve())
    return backup_dir / rel


def apply_proposals(proposals: list[PatchProposal], out_dir: Path, repo_root: Path) -> ApplyResult:
    backup_dir = out_dir / "backup"
    backup_dir.mkdir(parents=True, exist_ok=True)

    touched: list[Path] = []
    seen_targets: set[Path] = set()
    for proposal in proposals:
        target = proposal.target_file.resolve()
        if proposal.original_text == proposal.patched_text:
            continue
        if target in seen_targets:
            continue
        seen_targets.add(target)

        backup_file = _backup_path(target, backup_dir, repo_root)
        backup_file.parent.mkdir(parents=True, exist_ok=True)
        backup_file.write_text(proposal.original_text, encoding="utf-8")
        target.write_text(proposal.patched_text, encoding="utf-8")
        touched.append(target)
    return ApplyResult(backup_dir=backup_dir, touched_files=touched)


def rollback(backup_dir: Path, touched_files: list[Path], repo_root: Path) -> None:
    for target in touched_files:
        backup_file = _backup_path(target, backup_dir, repo_root)
        if not backup_file.exists():
            continue
        target.write_text(backup_file.read_text(encoding="utf-8"), encoding="utf-8")
