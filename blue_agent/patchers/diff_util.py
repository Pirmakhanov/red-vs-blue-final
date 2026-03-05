from __future__ import annotations

import difflib
from pathlib import Path

from blue_agent.patchers.base import PatchProposal


def make_unified_diff(proposal: PatchProposal, repo_root: Path) -> str:
    rel = proposal.target_file.resolve().relative_to(repo_root.resolve()).as_posix()
    diff = difflib.unified_diff(
        proposal.original_text.splitlines(keepends=True),
        proposal.patched_text.splitlines(keepends=True),
        fromfile=f"a/{rel}",
        tofile=f"b/{rel}",
    )
    return "".join(diff)


def write_patch_diff(proposals: list[PatchProposal], repo_root: Path, out_path: Path) -> Path:
    chunks = [make_unified_diff(prop, repo_root) for prop in proposals if prop.original_text != prop.patched_text]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(chunk for chunk in chunks if chunk.strip()), encoding="utf-8")
    return out_path
