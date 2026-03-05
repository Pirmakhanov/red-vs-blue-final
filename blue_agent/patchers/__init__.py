from __future__ import annotations

from pathlib import Path
from typing import Any

from blue_agent.patchers.base import PatchProposal
from blue_agent.patchers.business_patcher import suggest as suggest_business
from blue_agent.patchers.idor_patcher import suggest as suggest_idor
from blue_agent.patchers.sqli_patcher import suggest as suggest_sqli


def build_patch_plan(
    report: dict[str, Any],
    repo_root: Path,
) -> tuple[list[PatchProposal], list[dict[str, Any]]]:
    proposals: list[PatchProposal] = []
    skipped: list[dict[str, Any]] = []
    taken_targets: set[Path] = set()

    for patcher in (suggest_sqli, suggest_idor, suggest_business):
        new_props, new_skipped = patcher(report, repo_root)
        skipped.extend(new_skipped)
        for prop in new_props:
            if prop.target_file in taken_targets:
                skipped.append(
                    {
                        "patcher": prop.patcher,
                        "reason": f"target_conflict:{prop.target_file}",
                    }
                )
                continue
            taken_targets.add(prop.target_file)
            proposals.append(prop)

    return proposals, skipped
