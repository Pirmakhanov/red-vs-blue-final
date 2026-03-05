from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from blue_agent.patchers.base import PatchProposal


_PY_FILE_HINT = re.compile(r"([A-Za-z0-9_\-./\\]+\.py)")
BUSINESS_MARKER = "BLUE_FIX:BUSINESS_RULE_V1"


def _resolve_target(finding: dict[str, Any], repo_root: Path) -> Path | None:
    red_agent_root = (repo_root / "red_agent").resolve()
    hint = str(finding.get("target_hint") or "")
    for match in _PY_FILE_HINT.findall(hint):
        path = (repo_root / match).resolve()
        if not path.exists() or not path.is_file():
            continue
        if red_agent_root in path.parents:
            continue
        if repo_root.resolve() not in path.parents:
            continue
        return path
    return None


def _inject_coupon_once_guard(text: str, marker: str) -> tuple[str, bool, str | None]:
    if marker not in text:
        return text, False, "marker_not_found"

    lines = text.splitlines()
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if marker not in line or not stripped.startswith("#"):
            continue
        indent = " " * (len(line) - len(line.lstrip()))
        neighborhood = "\n".join(lines[max(0, idx - 6) : min(len(lines), idx + 24)])
        if "has_coupon_use(user_id, coupon_id)" in neighborhood and "record_coupon_use(user_id, coupon_id)" in neighborhood:
            return text, False, "already_guarded_near_marker"

        guard = [
            f"{indent}if has_coupon_use(user_id, coupon_id):",
            f'{indent}    log_event("apply_coupon", 409, action="apply_coupon", user_id=user_id, coupon_id=coupon_id, discount=0.0, reason="coupon_reuse_blocked")',
            f'{indent}    return jsonify({{"ok": False, "error": "coupon_already_used"}}), 409',
            f"{indent}record_coupon_use(user_id, coupon_id)",
        ]
        lines[idx + 1 : idx + 1] = guard
        break
    else:
        return text, False, "marker_block_not_patchable"

    patched = "\n".join(lines)
    if text.endswith("\n"):
        patched += "\n"
    return patched, True, None


def suggest(report: dict[str, Any], repo_root: Path) -> tuple[list[PatchProposal], list[dict[str, Any]]]:
    findings = [
        f
        for f in report.get("findings", [])
        if f.get("type") in {"business_logic", "business_abuse", "race"}
    ]
    if not findings:
        return [], [{"patcher": "business", "reason": "no_business_logic_findings"}]

    proposals: list[PatchProposal] = []
    skipped: list[dict[str, Any]] = []

    for finding in findings:
        target = _resolve_target(finding, repo_root)
        if target is None:
            skipped.append({"patcher": "business", "reason": "target_unknown_suggest_only"})
            continue

        original = target.read_text(encoding="utf-8", errors="ignore")
        marker = str(finding.get("marker") or BUSINESS_MARKER)
        patched, changed, reason = _inject_coupon_once_guard(original, marker=marker)
        if not changed:
            skipped.append({"patcher": "business", "reason": reason or f"already_present_in_{target.name}"})
            continue
        proposals.append(
            PatchProposal(
                patcher="business_patcher",
                target_file=target,
                original_text=original,
                patched_text=patched,
                reason="Apply deterministic coupon-once business rule fix around BLUE_FIX marker.",
                finding_types=["business_abuse", "business_logic", "race"],
                risks=[
                    "Patch expects coupon flow variables user_id/coupon_id and log_event/jsonify to exist.",
                ],
            )
        )
    return proposals, skipped
