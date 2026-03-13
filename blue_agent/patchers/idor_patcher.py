from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from blue_agent.patchers.base import PatchProposal


_PY_FILE_HINT = re.compile(r"([A-Za-z0-9_\-./\\]+\.py)")
_FUNC_DEF = re.compile(r"^\s*def\s+[A-Za-z_][A-Za-z0-9_]*\s*\(")
_OWNER_MATCH_ASSIGN = re.compile(r"^\s*owner_match\s*=\s*.+$")
_FORBIDDEN_RETURN_RE = re.compile(r'return\s+jsonify\(\s*\{.*forbidden.*\}\s*\)\s*,\s*403')
_ENFORCE_DEFAULT_RE = re.compile(r'os\.getenv\("BLUE_IDOR_ENFORCE",\s*"0"\)')


def _resolve_targets(findings: list[dict[str, Any]], repo_root: Path) -> list[Path]:
    red_agent_root = (repo_root / "red_agent").resolve()
    targets: list[Path] = []
    for finding in findings:
        hint = str(finding.get("target_hint") or "")
        for match in _PY_FILE_HINT.findall(hint):
            candidate = (repo_root / match).resolve()
            if not candidate.exists() or not candidate.is_file():
                continue
            if red_agent_root in candidate.parents:
                continue
            if repo_root.resolve() not in candidate.parents:
                continue
            targets.append(candidate)

    if not targets:
        for finding in findings:
            site = str(finding.get("site") or "").strip()
            endpoint = str(finding.get("endpoint") or finding.get("path") or "").strip()
            if site != "site_b_idor":
                continue
            if not endpoint.startswith("/profile/"):
                continue
            candidate = (repo_root / "sites" / "site_b_idor" / "app.py").resolve()
            if not candidate.exists() or not candidate.is_file():
                continue
            if red_agent_root in candidate.parents:
                continue
            if repo_root.resolve() not in candidate.parents:
                continue
            targets.append(candidate)

    # keep order, de-duplicate
    seen: set[Path] = set()
    out: list[Path] = []
    for t in targets:
        if t in seen:
            continue
        seen.add(t)
        out.append(t)
    return out


def _find_function_end(lines: list[str], start: int, indent: int) -> int:
    j = start + 1
    while j < len(lines):
        next_line = lines[j]
        next_stripped = next_line.lstrip()
        if not next_stripped:
            j += 1
            continue
        next_indent = len(next_line) - len(next_stripped)
        if next_indent <= indent:
            break
        j += 1
    return j


def _decorator_lines_before(lines: list[str], def_idx: int) -> list[str]:
    out: list[str] = []
    k = def_idx - 1
    while k >= 0:
        stripped = lines[k].strip()
        if not stripped:
            if out:
                break
            k -= 1
            continue
        if stripped.startswith("@"):
            out.append(stripped)
            k -= 1
            continue
        break
    out.reverse()
    return out


def _ensure_os_import(lines: list[str]) -> tuple[list[str], bool]:
    if any(re.match(r"^\s*import\s+os\b", line) for line in lines) or any(
        re.match(r"^\s*from\s+os\s+import\b", line) for line in lines
    ):
        return lines, False

    insert_at = 0
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("import ") or stripped.startswith("from "):
            insert_at = i + 1
    lines.insert(insert_at, "import os")
    return lines, True


def _ensure_jsonify_import(lines: list[str]) -> tuple[list[str], bool, bool]:
    has_flask_ref = False
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)from\s+flask\s+import\s+(.+)$", line)
        if not m:
            continue
        has_flask_ref = True
        names = [chunk.strip() for chunk in m.group(2).split(",") if chunk.strip()]
        if "jsonify" not in names:
            names.append("jsonify")
            lines[i] = f"{m.group(1)}from flask import {', '.join(names)}"
            return lines, True, True
        return lines, False, True

    if any(re.match(r"^\s*import\s+flask\b", line) for line in lines):
        has_flask_ref = True

    if not has_flask_ref:
        return lines, False, False

    insert_at = 0
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("import ") or stripped.startswith("from "):
            insert_at = i + 1
    lines.insert(insert_at, "from flask import jsonify")
    return lines, True, True


def _is_candidate_function(lines: list[str], def_idx: int, block_text: str) -> bool:
    decorators = _decorator_lines_before(lines, def_idx)
    if any(dec.startswith("@app.before_request") for dec in decorators):
        return False
    if any(dec.startswith("@app.") for dec in decorators):
        return True
    return ("request" in block_text) or ("jsonify" in block_text)


def _inject_guard(text: str) -> tuple[str, bool]:
    lines = text.splitlines()
    changed_default = False
    for idx, line in enumerate(lines):
        if _ENFORCE_DEFAULT_RE.search(line):
            lines[idx] = _ENFORCE_DEFAULT_RE.sub('os.getenv("BLUE_IDOR_ENFORCE", "1")', line)
            changed_default = True
    planned: list[tuple[int, list[str]]] = []

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip()
        if not _FUNC_DEF.match(line):
            i += 1
            continue

        def_indent = len(line) - len(stripped)
        j = _find_function_end(lines, i, def_indent)

        block = lines[i:j]
        block_text = "\n".join(block)
        if not _is_candidate_function(lines, i, block_text):
            i = j
            continue

        already_guarded = ("BLUE_IDOR_ENFORCE" in block_text) or (_FORBIDDEN_RETURN_RE.search(block_text) is not None)
        if already_guarded:
            i = j
            continue

        owner_line_idx = None
        for line_idx in range(i + 1, j):
            if _OWNER_MATCH_ASSIGN.match(lines[line_idx]):
                owner_line_idx = line_idx
                break

        if owner_line_idx is not None:
            owner_line = lines[owner_line_idx]
            owner_indent = len(owner_line) - len(owner_line.lstrip())
            guard_indent = " " * owner_indent
            guard_lines = [
                f'{guard_indent}if os.getenv("BLUE_IDOR_ENFORCE", "1") == "1":',
                f"{guard_indent}    if not owner_match:",
                f'{guard_indent}        return jsonify({{"ok": False, "error": "forbidden"}}), 403',
            ]
            planned.append((owner_line_idx + 1, guard_lines))
        i = j

    if not planned and not changed_default:
        return text, False

    lines_with_guards = list(lines)
    for insert_at, guard_lines in sorted(planned, key=lambda x: x[0], reverse=True):
        lines_with_guards[insert_at:insert_at] = guard_lines

    lines_with_imports, _, has_jsonify_support = _ensure_jsonify_import(lines_with_guards)
    if not has_jsonify_support:
        return text, False

    lines_with_imports, _ = _ensure_os_import(lines_with_imports)
    patched = "\n".join(lines_with_imports)
    if text.endswith("\n"):
        patched += "\n"
    return patched, True


def suggest(report: dict[str, Any], repo_root: Path) -> tuple[list[PatchProposal], list[dict[str, Any]]]:
    findings = [f for f in report.get("findings", []) if f.get("type") == "idor_context"]
    if not findings:
        return [], [{"patcher": "idor", "reason": "no_idor_findings"}]

    targets = _resolve_targets(findings, repo_root)
    if not targets:
        return [], [{"patcher": "idor", "reason": "target_unknown_suggest_only"}]

    proposals: list[PatchProposal] = []
    skipped: list[dict[str, Any]] = []
    for target in targets:
        original = target.read_text(encoding="utf-8", errors="ignore")
        patched, changed = _inject_guard(original)
        if not changed:
            if "BLUE_IDOR_ENFORCE" in original:
                skipped.append({"patcher": "idor", "reason": f"already_guarded_in_{target.name}"})
            elif any(_OWNER_MATCH_ASSIGN.match(line) for line in original.splitlines()):
                skipped.append({"patcher": "idor", "reason": "unable_to_place_guard_safely"})
            else:
                skipped.append({"patcher": "idor", "reason": f"no_context_pattern_in_{target.name}"})
            continue
        proposals.append(
            PatchProposal(
                patcher="idor_patcher",
                target_file=target,
                original_text=original,
                patched_text=patched,
                reason="Add env-gated owner/actor authorization guard for context-based IDOR prevention.",
                finding_types=["idor_context"],
                risks=[
                    "Requires owner_match signal in function scope.",
                    "Non-Flask handlers are left in suggest-only mode.",
                ],
            )
        )

    return proposals, skipped
