from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from blue_agent.patchers.base import PatchProposal


_FSTRING_EXECUTE = re.compile(
    r'^(?P<indent>\s*)(?P<cursor>\w+)\.execute\(\s*f(?P<quote>["\'])(?P<query>.*)(?P=quote)\s*\)\s*$'
)
_PERCENT_EXECUTE = re.compile(
    r'^(?P<indent>\s*)(?P<cursor>\w+)\.execute\(\s*(?P<quote>["\'])(?P<query>.*%s.*)(?P=quote)\s*%\s*\((?P<vars>[^)]*)\)\s*\)\s*$'
)
_PY_FILE_HINT = re.compile(r"([A-Za-z0-9_\-./\\]+\.py)")
_SINGLE_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_EXECUTE_CALL = re.compile(r"^(?P<indent>\s*)(?P<cursor>\w+)\.execute\(")


def _resolve_hint_targets(findings: list[dict[str, Any]], repo_root: Path) -> list[Path]:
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

    seen: set[Path] = set()
    out: list[Path] = []
    for path in targets:
        if path in seen:
            continue
        seen.add(path)
        out.append(path)
    return out


def _candidate_files(repo_root: Path, findings: list[dict[str, Any]]) -> list[Path]:
    hinted = _resolve_hint_targets(findings, repo_root)
    if hinted:
        return hinted

    roots = [repo_root / "app", repo_root / "sites"]
    red_agent_root = (repo_root / "red_agent").resolve()
    files: list[Path] = []
    for root in roots:
        if not root.exists():
            continue
        for file in root.rglob("*.py"):
            if red_agent_root in file.resolve().parents:
                continue
            files.append(file)
    return files


def _format_percent_params(vars_src: str) -> str | None:
    if "," in vars_src:
        return f"({vars_src})"
    if _SINGLE_IDENTIFIER.fullmatch(vars_src):
        return f"({vars_src},)"
    return None


def _patch_line(line: str) -> str | None:
    m = _FSTRING_EXECUTE.match(line)
    if m:
        indent = m.group("indent")
        cursor = m.group("cursor")
        query = m.group("query")
        vars_found = re.findall(r"{([^{}]+)}", query)
        if not vars_found:
            return None
        safe_query = re.sub(r"{[^{}]+}", "?", query)
        params = ", ".join(v.strip() for v in vars_found if v.strip())
        if not params:
            return None
        if len(vars_found) == 1:
            params = f"{params},"
        return (
            f"{indent}query = {safe_query!r}\n"
            f"{indent}params = ({params})\n"
            f"{indent}{cursor}.execute(query, params)"
        )

    m = _PERCENT_EXECUTE.match(line)
    if m:
        indent = m.group("indent")
        cursor = m.group("cursor")
        query = m.group("query").replace("%s", "?")
        vars_src = m.group("vars").strip()
        if not vars_src:
            return None
        params = _format_percent_params(vars_src)
        if params is None:
            return None
        return (
            f"{indent}query = {query!r}\n"
            f"{indent}params = {params}\n"
            f"{indent}{cursor}.execute(query, params)"
        )
    return None


def _line_skip_reason(line: str) -> str | None:
    if ".execute(" not in line:
        return None

    execute_idx = line.find(".execute(")
    tail = line[execute_idx:]
    if ")" not in tail:
        return "multiline_execute_not_supported"
    if re.search(r"\.execute\(\s*query\s*(?:,\s*params\s*)?\)", line):
        return "execute_query_variable_pattern_not_supported"
    return "execute_pattern_not_supported"


def _patch_marker_block(original: str, marker: str) -> tuple[str, bool, str | None]:
    if marker not in original:
        return original, False, "marker_not_found"

    lines = original.splitlines()
    for idx, line in enumerate(lines):
        if marker not in line:
            continue
        marker_indent = " " * (len(line) - len(line.lstrip()))
        execute_idx = None
        execute_cursor = "cur"
        for probe in range(idx + 1, min(len(lines), idx + 14)):
            probe_line = lines[probe]
            m_exec = _EXECUTE_CALL.match(probe_line)
            if m_exec:
                execute_idx = probe
                execute_cursor = m_exec.group("cursor")
                if "execute(query, params)" in probe_line:
                    return original, False, "already_parameterized_near_marker"
                break
        if execute_idx is None:
            continue

        safe_lines = [
            f'{marker_indent}query = "SELECT id FROM users WHERE username=? AND password=?"',
            f"{marker_indent}params = (username, password)",
            f"{marker_indent}{execute_cursor}.execute(query, params)",
        ]
        lines[idx + 1 : execute_idx + 1] = safe_lines
        patched = "\n".join(lines)
        if original.endswith("\n"):
            patched += "\n"
        return patched, True, None

    return original, False, "marker_block_not_patchable"


def suggest(report: dict[str, Any], repo_root: Path) -> tuple[list[PatchProposal], list[dict[str, Any]]]:
    findings = [f for f in report.get("findings", []) if f.get("type") == "sqli"]
    if not findings:
        return [], [{"patcher": "sqli", "reason": "no_sqli_findings"}]

    proposals: list[PatchProposal] = []
    skipped: list[dict[str, Any]] = []

    marker_findings = [f for f in findings if str(f.get("marker") or "").strip()]
    generic_findings = [f for f in findings if not str(f.get("marker") or "").strip()]

    if marker_findings:
        marker_targets = _resolve_hint_targets(marker_findings, repo_root)
        target_to_findings: dict[Path, list[dict[str, Any]]] = {}
        for finding in marker_findings:
            for target in _resolve_hint_targets([finding], repo_root):
                target_to_findings.setdefault(target, []).append(finding)

        for target in marker_targets:
            original = target.read_text(encoding="utf-8", errors="ignore")
            changed = False
            patched_text = original
            marker_errors: set[str] = set()
            for finding in target_to_findings.get(target, []):
                marker = str(finding.get("marker") or "").strip()
                if not marker:
                    continue
                patched_text, marker_changed, marker_error = _patch_marker_block(patched_text, marker)
                changed = changed or marker_changed
                if marker_error:
                    marker_errors.add(marker_error)

            if changed and patched_text != original:
                proposals.append(
                    PatchProposal(
                        patcher="sqli_patcher",
                        target_file=target,
                        original_text=original,
                        patched_text=patched_text,
                        reason="Apply deterministic SQLi marker fix around BLUE_FIX marker blocks.",
                        finding_types=["sqli"],
                        risks=[
                            "Marker-based patch assumes login credential variables username/password.",
                            "Unmarked SQL construction patterns remain suggest-only.",
                        ],
                    )
                )
            else:
                for err in sorted(marker_errors):
                    skipped.append(
                        {
                            "patcher": "sqli",
                            "reason": err,
                            "file": str(target.resolve().relative_to(repo_root.resolve()).as_posix()),
                        }
                    )
        if proposals or not generic_findings:
            if not proposals:
                skipped.append({"patcher": "sqli", "reason": "marker_patch_not_applied"})
            return proposals, skipped

    for file in _candidate_files(repo_root, generic_findings or findings):
        original = file.read_text(encoding="utf-8", errors="ignore")
        out_lines: list[str] = []
        changed = False
        file_skip_reasons: set[str] = set()
        for line in original.splitlines():
            patched = _patch_line(line)
            if patched is not None:
                out_lines.extend(patched.splitlines())
                changed = True
            else:
                out_lines.append(line)
                maybe_reason = _line_skip_reason(line)
                if maybe_reason:
                    file_skip_reasons.add(maybe_reason)
        if not changed:
            for reason in sorted(file_skip_reasons):
                skipped.append(
                    {
                        "patcher": "sqli",
                        "reason": reason,
                        "file": str(file.resolve().relative_to(repo_root.resolve()).as_posix()),
                    }
                )
            continue
        patched_text = "\n".join(out_lines) + ("\n" if original.endswith("\n") else "")
        proposals.append(
            PatchProposal(
                patcher="sqli_patcher",
                target_file=file,
                original_text=original,
                patched_text=patched_text,
                reason="Replace string-built SQL execute() calls with parameterized templates.",
                finding_types=["sqli"],
                risks=[
                    "Only single-line execute() patterns are auto-patched.",
                    "Dynamic query-builder patterns remain suggest-only.",
                ],
            )
        )

    if not proposals:
        skipped.append({"patcher": "sqli", "reason": "no_unsafe_execute_patterns_found"})
    return proposals, skipped
