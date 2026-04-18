from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from blue_agent.patchers.base import PatchProposal


DEFAULT_ALLOWLIST = ("sites/", "app/", "common/")


PATCH_ACTION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "type": {"type": "string"},
        "patcher": {"type": "string"},
        "target_file": {"type": "string"},
        "original_text": {"type": "string"},
        "patched_text": {"type": "string"},
        "reason": {"type": "string"},
    },
    "required": ["type", "patcher", "target_file", "original_text", "patched_text", "reason"],
}


@dataclass
class SafeChainResult:
    ok: bool
    stage: str
    errors: list[str] = field(default_factory=list)
    tests_ok: bool | None = None
    inline_guard: str = "enforced"


def _actions_from_proposals(proposals: list[PatchProposal], repo_root: Path) -> list[dict[str, Any]]:
    actions: list[dict[str, Any]] = []
    for proposal in proposals:
        rel = proposal.target_file.resolve().relative_to(repo_root.resolve())
        actions.append(
            {
                "type": "patch",
                "patcher": proposal.patcher,
                "target_file": rel.as_posix(),
                "original_text": proposal.original_text,
                "patched_text": proposal.patched_text,
                "reason": proposal.reason,
            }
        )
    return actions


def _validate_schema(actions: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    try:
        import jsonschema  # type: ignore
    except Exception:
        jsonschema = None

    for idx, action in enumerate(actions):
        if jsonschema is None:
            for key in PATCH_ACTION_SCHEMA["required"]:
                if key not in action:
                    errors.append(f"missing:{key}@{idx}")
            continue
        try:
            jsonschema.validate(instance=action, schema=PATCH_ACTION_SCHEMA)
        except Exception as exc:
            errors.append(f"schema_error@{idx}:{exc}")
    return errors


def _validate_original_text(actions: list[dict[str, Any]], repo_root: Path) -> list[str]:
    errors: list[str] = []
    for idx, action in enumerate(actions):
        rel = action.get("target_file")
        if not isinstance(rel, str):
            errors.append(f"invalid_target@{idx}")
            continue
        target = (repo_root / rel).resolve()
        try:
            current = target.read_text(encoding="utf-8")
        except Exception:
            errors.append(f"read_failed@{idx}")
            continue
        if current != action.get("original_text"):
            errors.append(f"original_mismatch@{idx}")
    return errors


def _allowlist_actions(actions: list[dict[str, Any]], allowlist: tuple[str, ...]) -> list[str]:
    errors: list[str] = []
    for idx, action in enumerate(actions):
        rel = str(action.get("target_file") or "")
        rel_norm = rel.replace("\\", "/").lstrip("/")
        if not any(rel_norm.startswith(prefix) for prefix in allowlist):
            errors.append(f"allowlist_reject@{idx}:{rel_norm}")
    return errors


def _copy_repo_sandbox(repo_root: Path) -> Path:
    ignore = shutil.ignore_patterns(
        ".git",
        ".venv",
        "logs",
        "reports",
        "data",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        "dist",
        "build",
    )
    temp_dir = Path(tempfile.mkdtemp(prefix="blue_safe_"))
    shutil.copytree(repo_root, temp_dir, dirs_exist_ok=True, ignore=ignore)
    return temp_dir


def _apply_actions_to_dir(actions: list[dict[str, Any]], root: Path) -> None:
    for action in actions:
        rel = str(action.get("target_file") or "")
        target = (root / rel).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(action.get("patched_text") or ""), encoding="utf-8")


def _run_pytest(
    *,
    python_exec: str,
    repo_root: Path,
    pytest_args: list[str] | None = None,
    runner: Callable[[list[str], Path], bool] | None = None,
) -> bool:
    args = pytest_args or ["-q"]
    cmd = [python_exec, "-m", "pytest", *args]
    if runner is not None:
        return bool(runner(cmd, repo_root))
    try:
        result = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=600)
    except Exception:
        return False
    return result.returncode == 0


def run_safe_chain(
    *,
    proposals: list[PatchProposal],
    repo_root: Path,
    python_exec: str,
    pytest_args: list[str] | None = None,
    allowlist: tuple[str, ...] | None = None,
    test_runner: Callable[[list[str], Path], bool] | None = None,
) -> SafeChainResult:
    if not proposals:
        return SafeChainResult(ok=True, stage="noop", errors=[], tests_ok=None)

    repo_root = repo_root.resolve()
    allowlist = allowlist or DEFAULT_ALLOWLIST
    actions = _actions_from_proposals(proposals, repo_root)

    schema_errors = _validate_schema(actions)
    if schema_errors:
        return SafeChainResult(ok=False, stage="schema_validation", errors=schema_errors)

    original_errors = _validate_original_text(actions, repo_root)
    if original_errors:
        return SafeChainResult(ok=False, stage="schema_validation", errors=original_errors)

    allow_errors = _allowlist_actions(actions, allowlist)
    if allow_errors:
        return SafeChainResult(ok=False, stage="allowlist", errors=allow_errors)

    sandbox_root = _copy_repo_sandbox(repo_root)
    try:
        _apply_actions_to_dir(actions, sandbox_root)
        tests_ok = _run_pytest(
            python_exec=python_exec,
            repo_root=sandbox_root,
            pytest_args=pytest_args,
            runner=test_runner,
        )
    finally:
        shutil.rmtree(sandbox_root, ignore_errors=True)

    if not tests_ok:
        return SafeChainResult(ok=False, stage="auto_tests", errors=["pytest_failed"], tests_ok=False)

    return SafeChainResult(ok=True, stage="ok", errors=[], tests_ok=True)
