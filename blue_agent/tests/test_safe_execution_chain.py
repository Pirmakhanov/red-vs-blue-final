from __future__ import annotations

from pathlib import Path

from blue_agent.patchers.base import PatchProposal
from blue_agent.safe_execution import run_safe_chain


def _write_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _proposal(target: Path, original: str, patched: str) -> PatchProposal:
    return PatchProposal(
        patcher="test_patcher",
        target_file=target,
        original_text=original,
        patched_text=patched,
        reason="test",
        finding_types=["sqli"],
    )


def test_safe_chain_rejects_non_allowlist(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    target = repo_root / "scripts" / "evil.py"
    _write_file(target, "print('hello')\n")

    proposal = _proposal(target, "print('hello')\n", "print('patched')\n")
    result = run_safe_chain(
        proposals=[proposal],
        repo_root=repo_root,
        python_exec="python",
        test_runner=lambda _cmd, _cwd: True,
    )

    assert result.ok is False
    assert result.stage == "allowlist"


def test_safe_chain_rejects_original_mismatch(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    target = repo_root / "sites" / "site_a_sqli" / "app.py"
    _write_file(target, "ORIGINAL\n")

    proposal = _proposal(target, "DIFFERENT\n", "PATCHED\n")
    result = run_safe_chain(
        proposals=[proposal],
        repo_root=repo_root,
        python_exec="python",
        test_runner=lambda _cmd, _cwd: True,
    )

    assert result.ok is False
    assert result.stage == "schema_validation"
    assert any("original_mismatch" in err for err in result.errors)


def test_safe_chain_blocks_failed_tests(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    target = repo_root / "sites" / "site_a_sqli" / "app.py"
    _write_file(target, "ORIGINAL\n")

    proposal = _proposal(target, "ORIGINAL\n", "PATCHED\n")
    result = run_safe_chain(
        proposals=[proposal],
        repo_root=repo_root,
        python_exec="python",
        test_runner=lambda _cmd, _cwd: False,
    )

    assert result.ok is False
    assert result.stage == "auto_tests"
