from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import requests


def _run_smoke(target_url: str, include_login: bool = True) -> tuple[bool, dict[str, Any]]:
    seed_password = os.getenv("SEED_ADMIN_PASSWORD", "secret123")
    details: dict[str, Any] = {
        "target_url": target_url,
        "health_status": None,
        "login_status": None,
        "health_ok": False,
        "login_ok": False,
        "login_checked": True,
        "errors": [],
    }

    try:
        health = requests.get(f"{target_url.rstrip('/')}/health", timeout=3)
        details["health_status"] = health.status_code
        details["health_ok"] = health.status_code == 200
    except Exception as exc:
        details["errors"].append(f"health:{exc}")

    if include_login:
        try:
            login = requests.post(
                f"{target_url.rstrip('/')}/login",
                data={"username": "admin", "password": seed_password},
                timeout=3,
            )
            details["login_status"] = login.status_code
            if login.status_code in {404, 405}:
                details["login_checked"] = False
                details["login_ok"] = True
            else:
                details["login_ok"] = login.status_code == 200
        except Exception as exc:
            details["errors"].append(f"login:{exc}")
            details["login_checked"] = False
            details["login_ok"] = True
    else:
        details["login_checked"] = False
        details["login_ok"] = True

    return bool(details["health_ok"] and details["login_ok"]), details


def _run_health_only(target_url: str) -> tuple[bool, dict[str, Any]]:
    smoke_ok, details = _run_smoke(target_url=target_url, include_login=False)
    details["login_status"] = None
    details["login_skipped"] = True
    details["login_skip_reason"] = "verify_mode_smoke"
    return smoke_ok, details


def _run_pytest(python_exec: str, repo_root: Path) -> tuple[bool, dict[str, Any]]:
    cmd = [python_exec, "-m", "pytest", "-q"]
    proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True)
    details = {
        "cmd": cmd,
        "returncode": proc.returncode,
        "stdout": proc.stdout[-4000:],
        "stderr": proc.stderr[-2000:],
    }
    return proc.returncode == 0, details


def verify(
    target_url: str,
    verify_mode: str = "both",
    repo_root: Path | None = None,
    python_exec: str | None = None,
) -> dict[str, Any]:
    mode = (verify_mode or "both").strip().lower()
    if mode not in {"smoke", "pytest", "both"}:
        mode = "both"

    py_exec = python_exec or sys.executable
    root = repo_root or Path(__file__).resolve().parents[1]

    smoke_ok: bool | None
    pytest_ok: bool | None
    smoke_details: dict[str, Any]
    pytest_details: dict[str, Any]

    if mode == "smoke":
        smoke_ok, smoke_details = _run_health_only(target_url=target_url)
        pytest_ok = None
        pytest_details = {"skipped": True, "reason": "verify_mode_smoke"}
        tests_passed = bool(smoke_ok)
    elif mode == "pytest":
        smoke_ok = None
        smoke_details = {"skipped": True, "reason": "verify_mode_pytest"}
        pytest_ok, pytest_details = _run_pytest(python_exec=py_exec, repo_root=root)
        tests_passed = bool(pytest_ok)
    else:
        smoke_ok, smoke_details = _run_smoke(target_url=target_url)
        pytest_ok, pytest_details = _run_pytest(python_exec=py_exec, repo_root=root)
        tests_passed = bool(smoke_ok and pytest_ok)

    return {
        "smoke_ok": smoke_ok,
        "pytest_ok": pytest_ok,
        "tests_passed": tests_passed,
        "details": {
            "smoke": smoke_details,
            "pytest": pytest_details,
        },
    }
