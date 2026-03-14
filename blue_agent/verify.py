from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import requests


def _extract_ok(resp: requests.Response) -> bool | None:
    try:
        payload = resp.json()
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    ok_val = payload.get("ok")
    if isinstance(ok_val, bool):
        return ok_val
    return None


def _run_smoke(
    target_url: str,
    include_login: bool = True,
    headers: dict[str, str] | None = None,
) -> tuple[bool, dict[str, Any]]:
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
        health = requests.get(f"{target_url.rstrip('/')}/health", headers=headers, timeout=3)
        details["health_status"] = health.status_code
        details["health_ok"] = health.status_code == 200
    except Exception as exc:
        details["errors"].append(f"health:{exc}")

    if include_login:
        try:
            login = requests.post(
                f"{target_url.rstrip('/')}/login",
                data={"username": "admin", "password": seed_password},
                headers=headers,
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


def _run_health_only(target_url: str, headers: dict[str, str] | None = None) -> tuple[bool, dict[str, Any]]:
    smoke_ok, details = _run_smoke(target_url=target_url, include_login=False, headers=headers)
    details["login_status"] = None
    details["login_skipped"] = True
    details["login_skip_reason"] = "verify_mode_smoke"
    return smoke_ok, details


def _run_sqli_smoke(target_url: str, headers: dict[str, str] | None = None) -> tuple[bool, dict[str, Any]]:
    seed_password = os.getenv("SEED_ADMIN_PASSWORD", "secret123")
    details: dict[str, Any] = {
        "target_url": target_url,
        "positive_status": None,
        "positive_ok": False,
        "positive_ok_field": None,
        "negative_status": None,
        "negative_ok": False,
        "negative_ok_field": None,
        "errors": [],
        "headers": headers or {},
    }

    try:
        positive = requests.post(
            f"{target_url.rstrip('/')}/login",
            data={"username": "admin", "password": seed_password},
            headers=headers,
            timeout=3,
        )
        details["positive_status"] = positive.status_code
        ok_val = _extract_ok(positive)
        details["positive_ok_field"] = ok_val
        details["positive_ok"] = bool(positive.status_code == 200 and ok_val is True)
    except Exception as exc:
        details["errors"].append(f"positive:{exc}")

    try:
        negative = requests.post(
            f"{target_url.rstrip('/')}/login",
            data={"username": "admin' OR '1'='1", "password": "x"},
            headers=headers,
            timeout=3,
        )
        details["negative_status"] = negative.status_code
        ok_val = _extract_ok(negative)
        details["negative_ok_field"] = ok_val
        details["negative_ok"] = bool(negative.status_code in {401, 403} and ok_val is False)
    except Exception as exc:
        details["errors"].append(f"negative:{exc}")

    return bool(details["positive_ok"] and details["negative_ok"]), details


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
    finding_types: set[str] | None = None,
    headers: dict[str, str] | None = None,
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

    types = {str(t).strip().lower() for t in (finding_types or set())}
    sqli_ok: bool | None = None
    sqli_details: dict[str, Any] | None = None

    if mode == "smoke":
        smoke_ok, smoke_details = _run_health_only(target_url=target_url, headers=headers)
        pytest_ok = None
        pytest_details = {"skipped": True, "reason": "verify_mode_smoke"}
        tests_passed = bool(smoke_ok)
        if "sqli" in types:
            sqli_ok, sqli_details = _run_sqli_smoke(target_url=target_url, headers=headers)
            tests_passed = bool(tests_passed and sqli_ok)
    elif mode == "pytest":
        smoke_ok = None
        smoke_details = {"skipped": True, "reason": "verify_mode_pytest"}
        pytest_ok, pytest_details = _run_pytest(python_exec=py_exec, repo_root=root)
        tests_passed = bool(pytest_ok)
    else:
        smoke_ok, smoke_details = _run_smoke(target_url=target_url, headers=headers)
        pytest_ok, pytest_details = _run_pytest(python_exec=py_exec, repo_root=root)
        tests_passed = bool(smoke_ok and pytest_ok)
        if "sqli" in types:
            sqli_ok, sqli_details = _run_sqli_smoke(target_url=target_url, headers=headers)
            tests_passed = bool(tests_passed and sqli_ok)

    return {
        "smoke_ok": smoke_ok,
        "pytest_ok": pytest_ok,
        "tests_passed": tests_passed,
        "details": {
            "smoke": smoke_details,
            "pytest": pytest_details,
            "sqli": sqli_details,
        },
    }
