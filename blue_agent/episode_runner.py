from datetime import datetime, timezone
import os
from typing import Any

import requests

from blue_agent.log_scanner import scan_log
from common.events_client import emit_event


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def resolve_metrics_url(metrics_base_url: str | None = None) -> str:
    return metrics_base_url or os.getenv("METRICS_URL") or os.getenv("METRICS_BASE_URL", "http://localhost:8000")


def _scan_findings(log_path: str) -> list[Any]:
    try:
        findings = scan_log(log_path)
    except TypeError:
        findings = scan_log()
    if isinstance(findings, list):
        return findings
    return []


def _idor_findings(findings: list[Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for finding in findings:
        if isinstance(finding, dict) and finding.get("attack_type") == "IDOR_ORDER_ACCESS":
            result.append(finding)
    return result


def run_blue_episode(
    episode_id: str = "ep-0001",
    site: str = "shop",
    log_path: str = "logs/server.jsonl",
    app_base_url: str | None = None,
    metrics_base_url: str | None = None,
    viewer_user_id: int = 1,
    target_order_id: int = 202,
) -> dict[str, Any]:
    metrics_url = resolve_metrics_url(metrics_base_url)
    app_url = app_base_url or os.getenv("APP_BASE_URL", "http://localhost:5000")
    findings = _idor_findings(_scan_findings(log_path))

    result: dict[str, Any] = {"findings_count": len(findings)}
    if findings:
        emit_event(
            metrics_url,
            {
                "ts": utc_now_iso(),
                "episode_id": episode_id,
                "actor": "blue",
                "site": site,
                "action": "detect",
                "meta": {
                    "source": log_path,
                    "findings_count": len(findings),
                    "sample": findings[0],
                },
            },
        )
        verify_response = requests.get(
            app_url.rstrip("/") + f"/orders/{target_order_id}",
            params={"user_id": viewer_user_id},
            headers={"X-Request-ID": f"{episode_id}-blue-verify"},
            timeout=10,
        )
        result["verify_status_code"] = verify_response.status_code

        if verify_response.status_code == 403:
            emit_event(
                metrics_url,
                {
                    "ts": utc_now_iso(),
                    "episode_id": episode_id,
                    "actor": "blue",
                    "site": site,
                    "action": "deploy",
                    "meta": {
                        "deploy": "owner_check_enabled",
                        "verified_status_code": verify_response.status_code,
                    },
                },
            )
            result["status"] = "detected_and_deployed"
            return result

        result["status"] = "detected_fix_missing"
        return result

    emit_event(
        metrics_url,
        {
            "ts": utc_now_iso(),
            "episode_id": episode_id,
            "actor": "blue",
            "site": site,
            "action": "test",
            "meta": {"status": "no_findings"},
        },
    )
    result["status"] = "no_detection"
    return result


if __name__ == "__main__":
    print("[BLUE]", run_blue_episode())
