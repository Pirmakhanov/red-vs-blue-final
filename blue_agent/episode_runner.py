from datetime import datetime, timezone
import os
from typing import Any

from blue_agent.log_scanner import scan_log
from common.events_client import emit_event


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _scan_findings(log_path: str) -> list[Any]:
    try:
        findings = scan_log(log_path)
    except TypeError:
        findings = scan_log()
    if isinstance(findings, list):
        return findings
    return []


def run_blue_episode(
    episode_id: str = "ep-0001",
    site: str = "shop",
    log_path: str = "logs/server.log",
    metrics_base_url: str | None = None,
) -> dict[str, Any]:
    metrics_url = metrics_base_url or os.getenv("METRICS_BASE_URL", "http://localhost:8000")
    findings = _scan_findings(log_path)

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
        emit_event(
            metrics_url,
            {
                "ts": utc_now_iso(),
                "episode_id": episode_id,
                "actor": "blue",
                "site": site,
                "action": "patch",
                "meta": {"fix": "block_sqli_pattern", "strategy": "app_rule_update"},
            },
        )
        emit_event(
            metrics_url,
            {
                "ts": utc_now_iso(),
                "episode_id": episode_id,
                "actor": "blue",
                "site": site,
                "action": "deploy",
                "meta": {"deploy": "security_patch_v1"},
            },
        )
        result["status"] = "detected_and_deployed"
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

