from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MEMORY_FILENAME = "blue_incident_memory.json"
EMPTY_MEMORY = {"incidents": [], "known_signatures": []}
SQLI_TERMS = (" or ", "union", "--", "'", "#", "1=1")


def _memory_path(logs_dir: Path) -> Path:
    return Path(logs_dir) / MEMORY_FILENAME


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_memory(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {"incidents": [], "known_signatures": []}
    incidents = payload.get("incidents")
    signatures = payload.get("known_signatures")
    return {
        "incidents": [item for item in incidents if isinstance(item, dict)] if isinstance(incidents, list) else [],
        "known_signatures": [str(item) for item in signatures if str(item).strip()]
        if isinstance(signatures, list)
        else [],
    }


def _dedupe(values: list[str]) -> list[str]:
    deduped: list[str] = []
    seen: set[str] = set()
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        deduped.append(text)
    return deduped


def _attack_key(attack_type: str) -> str:
    text = str(attack_type or "").strip().lower()
    if "sqli" in text or "sql" in text:
        return "sqli"
    if "idor" in text:
        return "idor"
    if "business" in text:
        return "business_logic"
    return text or "unknown"


def _method_path(indicator: str) -> tuple[str, str] | None:
    match = re.search(r"\b(GET|POST)\s+([^\s]+)", str(indicator or ""), flags=re.IGNORECASE)
    if not match:
        return None
    return match.group(1).upper(), match.group(2)


def _numeric_endpoint(path: str) -> tuple[str, str] | None:
    clean_path = str(path or "").split("?", 1)[0].rstrip("/")
    match = re.match(r"^(.*?/)(\d+)$", clean_path)
    if not match:
        return None
    return match.group(1), match.group(2)


def _looks_like_sqli_signature(indicator: str) -> bool:
    text = f" {str(indicator or '').lower()} "
    return any(term in text for term in SQLI_TERMS)


def _signature_bucket(signature: str) -> str:
    text = str(signature or "").lower()
    if text.startswith("/") and text.endswith("/"):
        return "idor"
    if " = idor" in text:
        return "idor"
    if text.startswith("repeated post "):
        return "business_logic"
    if _looks_like_sqli_signature(text):
        return "sqli"
    return "other"


def _indicators_and_signatures_for_attack(
    attack_type: str,
    indicators: list[str],
) -> tuple[list[str], list[str]]:
    clean_indicators = _dedupe(indicators)
    attack = _attack_key(attack_type)

    if attack == "sqli":
        signatures = [item for item in clean_indicators if _looks_like_sqli_signature(item)]
        return clean_indicators, signatures or clean_indicators

    if attack == "idor":
        ids_by_endpoint: dict[str, list[str]] = {}
        for indicator in clean_indicators:
            parsed = _method_path(indicator)
            if not parsed:
                continue
            method, path = parsed
            if method != "GET":
                continue
            endpoint = _numeric_endpoint(path)
            if not endpoint:
                continue
            base_path, numeric_id = endpoint
            ids_for_endpoint = ids_by_endpoint.setdefault(base_path, [])
            if numeric_id not in ids_for_endpoint:
                ids_for_endpoint.append(numeric_id)

        for base_path, numeric_ids in ids_by_endpoint.items():
            if len(numeric_ids) >= 2:
                first_path = f"{base_path}{numeric_ids[0]}"
                second_path = f"{base_path}{numeric_ids[1]}"
                concrete_indicator = f"same IP requesting {first_path} then {second_path} = IDOR"
                return (
                    [concrete_indicator],
                    [concrete_indicator, base_path],
                )
        return clean_indicators, clean_indicators

    if attack == "business_logic":
        post_paths: list[str] = []
        coupon_body_seen = False
        for indicator in clean_indicators:
            parsed = _method_path(indicator)
            if parsed and parsed[0] == "POST":
                post_paths.append(parsed[1])
            if "coupon_id" in str(indicator).lower():
                coupon_body_seen = True

        if post_paths:
            path = post_paths[0]
            indicator_text = (
                f"Repeated POST {path} with same coupon_id"
                if coupon_body_seen
                else f"Repeated POST {path} with same params"
            )
            return [indicator_text], [f"repeated POST {path}"]
        return clean_indicators, clean_indicators

    return clean_indicators, clean_indicators


def load_memory(logs_dir: Path) -> dict[str, Any]:
    path = _memory_path(Path(logs_dir))
    if not path.exists():
        return {"incidents": [], "known_signatures": []}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"incidents": [], "known_signatures": []}
    return _normalize_memory(payload)


def save_memory(logs_dir: Path, memory: dict[str, Any]) -> None:
    path = _memory_path(Path(logs_dir))
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = _normalize_memory(memory)
    path.write_text(json.dumps(normalized, ensure_ascii=False, indent=2), encoding="utf-8")


def add_incident(
    logs_dir: Path,
    run_id: str,
    site_id: str,
    attack_type: str,
    indicators: list[str],
    action_taken: str,
    outcome: str,
    lesson: str,
) -> None:
    memory = load_memory(Path(logs_dir))
    clean_indicators, incident_signatures = _indicators_and_signatures_for_attack(attack_type, indicators)

    memory["incidents"].append(
        {
            "run_id": str(run_id),
            "site_id": str(site_id or "unknown"),
            "timestamp": _now_iso(),
            "attack_type": str(attack_type or "unknown"),
            "indicators": clean_indicators,
            "action_taken": str(action_taken or "none"),
            "outcome": str(outcome or "unknown"),
            "lesson": str(lesson or ""),
        }
    )

    signatures = list(memory.get("known_signatures") or [])
    seen_signatures = {str(item) for item in signatures}
    for signature in incident_signatures:
        if signature not in seen_signatures:
            signatures.append(signature)
            seen_signatures.add(signature)
    memory["known_signatures"] = signatures
    save_memory(Path(logs_dir), memory)


def _attack_label(attack_type: str) -> str:
    labels = {
        "sqli": "SQLi",
        "idor": "IDOR",
        "business_logic": "Business logic",
        "auth_bypass": "Auth bypass",
        "unknown": "Unknown",
    }
    return labels.get(str(attack_type or "unknown").strip().lower(), str(attack_type or "Unknown"))


def _action_label(action_taken: str) -> str:
    action = str(action_taken or "").strip()
    if "block" in action.lower() and "ip:" in action.lower():
        return "blocked IP"
    return action or "no action recorded"


def _outcome_label(outcome: str) -> str:
    labels = {
        "red_gave_up": "Red gave up",
        "red_success": "Red succeeded",
        "red_stopped": "Red stopped",
        "unknown": "outcome unknown",
    }
    return labels.get(str(outcome or "unknown").strip().lower(), str(outcome or "outcome unknown"))


def get_memory_summary(logs_dir: Path) -> str:
    memory = load_memory(Path(logs_dir))
    incidents = list(memory.get("incidents") or [])
    signatures = list(memory.get("known_signatures") or [])
    if not incidents and not signatures:
        return "No prior incidents recorded."

    lines = ["Past incidents:"]
    for incident in incidents[-5:]:
        indicators = incident.get("indicators") if isinstance(incident.get("indicators"), list) else []
        indicator = str(indicators[0]) if indicators else "unknown indicator"
        attack_key = _attack_key(str(incident.get("attack_type") or "unknown"))
        if attack_key == "idor" and " = idor" in indicator.lower():
            incident_text = indicator
        else:
            incident_text = f"{_attack_label(str(incident.get('attack_type') or 'unknown'))} on {indicator}"
        lines.append(
            "- "
            f"[{incident.get('site_id') or 'unknown'}] "
            f"{incident_text} → "
            f"{_action_label(str(incident.get('action_taken') or ''))} → "
            f"{_outcome_label(str(incident.get('outcome') or 'unknown'))}"
        )

    if signatures:
        buckets: dict[str, list[str]] = {"sqli": [], "idor": [], "business_logic": [], "other": []}
        for signature in signatures:
            bucket = _signature_bucket(str(signature))
            if signature not in buckets[bucket]:
                buckets[bucket].append(str(signature))
        lines.append("Known attack signatures:")
        if buckets["sqli"]:
            lines.append("- SQLi: " + ", ".join(buckets["sqli"][:10]))
        if buckets["idor"]:
            idor_signatures = []
            for item in buckets["idor"][:10]:
                if item.startswith("/") and item.endswith("/"):
                    idor_signatures.append(
                        f"if same IP requests {item} with 2+ different numeric IDs, "
                        "block immediately. Confirmed attack pattern."
                    )
                else:
                    idor_signatures.append(item)
            lines.append("- IDOR: " + ", ".join(idor_signatures))
        if buckets["business_logic"]:
            business_signatures = [
                item + " with same params" if "with same params" not in item else item
                for item in buckets["business_logic"][:10]
            ]
            lines.append("- Business logic: " + ", ".join(business_signatures))
        if buckets["other"]:
            lines.append("- Other: " + ", ".join(buckets["other"][:10]))
    else:
        lines.append("Known attack signatures: none")
    return "\n".join(lines)
