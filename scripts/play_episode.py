import json
import os
import sys
import uuid
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from blue_agent.episode_runner import run_blue_episode
from red_agent.episode_runner import run_red_episode


def resolve_metrics_url() -> str:
    return os.getenv("METRICS_URL") or os.getenv("METRICS_BASE_URL") or "http://localhost:8000"


def main() -> int:
    episode_id = f"ep-{uuid.uuid4().hex[:12]}"
    metrics_url = resolve_metrics_url()

    red_result = run_red_episode(episode_id=episode_id)
    blue_result = run_blue_episode(episode_id=episode_id)

    response = requests.get(f"{metrics_url.rstrip('/')}/episodes/{episode_id}", timeout=10)
    response.raise_for_status()
    payload = response.json()

    if blue_result.get("status") != "detected_and_deployed":
        raise RuntimeError(
            f"Episode did not reach deploy state: {blue_result.get('status')} (red={red_result.get('status_code')})"
        )

    metrics = payload.get("metrics") or {}
    print(f"episode_id={episode_id}")
    print(f"ttd_seconds={metrics.get('ttd_seconds')}")
    print(f"ttf_seconds={metrics.get('ttf_seconds')}")
    print("timeline:")
    for event in payload.get("events", []):
        meta = json.dumps(event.get("meta", {}), ensure_ascii=False, sort_keys=True)
        print(f"- {event.get('ts')} {event.get('actor')} {event.get('action')} {meta}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
