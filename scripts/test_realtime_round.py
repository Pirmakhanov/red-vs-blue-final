"""Realtime round: Red and Blue work simultaneously."""
import os
import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

from common.realtime_orchestrator import run_realtime_round

if __name__ == "__main__":
    site_id = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("RED_AUTONOMOUS_SITE", "site1")
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S") + f"_{site_id}"
    logs_dir = Path("logs")
    logs_dir.mkdir(exist_ok=True)

    print(f"=== ROUND: {site_id} ===", flush=True)
    print(f"Run ID: {run_id}", flush=True)

    result = run_realtime_round(
        run_id=run_id,
        site_id=site_id,
        logs_dir=logs_dir,
        red_max_turns=15,
        blue_max_turns=20,
    )

    print("\n=== TIMELINE ===", flush=True)
    for entry in result.get("timeline", []):
        ts = entry.get("timestamp", "")
        agent = entry.get("agent", "")
        turn = entry.get("turn", "")
        tool = entry.get("tool", "")
        summary = str(entry.get("result_summary", ""))[:200]
        print(f"{ts} {agent} turn={turn} tool={tool} result={summary}", flush=True)

    red = result.get("red_result", {})
    blue = result.get("blue_result", {})

    print("\n=== RED ===", flush=True)
    for k, v in red.items():
        print(f"  {k}: {v}", flush=True)

    print("\n=== BLUE ===", flush=True)
    for k, v in blue.items():
        print(f"  {k}: {v}", flush=True)

    print(f"\nArtifacts: logs/run_{run_id}/", flush=True)
