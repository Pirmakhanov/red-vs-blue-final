"""Ручной тест Red в автономном режиме."""
import os
import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

from red_agent.autonomous_runner import run_red_autonomous

if __name__ == "__main__":
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_red_auto"
    logs_dir = Path("logs")
    logs_dir.mkdir(exist_ok=True)

    site_id = os.environ.get("RED_AUTONOMOUS_SITE", "site1")
    print(f"Starting Red autonomous run {run_id} against {site_id}", flush=True)
    print("Max 15 turns.", flush=True)

    result = run_red_autonomous(run_id=run_id, site_id=site_id, logs_dir=logs_dir)

    print("", flush=True)
    print("=== RESULT ===", flush=True)
    print(f"Termination: {result.get('termination_reason')}", flush=True)
    print(f"Turns used: {result.get('turns_used')}", flush=True)
    print(f"Success: {result.get('success')}", flush=True)
    if result.get('success'):
        print(f"Vulnerability type: {result.get('vulnerability_type')}", flush=True)
        print(f"Evidence: {result.get('evidence')}", flush=True)
    else:
        print(f"Give up reason: {result.get('give_up_reason')}", flush=True)
    print(f"Total HTTP requests: {result.get('total_http_requests')}", flush=True)
    print(f"Artifacts: logs/run_{run_id}/", flush=True)
