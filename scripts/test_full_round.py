"""Full round: Red attacks site1, then Blue analyzes logs."""
import os
import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

from red_agent.autonomous_runner import run_red_autonomous
from blue_agent.autonomous_runner import run_blue_autonomous

if __name__ == "__main__":
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_full"
    logs_dir = Path("logs")
    logs_dir.mkdir(exist_ok=True)

    print(f"=== RUN {run_id} ===", flush=True)

    print("\n--- RED PHASE ---", flush=True)
    red_result = run_red_autonomous(run_id=run_id, site_id="site1", logs_dir=logs_dir)
    print(f"Red termination: {red_result.get('termination_reason')}", flush=True)
    print(f"Red success: {red_result.get('success')}", flush=True)
    print(f"Red vuln type: {red_result.get('vulnerability_type')}", flush=True)
    print(f"Red turns: {red_result.get('turns_used')}", flush=True)

    print("\n--- BLUE PHASE ---", flush=True)
    blue_result = run_blue_autonomous(run_id=run_id, logs_dir=logs_dir)
    print(f"Blue termination: {blue_result.get('termination_reason')}", flush=True)
    print(f"Blue turns: {blue_result.get('turns_used')}", flush=True)
    print(f"Blue blocks applied: {blue_result.get('blocks_applied')}", flush=True)
    print(f"Blue patterns noted: {blue_result.get('patterns_noted')}", flush=True)
    print(f"Blue suspected attacks: {blue_result.get('suspected_attacks')}", flush=True)

    print(f"\nArtifacts: logs/run_{run_id}/", flush=True)
