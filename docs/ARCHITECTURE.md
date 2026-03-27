# Architecture

## Roles

- Red: executes attack scenarios and logs attack attempts/results.
- Blue: scans server events, produces structured findings, and reports suspicious activity.
- Coordinator: runs orchestrated round (`python run_all.py`), controls process lifecycle, and stores reports.

## Round flow

1. Generate `RUN_ID`.
2. Create isolated run directory under `logs/run_<RUN_ID>/`.
3. Initialize DB using `DB_PATH` for this run.
4. Start Flask server as subprocess.
5. Wait for `GET /health` with timeout.
6. Run Red attack script.
7. Run Blue scanner.
8. Run pytest.
9. Save `reports/run_<RUN_ID>.json`.
10. Stop server (`terminate`, then `kill` fallback).

## Data contracts

- Server log: JSONL events with auth outcomes (`AUTH_LOGIN_ATTEMPT`, `AUTH_LOGIN_SUCCESS`, `AUTH_LOGIN_FAIL`).
- Blue finding: JSONL objects with `schema_version`, `run_id`, `attack_type`, and `evidence`.
- Round report: JSON file with `schema_version`, `step_times`, `outcomes`, `mttd_ms`, `mttr_ms`.
- Artifact locations: `logs/run_<RUN_ID>/...` and `reports/run_<RUN_ID>.json`.

Red provider contract:
- Default provider: `legacy` (`red_agent/sql_attack.py` classic SQLi check).
- Optional provider: `pentagi` (`RED_PROVIDER=pentagi`) using PentAGI-inspired checklist profile and multi-attempt SQLi strategy.
- Both providers return a compatible JSON summary (`request_id`, `status_code`, `result`, `attack_blocked`) so coordinator/report flow remains stable.

Schemas:

- `schemas/finding.schema.json`
- `schemas/report.schema.json`

## Success criteria

- Headless run exits with code `0`.
- `outcomes.red_success` is `true` (SQLi blocked).
- `outcomes.pytest_pass` is `true`.
- Report and findings follow fixed schema fields.

If any critical step fails, exit code must be non-zero and report status is `FAIL`.
