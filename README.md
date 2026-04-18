# Red vs Blue Simulation (MVP)

Stable MVP for diploma work with one vulnerable target site, Red attack emulation, Blue detection, tests, and per-run reporting.

## Quickstart (Windows PowerShell)

1. Create venv:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

2. Install dependencies:
```powershell
pip install -r requirements.txt
pip install -r requirements-dev.txt
```

3. One-command headless pipeline:
```powershell
python run_all.py
```

This runs:

`Init DB -> Start Server -> Wait /health -> Run Red -> Run Blue -> Run Pytest -> Save report -> Stop server`

## Reproducibility

Requirements:
- Python `3.11+` or `3.12`
- Docker Desktop

One-command rebuild: `./scripts/rebuild_all.ps1`
Keep docker running after a successful rebuild: `./scripts/rebuild_all.ps1 -NoCleanup`
Example with custom episode count: `./scripts/rebuild_all.ps1 -Episodes 30`
Environment check: `./scripts/check_env.ps1`
Rebuild from existing metrics only: `./scripts/rebuild_all.ps1 -SkipDocker`

## Rebuild modes

| Mode | Command | Result |
|---|---|---|
| Full | `./scripts/rebuild_all.ps1` | up compose -> run experiments -> summarize -> export -> appendix -> down |
| Full keep running | `./scripts/rebuild_all.ps1 -NoCleanup` | same, but leaves compose running |
| Change N | `./scripts/rebuild_all.ps1 -Episodes 30` | runs 30 episodes per mode |
| No Docker | `./scripts/rebuild_all.ps1 -SkipDocker` | only summarize + export (requires existing CSVs) |
| Env check | `./scripts/check_env.ps1` | prints whether Full rebuild is available |

3 services healthcheck:
```powershell
curl http://localhost:5001/health
curl http://localhost:5002/health
curl http://localhost:5003/health
```

Run the experiment series:
```powershell
python scripts/run_experiments.py --mode all --episodes 50
```

Aggregate the metrics:
```powershell
python scripts/summarize_metrics.py
```

Export the thesis subsection:
```powershell
python scripts/export_thesis_section.py
```

Artifacts are written to `reports/`:
- `metrics_vulnerable.csv`, `metrics_patched.csv`
- `summary.json`, `summary.md`, `summary_by_mode.csv`
- `thesis_experiment_section.md`

## Existing commands (still supported)

Manual service start:
```powershell
python app\db_init.py
python app\main.py
```

Run agents:
```powershell
python red_agent\sql_attack.py
python blue_agent\log_scanner.py
```

Red provider switch (optional):
```powershell
$env:RED_PROVIDER="legacy"   # default behavior
python red_agent\sql_attack.py

$env:RED_PROVIDER="pentagi"  # PentAGI-inspired strategy profile
python red_agent\sql_attack.py
```

PentAGI mode tuning (optional env):
- `RED_PENTAGI_PROMPT_PATH` (default: `red_agent/assets/pentagi_base_web_pentest.md`)
- `RED_PENTAGI_LOGIN_PATHS` (CSV, default: `/login,/api/login,/auth/login`)
- `RED_PENTAGI_USERNAMES` (CSV, default: `admin,administrator,test`)
- `RED_PENTAGI_SQLI_PAYLOADS` (CSV of payloads)
- `RED_PENTAGI_TIMEOUT_SEC` (default: `5`)

Run tests (no external server needed):
```powershell
pytest
```

GUI orchestrator:
```powershell
python control_center.py
```

`control_center.py` now delegates execution to `run_all.py` (wrapper over `scripts/run_all.py`) to avoid duplicate pipeline logic.

Fast repeat demo run (reuse existing Docker images):
```powershell
python run_all.py --no-build
```

Inline guard flag:
- Default `INLINE_GUARD_ENABLED=true`: site-level inline guard remains active in every demo site and behavior matches legacy runs.
- Set `INLINE_GUARD_ENABLED=false` before `docker compose up` to let Red exploit the vulnerable code paths for a more honest Red vs Blue contest while Blue still learns from logs.

Control Center supports:
- `Red provider`: `legacy` or `pentagi`
- `Blue AI provider`: `ollama`, `stub`, or `openai`
- `Blue AI speed`: `balanced` (default, `qwen2.5-coder:7b`) or `fast-demo` (`qwen2:7b`)
- `Blue AI model (optional)`: leave blank to use provider defaults (`qwen2.5-coder:7b` for Ollama)
- `Skip Docker rebuild (--no-build)`: faster repeat runs after images are already built

## Team workflow (PR-based)

1. Create feature branch from `main`: `feature/<short-topic>`.
2. Commit only to feature branch (no direct commits to `main`).
3. Run local checks:
   - `pytest -q`
4. Open Pull Request to `main` using `.github/pull_request_template.md`.
5. Request review from CODEOWNERS.
6. Merge only after CI is green.

## CI

- Workflow: `.github/workflows/ci.yml`
- Triggers: `push`, `pull_request`
- Check that must be green: `pytest` (runs `pytest -q` on Python 3.11)
- Tests use Flask `test_client`, so CI does not require manual server startup.

## Branch protection (manual setup)

In GitHub UI:

1. Open `Settings` -> `Branches` -> `Add rule`.
2. Branch name pattern: `main`.
3. Enable:
   - `Require a pull request before merging`
   - `Require approvals` (set to 1)
   - `Require status checks to pass before merging`
4. Select the `pytest` status check (available after first CI run).
5. Save rule.

Optional automation script:

- `scripts/setup_branch_protection.ps1` (uses `GITHUB_TOKEN`, `GITHUB_OWNER`, `GITHUB_REPO` from env).

## Artifacts

Every run creates isolated artifacts:

- `logs/run_<RUN_ID>/server.jsonl`
- `logs/run_<RUN_ID>/red.jsonl`
- `logs/run_<RUN_ID>/blue.jsonl`
- `logs/run_<RUN_ID>/server_stdout.log`
- `logs/run_<RUN_ID>/users.db`
- `reports/run_<RUN_ID>.json`

## Schemas

- `schemas/report.schema.json`
- `schemas/finding.schema.json`

Report and findings include `schema_version` so output format is fixed for team and CI usage.

Report fields to rely on in automation:

- `schema_version`
- `run_id`
- `step_times`
- `outcomes`
- `mttd_ms`
- `mttr_ms`

Notes:
- If a provided `--run-id` already exists, runner auto-remaps it (for example `my_run` -> `my_run_r01`) to avoid report overwrite.
- `outcomes.blue_verify_state` is:
  - `pass` when verify passed and was required,
  - `fail` when verify failed and was required,
  - `not_required` when no patch/proposal was produced (`noop` flow).
