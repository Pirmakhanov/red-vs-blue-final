# Blue Agent

Blue Agent detects threats from application logs, correlates attack chains, produces explainable reports, and supports safe patch suggestion/apply workflows with verification.

## Commands

1. Detect:

```bash
python -m blue_agent.agent detect --log logs/server.log
```

2. One button flow (default suggest-only, no code changes):

```bash
python -m blue_agent.agent one-button-fix --log logs/server.log
```

3. Verify smoke + tests:

```bash
python -m blue_agent.agent verify
```

4. Real-time watch (polling, detect, block, rolling report):

```bash
python -m blue_agent.agent watch --log logs/server.log --interval 2
```

5. Multi-site defend (watch -> detect -> block -> heal(apply) -> verify(smoke) -> replay):

```bash
set BLUE_PATCH_ENABLE=1
python -m blue_agent.agent defend --log logs/server.log --targets siteA=http://127.0.0.1:5001 siteB=http://127.0.0.1:5002 siteC=http://127.0.0.1:5003 --unblock-on-fix
```

## Tests

Unit tests (default, no live server required):

```bash
pytest -q
```

Integration tests (live server required):

```bash
# prerequisites
python app/db_init.py
set BLUE_GUARD_ENABLE=0
python app/main.py

# in another terminal
pytest -q -m integration
```

## Watch Demo

Run in two terminals:

```bash
# terminal 1
python -m blue_agent.agent watch --log logs/server.log

# terminal 2
python -m blue_agent.tools.log_simulator
```

Expected:

- `logs/<run_id>/blocks.json` is created and updated with TTL blocks
- `logs/<run_id>/blue_report.json` is updated as rolling report
- `logs/<run_id>/metrics.jsonl` contains detect/block timing and counters

## One-Button Autopilot

Command:

```bash
python -m blue_agent.agent autopilot --log logs/server.log --interval 2 --out logs/one_button --run-id one_button
```

Environment flags:

- `BLUE_PATCH_ENABLE=0|1` (allow auto-apply if set to `1`)
- `BLUE_GUARD_ENABLE=0|1` (app guard toggle, for demos)
- `BLUE_AI_ALLOW_STUB_FALLBACK=0|1` (strict vs fallback AI)

Reports and outputs:

- `logs/one_button/blue_report.json`
- `logs/one_button/heal_report.json` (only when apply runs)
- `logs/one_button/metrics.jsonl`
- `logs/one_button/blocks.json`

## AI Enrichment (optional)

AI enrichment is ON by default.

Enable:

```bash
set OPENAI_API_KEY=sk-...
set BLUE_AI_ENABLE=1
python -m blue_agent.agent watch --log logs/server.log
```

Environment variables:

- `OPENAI_API_KEY` (required for provider `openai`; never stored in repo)
- `BLUE_AI_ENABLE=0|1` (default `1`)
- `BLUE_AI_PROVIDER=ollama|openai|stub` (default `ollama`)
- `BLUE_AI_PROFILE=balanced|fast-demo` (default `balanced`)
- `BLUE_AI_MODEL=<model>` (optional override; defaults:
  - `openai`: `gpt-5-mini` for watch/detect, `gpt-5.2` for heal
  - `ollama` + `balanced`: `qwen2.5-coder:7b`
  - `ollama` + `fast-demo`: `qwen2:7b`)
- `BLUE_OLLAMA_CHAT_URL` (optional, default `http://localhost:11434/v1/chat/completions`)
- `OLLAMA_API_KEY` (optional, only if your local Ollama gateway requires auth)
- `BLUE_AI_TIMEOUT` in seconds (default: `8` for `openai`, `20` for `ollama`)
- `BLUE_AI_ALLOW_STUB_FALLBACK=0|1` (default `0`)
- `BLUE_AI_OVERRIDE=0|1` (default `0`)

Provider behavior:

- `openai`: uses Responses API with strict JSON output.
- `ollama`: uses local OpenAI-compatible Chat Completions API (`/v1/chat/completions`).
- `stub`: fully offline deterministic enrichment.

Safety behavior:

- Default strict mode (`BLUE_AI_ALLOW_STUB_FALLBACK=0`): OpenAI errors are surfaced (`summary.ai_error`), no silent fallback to `stub`.
- Optional fallback mode (`BLUE_AI_ALLOW_STUB_FALLBACK=1`): OpenAI errors fallback to `stub`, with `summary.ai_fallback_used=true`.
- Deterministic block policy remains active by default.
- AI-recommended blocks are used only when `BLUE_AI_OVERRIDE=1`.

Where AI output appears:

- `blue_report.json` -> `findings[].ai_*` and `chains[].ai_narrative`
- `summary.ai_enabled`, `summary.ai_provider_requested`, `summary.ai_provider_used`, `summary.ai_fallback_used`, `summary.ai_error`, `summary.ai_model`
- `heal_report.json` -> `heal.ai_provider_requested`, `heal.ai_provider_used`, `heal.ai_fallback_used`, `heal.ai_error`

PowerShell examples:

```powershell
# strict GPT mode (explicit remote provider)
$env:OPENAI_API_KEY="sk-..."
$env:BLUE_AI_ENABLE="1"
$env:BLUE_AI_PROVIDER="openai"
$env:BLUE_AI_ALLOW_STUB_FALLBACK="0"
$env:BLUE_AI_MODEL="gpt-5-mini"   # watch/detect
python -m blue_agent.agent watch --log logs/server.log

# optional fallback to deterministic stub on OpenAI errors
$env:BLUE_AI_ALLOW_STUB_FALLBACK="1"
python -m blue_agent.agent detect --log logs/server.log

$env:BLUE_AI_MODEL="gpt-5.2"       # heal
python -m blue_agent.agent heal --report logs/<run_id>/blue_report.json --suggest

# local Ollama mode (free/offline-friendly)
$env:BLUE_AI_PROVIDER="ollama"
$env:BLUE_AI_PROFILE="balanced"
$env:BLUE_AI_MODEL="qwen2.5-coder:7b"
$env:BLUE_OLLAMA_CHAT_URL="http://localhost:11434/v1/chat/completions"
$env:BLUE_AI_ALLOW_STUB_FALLBACK="1"
python -m blue_agent.agent watch --log logs/server.log

# faster local demo preset
$env:BLUE_AI_PROVIDER="ollama"
$env:BLUE_AI_PROFILE="fast-demo"
$env:BLUE_OLLAMA_CHAT_URL="http://localhost:11434/v1/chat/completions"
$env:BLUE_AI_ALLOW_STUB_FALLBACK="1"
python -m blue_agent.agent watch --log logs/server.log
```

## Patch modes

- Default mode is suggest-only. It writes `patch.diff` and does not change source files.
- Apply mode needs explicit flag and env:

```bash
set BLUE_PATCH_ENABLE=1
python -m blue_agent.agent patch --report logs/<run_id>/blue_report.json --apply
```

If verification fails after apply, Blue Agent rolls back from backups under `blue_agent/state/backups/`.

## Heal defaults

- `heal` defaults to verify mode `smoke`, so it does not require unrelated services/tests.
- Apply is gated by `BLUE_PATCH_ENABLE=1`.
- `defend` runs a short pre-detect `watch` stage by default (`--watch-iterations 1`).

## Report schema v1

`blue_report.json` includes:

- `summary`: counts by type and severity
- `findings[]`: `type`, `severity`, `confidence`, `evidence`, `why_not_firewall`, `recommended_fix`, `target_hint`, optional `chain_id`, optional `ai_*`
- `chains[]`: correlated chain steps (`scan -> login_attempts -> access -> sensitive_action`), optional `ai_narrative`
- `skipped[]`: tolerant detector skip reasons (for example missing context fields for IDOR)

## Metrics

`metrics.jsonl` includes run-level data:

- `run_id`, `ts_start`, `ts_end`
- `time_to_detect_ms`
- `time_to_block_ms`
- `time_to_fix_ms` (when fix stage runs)
- `tests_passed`
- `findings_count`, `blocked_count`, `patched_count`, `skipped_count`
