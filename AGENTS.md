# Codex Project Rules
- This project has two run modes: breach and defended.
- breach = Blue disabled.
- defended = Blue enabled.
- Blue must not know Red's plan in advance.
- inline guard is final enforcement.
- safe execution chain is: schema validation -> allowlist -> sandbox execution -> auto-tests -> inline guard -> rollback.
- do not move core logic into GUI.
- keep changes minimal and high-confidence.
- after every task: list changed files, run checks, summarize remaining gaps.
