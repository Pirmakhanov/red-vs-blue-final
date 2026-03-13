from __future__ import annotations

from pathlib import Path

from blue_agent.agent import _normalize_idor_finding_for_patchers
from blue_agent.patchers.idor_patcher import suggest as suggest_idor


def test_idor_normalization_and_patcher(tmp_path: Path) -> None:
    repo_root = tmp_path
    target = repo_root / "sites" / "site_b_idor" / "app.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        "\n".join(
            [
                "from flask import Flask, jsonify, request",
                "import os",
                "app = Flask(__name__)",
                "",
                "@app.get('/profile/<int:pid>')",
                "def profile_view(pid):",
                "    user_id = request.headers.get('X-User-Id')",
                "    owner_match = (str(user_id) == '1')",
                '    if os.getenv("BLUE_IDOR_ENFORCE", "0") == "1":',
                "        if owner_match is False:",
                '            return jsonify({"ok": False, "error": "forbidden"}), 403',
                "    return jsonify({'ok': True}), 200",
                "",
            ]
        ),
        encoding="utf-8",
    )

    finding = {
        "type": "idor_context",
        "site": "site_b_idor",
        "path": None,
        "endpoint": None,
        "evidence": [
            {
                "path": "/profile/2",
                "user_id": "1",
                "object_id": "2",
                "owner_match": False,
            }
        ],
    }

    _normalize_idor_finding_for_patchers(finding)

    assert finding.get("path") == "/profile/2"
    assert finding.get("endpoint") == "/profile/2"
    assert finding.get("user_id") == "1"
    assert finding.get("object_id") == "2"

    proposals, skipped = suggest_idor({"findings": [finding]}, repo_root=repo_root)

    assert proposals, f"expected proposals, got skipped={skipped}"
