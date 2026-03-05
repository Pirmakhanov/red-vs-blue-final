# Site B (IDOR Demo)

Intentionally vulnerable Flask site for Blue agent demonstrations.

## Run

From repo root:

```bash
python sites/site_b_idor/app.py
```

Site runs on `http://127.0.0.1:5002`.

## Endpoints

- `GET /health` -> JSON health check
- `GET /profile/<pid>` -> returns profile data including `secret` (intentionally vulnerable)

## Attack Demo (Before Fix)

Request another user's object:

```bash
curl -H "X-User-Id: 1" http://127.0.0.1:5002/profile/2
```

Expected before fix:

- HTTP `200`
- Response includes `secret`
- `logs/server.log` contains JSONL with:
  - `site="site_b_idor"`
  - `event="profile_view"`
  - `user_id="1"`
  - `object_id=2`
  - `owner_match=false`
  - `status=200`

## Blue Guard Enforcement

This site uses `common/blue_guard.py` via `before_request`.

- `BLUE_GUARD_ENABLE=1` (default): active blocks in `blue_agent/state/blocks.json` can return `429`.
- `BLUE_GUARD_ENABLE=0`: guard disabled.

## After Heal

After Blue heal applies an IDOR guard patch and app runs with:

```bash
BLUE_IDOR_ENFORCE=1
```

expected result for cross-owner request is `403`.
