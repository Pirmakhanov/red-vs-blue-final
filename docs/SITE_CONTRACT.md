# Site Contract

All application sites in the simulation must follow the same runtime contract.

## Health Endpoint

- Each site must expose `GET /health`.
- The endpoint must return `200 OK`.
- The response body must be JSON with the shape:
  - `service`: stable service name (`site1`, `site2`, `site3`)
  - `status`: health status string (for example, `ok`)
  - `version`: service version string

## Vulnerability Mode

- Each site must support the `VULN_MODE` environment variable.
- `VULN_MODE=1` means the site is running in a vulnerable mode.
- `VULN_MODE=0` means the site is running in a patched mode.

## Logging

- Each site must emit JSONL logs either to stdout or to `logs/<service>.jsonl`.
- Minimum fields for each log record:
  - `ts`
  - `service`
  - `event`
  - `uri`
  - `ip`
  - `user`
  - `meta`

## External Ports

- `site1`: `5001`
- `site2`: `5002`
- `site3`: `5003`
- `metrics`: `8000`
- `dashboard`: `3000` (reserved for future use)

## Compose Service Names

- `site1`
- `site2`
- `site3`
- `metrics`
- `dashboard`
