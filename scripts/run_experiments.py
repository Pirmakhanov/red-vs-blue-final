import argparse
import csv
import json
import os
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from typing import TextIO

import requests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from blue_agent.episode_runner import run_blue_episode
from red_agent.episode_runner import run_red_episode

DB_INIT_SCRIPT = ROOT / "app" / "db_init.py"
SERVER_SCRIPT = ROOT / "app" / "main.py"
REPORTS_DIR = ROOT / "reports"
LOGS_DIR = ROOT / "logs"
SERVICES_CONFIG_PATH = ROOT / "configs" / "services.json"
CSV_FIELDNAMES = [
    "episode_id",
    "attack_type",
    "service",
    "run_id",
    "attack_start_ts",
    "detect_ts",
    "deploy_ts",
    "ttd_seconds",
    "ttf_seconds",
    "status",
    "fail_reason",
    "commit_hash",
]
MODE_CONFIG = {
    "vulnerable": {
        "enforce_owner_check": "0",
        "expected_http_status": 200,
        "expected_blue_status": "detected_fix_missing",
        "output_path": REPORTS_DIR / "metrics_vulnerable.csv",
    },
    "patched": {
        "enforce_owner_check": "1",
        "expected_http_status": 403,
        "expected_blue_status": "detected_and_deployed",
        "output_path": REPORTS_DIR / "metrics_patched.csv",
    },
}
SITE_ORDER = ("site1", "site2", "site3")


def choose_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_http_ok(url: str, timeout_sec: int, proc: subprocess.Popen | None = None) -> None:
    started = time.perf_counter()
    last_error = ""
    while time.perf_counter() - started < timeout_sec:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"Process exited before {url} became ready")
        try:
            response = requests.get(url, timeout=1)
            if response.status_code == 200:
                return
            last_error = f"unexpected status {response.status_code}"
        except requests.RequestException as exc:
            last_error = str(exc)
        time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for {url}: {last_error}")


def stop_process(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def truncate_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")


def resolve_commit_hash() -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Unable to resolve git HEAD: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def build_paths(run_dir: Path) -> dict[str, Path]:
    return {
        "db_path": run_dir / "users.db",
        "server_log": run_dir / "server.jsonl",
        "blue_log": run_dir / "blue.jsonl",
        "events_file": run_dir / "events.jsonl",
        "app_stdout": run_dir / "app_stdout.log",
        "metrics_stdout": run_dir / "metrics_stdout.log",
    }


def start_services(
    run_dir: Path,
    app_port: int,
    metrics_port: int,
    enforce_owner_check: str,
) -> tuple[subprocess.Popen, subprocess.Popen, dict[str, Path], TextIO, TextIO]:
    paths = build_paths(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    truncate_file(paths["server_log"])
    truncate_file(paths["blue_log"])
    truncate_file(paths["events_file"])

    base_env = os.environ.copy()
    base_env["PYTHONUNBUFFERED"] = "1"

    init_env = base_env.copy()
    init_env["DB_PATH"] = str(paths["db_path"])
    init_result = subprocess.run(
        [sys.executable, str(DB_INIT_SCRIPT)],
        cwd=str(ROOT),
        env=init_env,
        capture_output=True,
        text=True,
    )
    if init_result.returncode != 0:
        raise RuntimeError(f"DB init failed: {init_result.stderr.strip() or init_result.stdout.strip()}")

    app_env = base_env.copy()
    app_env.update(
        {
            "DB_PATH": str(paths["db_path"]),
            "SERVER_LOG": str(paths["server_log"]),
            "HOST": "127.0.0.1",
            "PORT": str(app_port),
            "SERVICE_NAME": "site1",
            "SERVICE_VERSION": "1.0.0",
            "ENFORCE_ORDER_OWNER_CHECK": enforce_owner_check,
            "VULN_MODE": "1" if enforce_owner_check == "0" else "0",
        }
    )
    app_stdout = paths["app_stdout"].open("w", encoding="utf-8")
    app_proc = subprocess.Popen(
        [sys.executable, str(SERVER_SCRIPT)],
        cwd=str(ROOT),
        env=app_env,
        stdout=app_stdout,
        stderr=subprocess.STDOUT,
        text=True,
    )

    metrics_env = base_env.copy()
    metrics_env["METRICS_EVENTS_FILE"] = str(paths["events_file"])
    metrics_stdout = paths["metrics_stdout"].open("w", encoding="utf-8")
    metrics_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "metrics_service.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(metrics_port),
        ],
        cwd=str(ROOT),
        env=metrics_env,
        stdout=metrics_stdout,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        wait_http_ok(f"http://127.0.0.1:{app_port}/health", timeout_sec=15, proc=app_proc)
        wait_http_ok(f"http://127.0.0.1:{metrics_port}/metrics", timeout_sec=15, proc=metrics_proc)
    except Exception:
        stop_process(app_proc)
        stop_process(metrics_proc)
        app_stdout.close()
        metrics_stdout.close()
        raise

    return app_proc, metrics_proc, paths, app_stdout, metrics_stdout


def fetch_episode_payload(metrics_base_url: str, episode_id: str) -> dict[str, Any]:
    response = requests.get(f"{metrics_base_url.rstrip('/')}/episodes/{episode_id}", timeout=10)
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise RuntimeError(f"Unexpected payload for episode {episode_id}")
    return payload


def write_metrics_csv(rows: list[dict[str, object]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def expected_for_mode(mode: str) -> dict[str, Any]:
    config = MODE_CONFIG.get(mode)
    if config is None:
        raise ValueError(f"Unsupported mode: {mode}")
    return config


def load_services_config() -> dict[str, dict[str, str]]:
    if not SERVICES_CONFIG_PATH.exists():
        raise FileNotFoundError(f"Services config not found: {SERVICES_CONFIG_PATH}")

    payload = json.loads(SERVICES_CONFIG_PATH.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Services config must be a JSON object")

    config: dict[str, dict[str, str]] = {}
    for site_name in SITE_ORDER:
        item = payload.get(site_name)
        if not isinstance(item, dict):
            raise ValueError(f"Missing config object for {site_name}")

        base_url = item.get("base_url")
        attack_type = item.get("attack_type")
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError(f"Invalid base_url for {site_name}")
        if not isinstance(attack_type, str) or not attack_type.strip():
            raise ValueError(f"Invalid attack_type for {site_name}")

        config[site_name] = {
            "base_url": base_url.strip(),
            "attack_type": attack_type.strip(),
        }
    return config


def resolve_sites(site: str) -> list[str]:
    if site == "all":
        return list(SITE_ORDER)
    if site not in SITE_ORDER:
        raise ValueError(f"Unsupported site: {site}")
    return [site]


def build_row(
    *,
    episode_id: str,
    attack_type: str,
    service: str,
    run_id: str,
    status: str,
    fail_reason: str,
    commit_hash: str,
    attack_start_ts: str = "",
    detect_ts: str = "",
    deploy_ts: str = "",
    ttd_seconds: object = "",
    ttf_seconds: object = "",
) -> dict[str, object]:
    return {
        "episode_id": episode_id,
        "attack_type": attack_type,
        "service": service,
        "run_id": run_id,
        "attack_start_ts": attack_start_ts,
        "detect_ts": detect_ts,
        "deploy_ts": deploy_ts,
        "ttd_seconds": ttd_seconds,
        "ttf_seconds": ttf_seconds,
        "status": status,
        "fail_reason": fail_reason,
        "commit_hash": commit_hash,
    }


def build_success_row(
    *,
    mode: str,
    run_id: str,
    commit_hash: str,
    episode_id: str,
    service: str,
    attack_type: str,
    red_result: dict[str, Any],
    blue_result: dict[str, Any],
    payload: dict[str, Any],
) -> dict[str, object]:
    metrics = payload.get("metrics") or {}
    config = expected_for_mode(mode)

    fail_reason = ""
    status = "ok"
    if red_result.get("status_code") != config["expected_http_status"]:
        status = "failed"
        fail_reason = f"unexpected_http_status:{red_result.get('status_code')}"
    elif blue_result.get("status") != config["expected_blue_status"]:
        status = "failed"
        fail_reason = f"unexpected_blue_status:{blue_result.get('status')}"
    elif metrics.get("detect_ts") is None:
        status = "failed"
        fail_reason = "missing_detect_ts"
    elif mode == "patched" and metrics.get("fix_ts") is None:
        status = "failed"
        fail_reason = "missing_deploy_ts"
    elif mode == "vulnerable" and metrics.get("fix_ts") is not None:
        status = "failed"
        fail_reason = "unexpected_deploy_ts"

    return build_row(
        episode_id=episode_id,
        attack_type=attack_type,
        service=service,
        run_id=run_id,
        attack_start_ts=metrics.get("attack_start_ts") or "",
        detect_ts=metrics.get("detect_ts") or "",
        deploy_ts=metrics.get("fix_ts") or "",
        ttd_seconds=metrics.get("ttd_seconds") if metrics.get("ttd_seconds") is not None else "",
        ttf_seconds=metrics.get("ttf_seconds") if metrics.get("ttf_seconds") is not None else "",
        status=status,
        fail_reason=fail_reason,
        commit_hash=commit_hash,
    )


def build_failure_row(
    *,
    run_id: str,
    commit_hash: str,
    episode_id: str,
    service: str,
    attack_type: str,
    reason: str,
) -> dict[str, object]:
    return build_row(
        episode_id=episode_id,
        attack_type=attack_type,
        service=service,
        run_id=run_id,
        status="failed",
        fail_reason=reason,
        commit_hash=commit_hash,
    )


def build_skipped_rows(
    *,
    run_id: str,
    commit_hash: str,
    service: str,
    attack_type: str,
    episodes: int,
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for index in range(1, episodes + 1):
        episode_id = f"ep-{uuid.uuid4().hex[:12]}"
        row = build_row(
            episode_id=episode_id,
            attack_type=attack_type,
            service=service,
            run_id=run_id,
            status="skipped",
            fail_reason="NOT_IMPLEMENTED",
            commit_hash=commit_hash,
        )
        rows.append(row)
        print(
            json.dumps(
                {
                    "mode": run_id.split("_", 1)[0],
                    "site": service,
                    "episode_index": index,
                    "episodes_total": episodes,
                    "episode_id": episode_id,
                    "status": row["status"],
                    "fail_reason": row["fail_reason"],
                },
                ensure_ascii=False,
            )
        )
    return rows


def run_site1_episodes(
    *,
    mode: str,
    episodes: int,
    run_id: str,
    commit_hash: str,
    site_name: str,
    attack_type: str,
    app_port: int | None = None,
    metrics_port: int | None = None,
) -> list[dict[str, object]]:
    config = expected_for_mode(mode)
    resolved_app_port = app_port or choose_free_port()
    resolved_metrics_port = metrics_port or choose_free_port()
    while resolved_metrics_port == resolved_app_port:
        resolved_metrics_port = choose_free_port()

    run_dir = LOGS_DIR / f"experiments_{run_id}_{site_name}"
    app_proc = None
    metrics_proc = None
    app_stdout = None
    metrics_stdout = None
    original_server_log = os.environ.get("SERVER_LOG")
    original_blue_log = os.environ.get("BLUE_LOG")
    rows: list[dict[str, object]] = []

    try:
        app_proc, metrics_proc, paths, app_stdout, metrics_stdout = start_services(
            run_dir=run_dir,
            app_port=resolved_app_port,
            metrics_port=resolved_metrics_port,
            enforce_owner_check=config["enforce_owner_check"],
        )
        os.environ["SERVER_LOG"] = str(paths["server_log"])
        os.environ["BLUE_LOG"] = str(paths["blue_log"])

        app_base_url = f"http://127.0.0.1:{resolved_app_port}"
        metrics_base_url = f"http://127.0.0.1:{resolved_metrics_port}"

        for index in range(1, episodes + 1):
            truncate_file(paths["server_log"])
            truncate_file(paths["blue_log"])
            episode_id = f"ep-{uuid.uuid4().hex[:12]}"

            try:
                red_result = run_red_episode(
                    episode_id=episode_id,
                    site="shop",
                    app_base_url=app_base_url,
                    metrics_base_url=metrics_base_url,
                )
                blue_result = run_blue_episode(
                    episode_id=episode_id,
                    site="shop",
                    log_path=str(paths["server_log"]),
                    app_base_url=app_base_url,
                    metrics_base_url=metrics_base_url,
                )
                payload = fetch_episode_payload(metrics_base_url, episode_id)
                row = build_success_row(
                    mode=mode,
                    run_id=run_id,
                    commit_hash=commit_hash,
                    episode_id=episode_id,
                    service=site_name,
                    attack_type=attack_type,
                    red_result=red_result,
                    blue_result=blue_result,
                    payload=payload,
                )
            except Exception as exc:
                row = build_failure_row(
                    run_id=run_id,
                    commit_hash=commit_hash,
                    episode_id=episode_id,
                    service=site_name,
                    attack_type=attack_type,
                    reason=f"episode_exception:{type(exc).__name__}:{exc}",
                )

            rows.append(row)
            print(
                json.dumps(
                    {
                        "mode": mode,
                        "site": site_name,
                        "episode_index": index,
                        "episodes_total": episodes,
                        "episode_id": episode_id,
                        "status": row["status"],
                        "fail_reason": row["fail_reason"],
                    },
                    ensure_ascii=False,
                )
            )

        return rows
    finally:
        if original_server_log is None:
            os.environ.pop("SERVER_LOG", None)
        else:
            os.environ["SERVER_LOG"] = original_server_log
        if original_blue_log is None:
            os.environ.pop("BLUE_LOG", None)
        else:
            os.environ["BLUE_LOG"] = original_blue_log
        stop_process(app_proc)
        stop_process(metrics_proc)
        if app_stdout is not None:
            app_stdout.close()
        if metrics_stdout is not None:
            metrics_stdout.close()


def run_mode(
    *,
    mode: str,
    episodes: int,
    output_path: Path,
    site: str,
    services_config: dict[str, dict[str, str]],
    app_port: int | None = None,
    metrics_port: int | None = None,
) -> Path:
    if episodes < 1:
        raise ValueError("--episodes must be >= 1")

    selected_sites = resolve_sites(site)
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    run_id = f"{mode}_{timestamp}"
    commit_hash = resolve_commit_hash()
    rows: list[dict[str, object]] = []

    for site_name in selected_sites:
        site_config = services_config[site_name]
        attack_type = site_config["attack_type"]

        if site_name == "site1":
            rows.extend(
                run_site1_episodes(
                    mode=mode,
                    episodes=episodes,
                    run_id=run_id,
                    commit_hash=commit_hash,
                    site_name=site_name,
                    attack_type=attack_type,
                    app_port=app_port,
                    metrics_port=metrics_port,
                )
            )
        else:
            rows.extend(
                build_skipped_rows(
                    run_id=run_id,
                    commit_hash=commit_hash,
                    service=site_name,
                    attack_type=attack_type,
                    episodes=episodes,
                )
            )

    write_metrics_csv(rows, output_path)
    return output_path


def run_selected_modes(
    *,
    mode: str,
    episodes: int,
    site: str,
    app_port: int | None = None,
    metrics_port: int | None = None,
) -> list[Path]:
    services_config = load_services_config()
    if mode == "all":
        modes = ["vulnerable", "patched"]
    else:
        modes = [mode]

    outputs: list[Path] = []
    for current_mode in modes:
        output_path = MODE_CONFIG[current_mode]["output_path"]
        outputs.append(
            run_mode(
                mode=current_mode,
                episodes=episodes,
                output_path=output_path,
                site=site,
                services_config=services_config,
                app_port=app_port,
                metrics_port=metrics_port,
            )
        )
    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(description="Run experiments and save metrics CSVs.")
    parser.add_argument("--episodes", type=int, default=10, help="Number of episodes to run per mode.")
    parser.add_argument(
        "--mode",
        choices=["vulnerable", "patched", "all"],
        default="all",
        help="Run one mode or both modes sequentially.",
    )
    parser.add_argument(
        "--site",
        choices=["site1", "site2", "site3", "all"],
        default="site1",
        help="Run one configured site or all configured sites sequentially.",
    )
    parser.add_argument("--app-port", type=int, default=None, help="Optional fixed app port for site1 runs.")
    parser.add_argument("--metrics-port", type=int, default=None, help="Optional fixed metrics port for site1 runs.")
    args = parser.parse_args()

    outputs = run_selected_modes(
        mode=args.mode,
        episodes=args.episodes,
        site=args.site,
        app_port=args.app_port,
        metrics_port=args.metrics_port,
    )
    print(
        json.dumps(
            {"status": "ok", "outputs": [str(path) for path in outputs]},
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
