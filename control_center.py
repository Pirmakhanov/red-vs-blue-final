import asyncio
import json
import shlex
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import flet as ft

ROOT = Path(__file__).resolve().parent
RUNNER = ROOT / "run_all.py"

ICONS = getattr(ft, "icons", None) or getattr(ft, "Icons", None)


def I(name: str):
    if ICONS is None:
        return None
    return getattr(ICONS, name, getattr(ICONS, "INFO", None))


def make_button(label: str, icon, on_click):
    Btn = getattr(ft, "Button", None)
    if Btn is not None:
        for kwargs in (
            {"content": label, "icon": icon, "on_click": on_click},
            {"text": label, "icon": icon, "on_click": on_click},
        ):
            try:
                return Btn(**kwargs)
            except TypeError:
                continue
        try:
            return Btn(label, icon=icon, on_click=on_click)
        except TypeError:
            pass

    EB = getattr(ft, "ElevatedButton", None)
    if EB is not None:
        try:
            return EB(text=label, icon=icon, on_click=on_click)
        except TypeError:
            return EB(label, icon=icon, on_click=on_click)

    raise RuntimeError("No compatible button control found.")


def parse_last_json_line(raw: str) -> dict:
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload
    return {}


def run_headless_pipeline(run_id: str, host: str, port: int, health_timeout: int, pytest_args: str) -> tuple[int, str, str]:
    cmd = [
        sys.executable,
        str(RUNNER),
        "--host",
        host,
        "--port",
        str(port),
        "--health-timeout",
        str(health_timeout),
    ]
    if run_id:
        cmd.extend(["--run-id", run_id])
    if pytest_args.strip():
        cmd.extend(["--pytest-args", *shlex.split(pytest_args.strip())])

    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout, proc.stderr


def main(page: ft.Page):
    page.title = "Red vs Blue Control Center"
    page.theme_mode = ft.ThemeMode.DARK
    page.window_width = 1000
    page.window_height = 720
    page.bgcolor = "#0B0F14"

    running = {"flag": False}

    run_id_input = ft.TextField(label="RUN_ID (optional)", value="", width=280)
    host_input = ft.TextField(label="Host", value="127.0.0.1", width=180)
    port_input = ft.TextField(label="Port", value="5000", width=140)
    health_timeout_input = ft.TextField(label="Health timeout (sec)", value="15", width=190)
    pytest_args_input = ft.TextField(label="Pytest args (optional)", value="", expand=True)

    status = ft.Text(value="READY", color="#81C784", size=14)

    console = ft.TextField(
        value="",
        multiline=True,
        read_only=True,
        expand=True,
        border_color="#243244",
        text_style=ft.TextStyle(font_family="Consolas", size=13, color="#E6EAF0"),
        bgcolor="#0F172A",
    )

    def log(message: str):
        ts = datetime.now().strftime("%H:%M:%S")
        console.value += f"[{ts}] {message}\n"
        page.update()

    def set_status(text: str, color: str):
        status.value = text
        status.color = color
        page.update()

    def launch(coro):
        async def _runner():
            try:
                await coro
            except Exception as exc:
                log(f"[ERROR] {exc}")
                set_status("FAIL", "#E57373")
            finally:
                running["flag"] = False

        asyncio.create_task(_runner())

    async def do_run_all(_e=None):
        if running["flag"]:
            log("RUN ALL ignored: pipeline is already running.")
            return

        if not RUNNER.exists():
            raise RuntimeError(f"Missing headless runner: {RUNNER}")

        running["flag"] = True
        run_id = run_id_input.value.strip()
        host = host_input.value.strip() or "127.0.0.1"

        try:
            port = int(port_input.value.strip())
        except ValueError as exc:
            raise RuntimeError("Port must be an integer.") from exc

        try:
            health_timeout = int(health_timeout_input.value.strip())
        except ValueError as exc:
            raise RuntimeError("Health timeout must be an integer.") from exc

        pytest_args = pytest_args_input.value
        set_status("RUNNING", "#FFD54F")
        log("Starting headless pipeline via run_all.py")

        returncode, stdout, stderr = await asyncio.to_thread(
            run_headless_pipeline,
            run_id,
            host,
            port,
            health_timeout,
            pytest_args,
        )

        if stdout.strip():
            for line in stdout.splitlines()[-40:]:
                log(line)
        if stderr.strip():
            for line in stderr.splitlines()[-40:]:
                log(f"[stderr] {line}")

        summary = parse_last_json_line(stdout)
        if summary.get("run_id"):
            run_id_input.value = summary["run_id"]

        if returncode == 0:
            set_status("OK", "#81C784")
            log(f"Pipeline succeeded. Report: {summary.get('report_path')}")
            return

        set_status("FAIL", "#E57373")
        log(f"Pipeline failed (exit_code={returncode}). Report: {summary.get('report_path')}")

    header = ft.Row(
        [
            ft.Icon(I("SECURITY"), color="#4DD0E1"),
            ft.Text("Red vs Blue Control Center", size=22, weight=ft.FontWeight.BOLD, color="#E6EAF0"),
            ft.Container(expand=True),
            status,
        ],
        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
    )

    controls = ft.Row(
        [
            run_id_input,
            host_input,
            port_input,
            health_timeout_input,
        ],
        wrap=True,
        spacing=10,
    )

    run_button = make_button("RUN ALL", I("ROCKET_LAUNCH"), lambda e: launch(do_run_all(e)))

    page.add(
        ft.Column(
            [
                header,
                controls,
                pytest_args_input,
                run_button,
                ft.Text("Console", size=14, weight=ft.FontWeight.W_600, color="#64B5F6"),
                ft.Container(content=console, expand=True, padding=8, border_radius=12, bgcolor="#0F172A"),
            ],
            expand=True,
            spacing=12,
        )
    )

    log("Ready. GUI now delegates execution to run_all.py")


if hasattr(ft, "run"):
    ft.run(main)
else:
    ft.app(main)
