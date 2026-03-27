import asyncio
import json
import os
import queue
import shlex
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import flet as ft

ROOT = Path(__file__).resolve().parent
RUNNER = ROOT / "run_all.py"

ICONS = getattr(ft, "icons", None) or getattr(ft, "Icons", None)


def I(name: str):
    if ICONS is None:
        return None
    return getattr(ICONS, name, getattr(ICONS, "INFO", None))


def make_button(label: str, icon, on_click):
    btn_cls = getattr(ft, "Button", None)
    if btn_cls is not None:
        for kwargs in (
            {"content": label, "icon": icon, "on_click": on_click},
            {"text": label, "icon": icon, "on_click": on_click},
        ):
            try:
                return btn_cls(**kwargs)
            except TypeError:
                continue
        try:
            return btn_cls(label, icon=icon, on_click=on_click)
        except TypeError:
            pass

    eb_cls = getattr(ft, "ElevatedButton", None)
    if eb_cls is not None:
        try:
            return eb_cls(text=label, icon=icon, on_click=on_click)
        except TypeError:
            return eb_cls(label, icon=icon, on_click=on_click)

    raise RuntimeError("No compatible button control found.")


def resolve_python_executable() -> str:
    win_venv = ROOT / ".venv" / "Scripts" / "python.exe"
    posix_venv = ROOT / ".venv" / "bin" / "python"
    if win_venv.exists():
        return str(win_venv)
    if posix_venv.exists():
        return str(posix_venv)
    return sys.executable


def parse_last_json_line(lines: list[str]) -> dict[str, Any]:
    for raw in reversed(lines):
        line = raw.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload
    return {}


def make_output_field() -> ft.TextField:
    kwargs = {
        "value": "",
        "multiline": True,
        "read_only": True,
        "expand": True,
        "border_color": "#243244",
        "text_style": ft.TextStyle(font_family="Consolas", size=12, color="#E6EAF0"),
        "bgcolor": "#0F172A",
    }
    try:
        return ft.TextField(selectable=True, **kwargs)
    except TypeError:
        return ft.TextField(**kwargs)


def make_red_provider_field() -> ft.Dropdown:
    option_cls = getattr(getattr(ft, "dropdown", None), "Option", None)
    if option_cls is None:
        option_cls = getattr(ft, "Option", None)
    if option_cls is None:
        raise RuntimeError("No compatible dropdown option control found.")

    options = [option_cls("legacy"), option_cls("pentagi")]
    return ft.Dropdown(
        label="Red provider",
        value="legacy",
        options=options,
        width=180,
    )


def make_blue_provider_field() -> ft.Dropdown:
    option_cls = getattr(getattr(ft, "dropdown", None), "Option", None)
    if option_cls is None:
        option_cls = getattr(ft, "Option", None)
    if option_cls is None:
        raise RuntimeError("No compatible dropdown option control found.")

    options = [option_cls("ollama"), option_cls("stub"), option_cls("openai")]
    default_value = os.getenv("BLUE_AI_PROVIDER", "ollama").strip().lower() or "ollama"
    if default_value not in {"stub", "openai", "ollama"}:
        default_value = "ollama"
    return ft.Dropdown(
        label="Blue AI provider",
        value=default_value,
        options=options,
        width=180,
    )


def scroll_to_end_safe(control: Any):
    scroll_to_end = getattr(control, "scroll_to_end", None)
    if callable(scroll_to_end):
        try:
            scroll_to_end()
            return
        except Exception:
            pass

    scroll_to = getattr(control, "scroll_to", None)
    if callable(scroll_to):
        try:
            scroll_to(offset=-1, duration=0)
        except Exception:
            pass


async def _copy_to_clipboard(page: ft.Page, text: str, label: str):
    message = f"{label} copied"
    if not text or not text.strip():
        message = f"{label}: nothing to copy"
    else:
        await ft.Clipboard().set(text)

    snack = ft.SnackBar(content=ft.Text(message))
    show_dialog = getattr(page, "show_dialog", None)
    if callable(show_dialog):
        show_dialog(snack)
    else:
        show_snack_bar = getattr(page, "show_snack_bar", None)
        if callable(show_snack_bar):
            show_snack_bar(snack)
        else:
            page.snack_bar = snack
            page.snack_bar.open = True
    page.update()


def format_action(event: dict[str, Any]) -> str:
    phase = str(event.get("phase") or event.get("event") or "EVENT")
    state = event.get("state")
    head = f"{phase}:{state}" if state else phase

    message = str(event.get("msg") or "")
    parts = [head]
    if message:
        parts.append(message)

    for key in ("site", "outcome", "status", "latency_ms", "error", "path"):
        value = event.get(key)
        if value not in (None, "", []):
            parts.append(f"{key}={value}")

    return " | ".join(parts)


def stream_events_file(
    events_path: Path,
    stop_event: threading.Event,
    out_actions: queue.Queue[dict[str, Any]],
) -> None:
    offset = 0
    while True:
        if stop_event.is_set() and not events_path.exists():
            break

        if events_path.exists():
            with events_path.open("r", encoding="utf-8") as handle:
                handle.seek(offset)
                for raw in handle:
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        payload = json.loads(line)
                    except json.JSONDecodeError:
                        payload = {"phase": "EVENT_PARSE_ERROR", "msg": line}
                    if isinstance(payload, dict):
                        out_actions.put(payload)
                offset = handle.tell()

        if stop_event.is_set():
            break
        time.sleep(0.2)


def stream_stdout(
    process: subprocess.Popen,
    all_lines: list[str],
    out_console: queue.Queue[str],
) -> None:
    if process.stdout is None:
        return

    for raw in iter(process.stdout.readline, ""):
        line = raw.rstrip("\r\n")
        all_lines.append(line)
        out_console.put(line)
    process.stdout.close()


def run_pipeline_subprocess(
    cmd: list[str],
    env: dict[str, str],
    events_path: Path,
    out_console: queue.Queue[str],
    out_actions: queue.Queue[dict[str, Any]],
    out_done: queue.Queue[dict[str, Any]],
) -> None:
    lines: list[str] = []
    stop_event = threading.Event()

    try:
        process = subprocess.Popen(
            cmd,
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except Exception as exc:
        out_done.put(
            {
                "returncode": 1,
                "summary": {},
                "error": str(exc),
                "run_id": None,
                "events_path": str(events_path),
            }
        )
        return

    stdout_thread = threading.Thread(target=stream_stdout, args=(process, lines, out_console), daemon=True)
    events_thread = threading.Thread(
        target=stream_events_file,
        args=(events_path, stop_event, out_actions),
        daemon=True,
    )
    stdout_thread.start()
    events_thread.start()

    returncode = process.wait()
    stdout_thread.join(timeout=2)
    stop_event.set()
    events_thread.join(timeout=2)

    summary = parse_last_json_line(lines)
    out_done.put(
        {
            "returncode": returncode,
            "summary": summary,
            "error": "",
            "run_id": summary.get("run_id"),
            "events_path": str(events_path),
        }
    )


def main(page: ft.Page):
    page.title = "Red vs Blue Control Center"
    page.theme_mode = ft.ThemeMode.DARK
    page.window_width = 1100
    page.window_height = 780
    page.bgcolor = "#0B0F14"

    python_executable = resolve_python_executable()
    running = {"flag": False}
    state = {"report_path": None, "run_dir": None, "run_id": None}

    console_queue: queue.Queue[str] = queue.Queue()
    actions_queue: queue.Queue[dict[str, Any]] = queue.Queue()
    done_queue: queue.Queue[dict[str, Any]] = queue.Queue()

    run_id_input = ft.TextField(label="RUN_ID (optional)", value="", width=280)
    host_input = ft.TextField(label="Host", value="127.0.0.1", width=180)
    port_input = ft.TextField(
        label="Base port (legacy)",
        value="",
        hint_text="Compose uses host ports 5001/5002/5003",
        width=260,
    )
    red_provider_input = make_red_provider_field()
    blue_provider_input = make_blue_provider_field()
    blue_model_input = ft.TextField(
        label="Blue AI model (optional)",
        value="",
        hint_text="Blank = provider defaults (ollama: qwen2.5-coder:7b)",
        width=230,
    )
    health_timeout_input = ft.TextField(label="Health timeout (sec)", value="15", width=190)
    pytest_args_input = ft.TextField(label="Pytest args (optional)", value="-q", expand=True)
    no_build_input = ft.Checkbox(label="Skip Docker rebuild (--no-build)", value=False)

    status = ft.Text(value="READY", color="#81C784", size=14)
    result_info = ft.Text(value="", color="#E6EAF0", size=13)

    buffers = {"console_text": "", "actions_text": ""}
    console_view = make_output_field()
    actions_view = make_output_field()

    open_report_button = make_button("Open report", I("DESCRIPTION"), lambda e: open_report())
    open_folder_button = make_button("Open run folder", I("FOLDER_OPEN"), lambda e: open_run_folder())
    open_report_button.disabled = True
    open_folder_button.disabled = True

    async def on_copy_actions(_e):
        await _copy_to_clipboard(page, buffers["actions_text"], "Actions")

    async def on_copy_console(_e):
        await _copy_to_clipboard(page, buffers["console_text"], "Console")

    copy_actions_button = make_button("Copy actions", I("CONTENT_COPY"), on_copy_actions)
    copy_console_button = make_button("Copy console", I("CONTENT_COPY"), on_copy_console)

    def append_console(line: str):
        if buffers["console_text"]:
            buffers["console_text"] += "\n"
        buffers["console_text"] += line
        console_view.value = buffers["console_text"]
        scroll_to_end_safe(console_view)

    def append_action(payload: dict[str, Any]):
        text = format_action(payload)
        if buffers["actions_text"]:
            buffers["actions_text"] += "\n"
        buffers["actions_text"] += text
        actions_view.value = buffers["actions_text"]
        scroll_to_end_safe(actions_view)

    def set_status(text: str, color: str):
        status.value = text
        status.color = color

    def open_report():
        report_path = state.get("report_path")
        if not report_path:
            return
        target = Path(str(report_path))
        if target.exists() and hasattr(os, "startfile"):
            os.startfile(str(target))

    def open_run_folder():
        run_dir = state.get("run_dir")
        if not run_dir:
            return
        target = Path(str(run_dir))
        if target.exists() and hasattr(os, "startfile"):
            os.startfile(str(target))

    async def ui_poller():
        while True:
            changed = False

            while True:
                try:
                    line = console_queue.get_nowait()
                except queue.Empty:
                    break
                append_console(line)
                changed = True

            while True:
                try:
                    action = actions_queue.get_nowait()
                except queue.Empty:
                    break
                append_action(action)
                changed = True

            while True:
                try:
                    done_payload = done_queue.get_nowait()
                except queue.Empty:
                    break

                running["flag"] = False
                run_button.disabled = False

                summary = done_payload.get("summary") or {}
                returncode = int(done_payload.get("returncode", 1))
                run_id = summary.get("run_id") or state.get("run_id")
                report_path = summary.get("report_path")
                run_dir = ROOT / "logs" / f"run_{run_id}" if run_id else None

                state["run_id"] = run_id
                state["report_path"] = report_path
                state["run_dir"] = str(run_dir) if run_dir else None

                if returncode == 0:
                    set_status("PASS", "#81C784")
                else:
                    set_status("FAIL", "#E57373")

                if report_path:
                    result_info.value = f"run_id={run_id} | report={report_path}"
                else:
                    result_info.value = f"run_id={run_id} | run failed"

                open_report_button.disabled = not (report_path and Path(str(report_path)).exists())
                open_folder_button.disabled = not (run_dir and run_dir.exists())
                changed = True

            if changed:
                page.update()
            await asyncio.sleep(0.15)

    def launch(coro):
        async def _runner():
            try:
                await coro
            except Exception as exc:
                append_console(f"[ERROR] {exc}")
                set_status("FAIL", "#E57373")
                running["flag"] = False
                run_button.disabled = False
                page.update()

        asyncio.create_task(_runner())

    async def do_run_all(_e=None):
        if running["flag"]:
            append_console("RUN ALL ignored: pipeline is already running.")
            page.update()
            return

        if not RUNNER.exists():
            raise RuntimeError(f"Missing headless runner: {RUNNER}")

        raw_run_id = run_id_input.value.strip()
        run_id = raw_run_id or datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        run_id_source = "manual" if raw_run_id else "auto"
        host = host_input.value.strip() or "127.0.0.1"

        port_raw = port_input.value.strip()
        legacy_port: int | None = None
        if port_raw and port_raw != "0":
            try:
                parsed_port = int(port_raw)
            except ValueError as exc:
                raise RuntimeError("Legacy port must be an integer.") from exc
            if parsed_port <= 0:
                raise RuntimeError("Legacy port must be > 0.")
            legacy_port = parsed_port

        try:
            health_timeout = int(health_timeout_input.value.strip())
        except ValueError as exc:
            raise RuntimeError("Health timeout must be an integer.") from exc

        pytest_args = pytest_args_input.value.strip()
        red_provider = (red_provider_input.value or "legacy").strip().lower()
        if red_provider not in {"legacy", "pentagi"}:
            red_provider = "legacy"
        blue_provider = (blue_provider_input.value or "ollama").strip().lower()
        if blue_provider not in {"stub", "openai", "ollama"}:
            blue_provider = "ollama"
        blue_model = blue_model_input.value.strip()
        events_path = ROOT / "logs" / f"run_{run_id}" / "events.jsonl"

        cmd = [
            python_executable,
            "-u",
            str(RUNNER),
            "--run-id",
            run_id,
            "--host",
            host,
            "--health-timeout",
            str(health_timeout),
        ]
        if no_build_input.value:
            cmd.append("--no-build")
        if legacy_port is not None:
            cmd.extend(["--port", str(legacy_port)])
        if pytest_args:
            cmd.extend(["--pytest-args", *shlex.split(pytest_args)])

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["RED_PROVIDER"] = red_provider
        env["BLUE_AI_PROVIDER"] = blue_provider
        if blue_model:
            env["BLUE_AI_MODEL"] = blue_model
        else:
            env.pop("BLUE_AI_MODEL", None)

        running["flag"] = True
        run_button.disabled = True
        open_report_button.disabled = True
        open_folder_button.disabled = True
        buffers["console_text"] = ""
        buffers["actions_text"] = ""
        console_view.value = ""
        actions_view.value = ""
        state["report_path"] = None
        state["run_id"] = run_id
        state["run_dir"] = str(ROOT / "logs" / f"run_{run_id}")
        result_info.value = ""
        set_status("RUNNING", "#FFD54F")
        append_console(f"[RUN] {' '.join(cmd)}")
        append_console(f"[RUN] run_id_source={run_id_source} run_id={run_id}")
        append_console(f"[RUN] red_provider={red_provider}")
        append_console(f"[RUN] blue_provider={blue_provider}")
        if blue_model:
            append_console(f"[RUN] blue_model={blue_model}")
        append_console(f"[RUN] no_build={bool(no_build_input.value)}")
        append_console(f"[RUN] events tail: {events_path}")
        page.update()

        worker = threading.Thread(
            target=run_pipeline_subprocess,
            args=(cmd, env, events_path, console_queue, actions_queue, done_queue),
            daemon=True,
        )
        worker.start()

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
        [run_id_input, host_input, red_provider_input, blue_provider_input, port_input, health_timeout_input],
        wrap=True,
        spacing=10,
    )

    advanced_controls = ft.Row(
        [blue_model_input, no_build_input],
        wrap=True,
        spacing=16,
        vertical_alignment=ft.CrossAxisAlignment.CENTER,
    )

    run_button = make_button("RUN ALL", I("ROCKET_LAUNCH"), lambda e: launch(do_run_all(e)))

    action_buttons = ft.Row([run_button, open_report_button, open_folder_button], spacing=10, wrap=True)
    actions_header = ft.Row(
        [
            ft.Text("Actions", size=14, weight=ft.FontWeight.W_600, color="#64B5F6"),
            ft.Container(expand=True),
            copy_actions_button,
        ],
        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
    )
    console_header = ft.Row(
        [
            ft.Text("Console", size=14, weight=ft.FontWeight.W_600, color="#64B5F6"),
            ft.Container(expand=True),
            copy_console_button,
        ],
        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
    )

    page.add(
        ft.Column(
            [
                header,
                controls,
                advanced_controls,
                pytest_args_input,
                action_buttons,
                result_info,
                actions_header,
                ft.Container(content=actions_view, height=200, padding=8, border_radius=12, bgcolor="#0F172A"),
                console_header,
                ft.Container(content=console_view, expand=True, padding=8, border_radius=12, bgcolor="#0F172A"),
            ],
            expand=True,
            spacing=12,
        )
    )

    append_console("Ready. RUN ALL uses run_all.py in unbuffered streaming mode.")
    append_console("Local AI default is Ollama; leave model blank to use qwen2.5-coder:7b.")
    append_console("Tip: use 'Skip Docker rebuild' for fast repeat demos when images are already built.")
    asyncio.create_task(ui_poller())


if hasattr(ft, "run"):
    ft.run(main)
else:
    ft.app(main)
