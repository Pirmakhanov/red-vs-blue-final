import asyncio
import json
import os
import queue
import shlex
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
RUNNER = ROOT / "run_all.py"

try:
    import flet as ft
except ModuleNotFoundError as exc:
    if exc.name != "flet":
        raise

    venv_candidates = [
        ROOT / ".venv" / "Scripts" / "python.exe",
        ROOT / ".venv" / "bin" / "python",
    ]
    current_python = Path(sys.executable).resolve()
    for candidate in venv_candidates:
        if candidate.exists() and candidate.resolve() != current_python:
            os.execv(str(candidate), [str(candidate), str(Path(__file__).resolve()), *sys.argv[1:]])
    raise

ICONS = getattr(ft, "icons", None) or getattr(ft, "Icons", None)


def I(name: str):
    if ICONS is None:
        return None
    return getattr(ICONS, name, getattr(ICONS, "INFO", None))


def padding_symmetric(*, horizontal: int, vertical: int):
    padding_cls = getattr(ft, "Padding", None)
    if padding_cls is not None and hasattr(padding_cls, "symmetric"):
        return padding_cls.symmetric(horizontal=horizontal, vertical=vertical)
    return ft.padding.symmetric(horizontal=horizontal, vertical=vertical)


def padding_only(**kwargs):
    padding_cls = getattr(ft, "Padding", None)
    if padding_cls is not None and hasattr(padding_cls, "only"):
        return padding_cls.only(**kwargs)
    return ft.padding.only(**kwargs)


def border_all(width: int, color: str):
    border_cls = getattr(ft, "Border", None)
    if border_cls is not None and hasattr(border_cls, "all"):
        return border_cls.all(width, color)
    return ft.border.all(width, color)


def center_alignment():
    alignment_cls = getattr(ft, "Alignment", None) or getattr(getattr(ft, "alignment", None), "Alignment", None)
    if alignment_cls is not None:
        try:
            return alignment_cls(0, 0)
        except Exception:
            pass
    return None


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


def pick_available_port(host: str, requested_port: int, *, max_attempts: int = 25) -> int:
    candidates = [requested_port + offset for offset in range(max_attempts) if requested_port + offset > 0]
    if requested_port <= 0:
        candidates = [0]

    for candidate in candidates:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, candidate))
            except OSError:
                continue
            chosen_port = sock.getsockname()[1]
            return chosen_port
    return requested_port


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


def make_output_field(
    *,
    font_family: str | None = "Consolas",
    size: int = 12,
    bgcolor: str = "#0F172A",
    border_color: str = "#243244",
) -> ft.TextField:
    text_style_kwargs: dict[str, Any] = {"size": size, "color": "#E6EAF0"}
    if font_family:
        text_style_kwargs["font_family"] = font_family

    kwargs = {
        "value": "",
        "multiline": True,
        "read_only": True,
        "expand": True,
        "border_color": border_color,
        "text_style": ft.TextStyle(**text_style_kwargs),
        "bgcolor": bgcolor,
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


def make_blue_profile_field() -> ft.Dropdown:
    option_cls = getattr(getattr(ft, "dropdown", None), "Option", None)
    if option_cls is None:
        option_cls = getattr(ft, "Option", None)
    if option_cls is None:
        raise RuntimeError("No compatible dropdown option control found.")

    options = [option_cls("balanced"), option_cls("fast-demo")]
    default_value = os.getenv("BLUE_AI_PROFILE", "balanced").strip().lower() or "balanced"
    if default_value not in {"balanced", "fast-demo"}:
        default_value = "balanced"
    return ft.Dropdown(
        label="Blue AI speed",
        value=default_value,
        options=options,
        width=170,
    )


PHASE_LABELS = {
    "RUN_START": "Initializing run",
    "DOCKER_PRECHECK": "Docker precheck",
    "COMPOSE_DOWN": "Compose cleanup",
    "COMPOSE_UP": "Compose startup",
    "HEALTH_CHECK": "Health check",
    "RED": "Red attack",
    "BLUE_CONFIG": "Blue log setup",
    "BLUE_ENV": "Blue environment setup",
    "BLUE_DETECT": "Blue detect",
    "BLUE_PATCH": "Blue patch analysis",
    "BLUE_VERIFY": "Blue verify",
    "BLUE_BLOCK": "Blue block decision",
    "TESTS": "Pytest validation",
    "REPORT": "Writing report",
    "RUN_END": "Completed",
}


def parse_event_ts(payload: dict[str, Any]) -> datetime | None:
    raw = payload.get("ts")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return datetime.fromisoformat(raw)
    except Exception:
        return None


def format_elapsed(total_seconds: float) -> str:
    seconds = max(0, int(total_seconds))
    minutes, secs = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours > 0:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def describe_event(payload: dict[str, Any]) -> str:
    phase = str(payload.get("phase") or payload.get("event") or "EVENT")
    label = PHASE_LABELS.get(phase, phase.replace("_", " ").title())

    if phase == "HEALTH_CHECK":
        site = str(payload.get("site") or "").strip()
        if site:
            return f"{label}: {site}"

    if phase == "RED":
        scenario_id = str(payload.get("scenario_id") or "").strip()
        if scenario_id:
            return f"{label}: {scenario_id}"

    return label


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


def make_status_badge(label: str, bgcolor: str, *, text_color: str = "#E6EAF0") -> tuple[ft.Container, ft.Text]:
    text = ft.Text(label, color=text_color, size=12, weight=ft.FontWeight.W_600)
    badge = ft.Container(
        content=text,
        bgcolor=bgcolor,
        border_radius=999,
        padding=padding_symmetric(horizontal=10, vertical=6),
    )
    return badge, text


def set_badge(badge: ft.Container, text_control: ft.Text, label: str, bgcolor: str, *, text_color: str = "#E6EAF0"):
    text_control.value = label
    text_control.color = text_color
    badge.bgcolor = bgcolor


def build_top_controls(
    header: ft.Control,
    config_rows: list[ft.Control],
    buttons_row: ft.Control,
    result_info: ft.Control,
    progress_row: ft.Control,
) -> ft.Container:
    return ft.Container(
        content=ft.Column(
            [
                header,
                *config_rows,
                buttons_row,
                result_info,
                progress_row,
            ],
            spacing=12,
        ),
        padding=16,
        border_radius=18,
        bgcolor="#101826",
        border=border_all(1, "#223248"),
    )


def build_activity_panel(
    *,
    title: str,
    subtitle: str,
    icon_name: str,
    accent_color: str,
    status_badge: ft.Container,
    step_text: ft.Text,
    detail_text: ft.Text,
    feed_view: ft.TextField,
) -> ft.Container:
    return ft.Container(
        expand=True,
        padding=16,
        border_radius=18,
        bgcolor="#101826",
        border=border_all(1, "#223248"),
        content=ft.Column(
            [
                ft.Row(
                    [
                        ft.Container(
                            content=ft.Icon(I(icon_name), color=accent_color),
                            width=40,
                            height=40,
                            border_radius=12,
                            bgcolor="#0F172A",
                            alignment=center_alignment(),
                        ),
                        ft.Column(
                            [
                                ft.Text(title, size=18, weight=ft.FontWeight.BOLD, color="#E6EAF0"),
                                ft.Text(subtitle, size=12, color="#9FB3C8"),
                            ],
                            spacing=2,
                            expand=True,
                        ),
                        status_badge,
                    ],
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                step_text,
                detail_text,
                ft.Text("Timeline", size=12, weight=ft.FontWeight.W_600, color=accent_color),
                ft.Container(
                    content=feed_view,
                    expand=True,
                    height=300,
                    padding=8,
                    border_radius=14,
                    bgcolor="#0B1220",
                    border=border_all(1, "#1E2A3A"),
                ),
            ],
            spacing=12,
            expand=True,
        ),
    )


def build_summary_panel(
    *,
    summary_view: ft.TextField,
    summary_meta_text: ft.Text,
    copy_summary_button: ft.Control,
) -> ft.Container:
    return ft.Container(
        padding=16,
        border_radius=18,
        bgcolor="#101826",
        border=border_all(1, "#223248"),
        content=ft.Column(
            [
                ft.Row(
                    [
                        ft.Column(
                            [
                                ft.Text("Incident Summary", size=18, weight=ft.FontWeight.BOLD, color="#E6EAF0"),
                                ft.Text(
                                    "Human-readable narrative of what Red attempted and how Blue responded.",
                                    size=12,
                                    color="#9FB3C8",
                                ),
                            ],
                            spacing=2,
                            expand=True,
                        ),
                        copy_summary_button,
                    ],
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                ft.Container(
                    content=summary_view,
                    height=210,
                    padding=8,
                    border_radius=14,
                    bgcolor="#0B1220",
                    border=border_all(1, "#1E2A3A"),
                ),
                summary_meta_text,
            ],
            spacing=12,
        ),
    )


def build_debug_section(
    *,
    toggle_button: ft.Control,
    raw_actions_view: ft.TextField,
    raw_console_view: ft.TextField,
    copy_actions_button: ft.Control,
    copy_console_button: ft.Control,
    debug_body: ft.Container,
) -> ft.Container:
    raw_actions_card = ft.Container(
        expand=True,
        padding=12,
        border_radius=16,
        bgcolor="#0F172A",
        border=border_all(1, "#1E2A3A"),
        content=ft.Column(
            [
                ft.Row(
                    [
                        ft.Text("Raw Actions", size=13, weight=ft.FontWeight.W_600, color="#64B5F6"),
                        ft.Container(expand=True),
                        copy_actions_button,
                    ],
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                ),
                ft.Container(content=raw_actions_view, expand=True, height=220),
            ],
            spacing=10,
            expand=True,
        ),
    )

    raw_console_card = ft.Container(
        expand=True,
        padding=12,
        border_radius=16,
        bgcolor="#0F172A",
        border=border_all(1, "#1E2A3A"),
        content=ft.Column(
            [
                ft.Row(
                    [
                        ft.Text("Raw Console", size=13, weight=ft.FontWeight.W_600, color="#64B5F6"),
                        ft.Container(expand=True),
                        copy_console_button,
                    ],
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                ),
                ft.Container(content=raw_console_view, expand=True, height=220),
            ],
            spacing=10,
            expand=True,
        ),
    )

    debug_body.content = ft.Row(
        [
            raw_actions_card,
            raw_console_card,
        ],
        wrap=True,
        spacing=12,
    )

    return ft.Container(
        padding=16,
        border_radius=18,
        bgcolor="#101826",
        border=border_all(1, "#223248"),
        content=ft.Column(
            [
                ft.Row(
                    [
                        ft.Column(
                            [
                                ft.Text("Debug Logs", size=18, weight=ft.FontWeight.BOLD, color="#E6EAF0"),
                                ft.Text(
                                    "Raw event stream and console output for technical diagnosis.",
                                    size=12,
                                    color="#9FB3C8",
                                ),
                            ],
                            spacing=2,
                            expand=True,
                        ),
                        toggle_button,
                    ],
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                debug_body,
            ],
            spacing=12,
        ),
    )


def load_json_if_exists(path: str | Path | None) -> dict[str, Any]:
    if not path:
        return {}
    target = Path(path)
    if not target.exists():
        return {}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def abbreviate_path(value: str | None) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) <= 96:
        return text
    return f"...{text[-93:]}"


def scenario_label(scenario_id: str | None) -> str:
    raw = str(scenario_id or "").strip().upper()
    mapping = {
        "SQLI_LOGIN_BYPASS": "SQLi login bypass attempt",
        "IDOR_PROFILE_CROSS_USER": "IDOR profile access attempt",
        "BUSINESS_LOGIC_ABUSE": "Business logic abuse attempt",
    }
    if raw in mapping:
        return mapping[raw]
    if not raw:
        return "Attack activity"
    return raw.replace("_", " ").title()


def normalize_event(payload: dict[str, Any]) -> dict[str, Any]:
    phase = str(payload.get("phase") or payload.get("event") or "EVENT").strip().upper() or "EVENT"
    state = str(payload.get("state") or "").strip().lower()
    msg = str(payload.get("msg") or payload.get("message") or "").strip()
    outcome = str(payload.get("outcome") or "").strip()
    scenario_id = str(payload.get("scenario_id") or "").strip()
    site = str(payload.get("site") or "").strip()
    path = str(payload.get("path") or "").strip()
    error = str(payload.get("error") or "").strip()
    ts = parse_event_ts(payload)
    return {
        "phase": phase,
        "state": state,
        "msg": msg,
        "outcome": outcome,
        "scenario_id": scenario_id,
        "site": site,
        "path": path,
        "error": error,
        "status": payload.get("status"),
        "status_code": payload.get("status_code"),
        "latency_ms": payload.get("latency_ms"),
        "ts": ts,
        "raw": payload,
    }


def classify_event(event: dict[str, Any]) -> str:
    phase = str(event.get("phase") or "").upper()
    msg = str(event.get("msg") or "").upper()
    scenario = str(event.get("scenario_id") or "").upper()
    red_hints = ("RED", "ATTACK", "SCENARIO", "REPLAY", "EXPLOIT", "SQLI", "IDOR", "BUSINESS")
    blue_hints = ("BLUE", "DETECT", "BLOCK", "DEFEND", "HEAL", "PATCH", "VERIFY")

    if phase.startswith(red_hints) or scenario or any(token in msg for token in red_hints):
        return "red"
    if phase.startswith(blue_hints) or any(token in msg for token in blue_hints):
        return "blue"
    return "system"


def render_red_event(event: dict[str, Any]) -> str:
    phase = event["phase"]
    state = event["state"]
    outcome = event["outcome"]
    scenario = scenario_label(event.get("scenario_id"))

    if phase == "RED" and state == "start":
        return f"{scenario} started."
    if phase == "RED" and state == "end":
        if outcome:
            outcome_text = outcome.replace("_", " ").lower()
            return f"{scenario} finished with outcome: {outcome_text}."
        return f"{scenario} finished."
    return describe_event(event["raw"])


def render_blue_event(event: dict[str, Any]) -> str:
    phase = event["phase"]
    state = event["state"]
    outcome = event["outcome"]

    if phase == "BLUE_CONFIG":
        sources = event["raw"].get("log_sources") or []
        if sources:
            return f"Blue connected {len(sources)} log source(s) for analysis."
        return "Blue initialized log sources."
    if phase == "BLUE_ENV":
        return "Blue environment prepared."
    if phase == "BLUE_DETECT" and state == "start":
        return "Detection phase started."
    if phase == "BLUE_DETECT" and state == "end":
        return "Blue finished detection and produced findings." if outcome == "ok" else "Blue detection finished."
    if phase == "BLUE_BLOCK" and state == "end":
        return "Blue evaluated defensive block actions."
    if phase == "BLUE_PATCH" and state == "start":
        return "Blue started remediation analysis."
    if phase == "BLUE_PATCH" and state == "end":
        if outcome == "noop":
            return "No patch was required for this run."
        return f"Patch analysis finished with outcome: {outcome or 'unknown'}."
    if phase == "BLUE_VERIFY" and state == "start":
        return "Verification stage started."
    if phase == "BLUE_VERIFY" and state == "end":
        if outcome == "not_required":
            return "Verification was not required because no patch was applied."
        return f"Verification finished with outcome: {outcome or 'unknown'}."
    return describe_event(event["raw"])


def render_system_event(event: dict[str, Any]) -> str:
    phase = event["phase"]
    state = event["state"]
    outcome = event["outcome"]

    if phase == "RUN_START":
        return "Run started."
    if phase == "COMPOSE_UP" and state == "start":
        return "Docker services are starting."
    if phase == "COMPOSE_UP" and state == "end":
        return "Docker services are ready." if outcome == "ok" else f"Compose startup failed: {event.get('error') or outcome or 'unknown error'}."
    if phase == "HEALTH_CHECK" and state == "end":
        site = event.get("site") or "service"
        if event["raw"].get("ok"):
            return f"{site} passed health check."
        return f"{site} health check failed."
    if phase == "TESTS" and state == "end":
        return "Pytest validation passed." if outcome == "pass" else "Pytest validation failed."
    if phase == "REPORT":
        return "Final report written."
    if phase == "RUN_END":
        return f"Run finished with status: {event['raw'].get('status') or outcome or 'unknown'}."
    return describe_event(event["raw"])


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
    page.window_width = 1380
    page.window_height = 980
    page.bgcolor = "#0B0F14"
    try:
        page.padding = 16
    except Exception:
        pass

    python_executable = resolve_python_executable()
    running = {"flag": False}
    state = {
        "report_path": None,
        "run_dir": None,
        "run_id": None,
        "run_started_at": None,
        "active_phases": {},
        "last_step_label": "Idle",
        "elapsed_label": "00:00",
        "diagnostics_path": None,
    }
    dashboard_state = {
        "red": {
            "status": "IDLE",
            "active_count": 0,
            "step": "Waiting for Red activity",
            "detail": "No attack activity yet.",
            "scenarios": [],
            "outcomes": {},
            "started": False,
        },
        "blue": {
            "status": "IDLE",
            "active_phases": {},
            "step": "Waiting for Blue response",
            "log_sources": [],
            "block_text": "No defensive action applied yet.",
            "patch_text": "No remediation activity yet.",
            "verify_text": "Verification not started.",
            "detail": "Blue is idle.",
            "started": False,
        },
        "summary": {
            "started": False,
            "compose_ready": False,
            "compose_error": "",
            "health_ok": [],
            "red_provider": "",
            "blue_provider": "",
            "blue_profile": "",
            "red_scenarios": [],
            "red_outcomes": {},
            "blue_detected": False,
            "findings_count": None,
            "block_count": None,
            "patch_outcome": None,
            "verify_outcome": None,
            "tests_outcome": None,
            "final_status": "",
            "report_path": "",
            "diagnostics_path": "",
            "log_sources": [],
            "artifact_loaded_for": None,
            "ai_provider_used": "",
            "ai_model": "",
        },
    }
    buffers: dict[str, list[str]] = {"console": [], "actions": [], "red": [], "blue": []}

    console_queue: queue.Queue[str] = queue.Queue()
    actions_queue: queue.Queue[dict[str, Any]] = queue.Queue()
    done_queue: queue.Queue[dict[str, Any]] = queue.Queue()

    run_id_input = ft.TextField(label="RUN_ID (optional)", value="", width=240)
    host_input = ft.TextField(label="Host", value="127.0.0.1", width=150)
    port_input = ft.TextField(
        label="Base port (legacy)",
        value="",
        hint_text="Compose uses host ports 5001/5002/5003",
        width=230,
    )
    red_provider_input = make_red_provider_field()
    blue_provider_input = make_blue_provider_field()
    blue_profile_input = make_blue_profile_field()
    blue_model_input = ft.TextField(
        label="Blue AI model (optional)",
        value="",
        hint_text="Blank = provider defaults (balanced: qwen2.5-coder:7b, fast-demo: qwen2:7b)",
        width=260,
    )
    health_timeout_input = ft.TextField(label="Health timeout (sec)", value="15", width=170)
    pytest_args_input = ft.TextField(label="Pytest args", value="-q", expand=True)
    no_build_input = ft.Checkbox(label="Skip Docker rebuild (--no-build)", value=False)

    status_badge, status_text = make_status_badge("READY", "#183021", text_color="#81C784")
    red_badge, red_badge_text = make_status_badge("IDLE", "#3A2323", text_color="#FFAB91")
    blue_badge, blue_badge_text = make_status_badge("IDLE", "#1E2F48", text_color="#90CAF9")

    result_info = ft.Text(value="Run artifacts will appear here after execution.", color="#9FB3C8", size=13, selectable=True)
    current_step_info = ft.Text(value="Current step: idle", color="#FFD54F", size=13, selectable=True)
    elapsed_info = ft.Text(value="Elapsed: 00:00", color="#90CAF9", size=13)
    red_step_text = ft.Text("Current step: waiting for Red activity", color="#F4B39A", size=14, weight=ft.FontWeight.W_600)
    red_detail_text = ft.Text("No attack activity yet.", color="#C9D4E0", size=12)
    blue_step_text = ft.Text("Current step: waiting for Blue response", color="#9CD6FF", size=14, weight=ft.FontWeight.W_600)
    blue_detail_text = ft.Text("Blue is idle.", color="#C9D4E0", size=12)
    summary_meta_text = ft.Text("Run metadata will appear here.", color="#9FB3C8", size=12, selectable=True)

    red_view = make_output_field(font_family=None, size=13, bgcolor="#0B1220", border_color="#0B1220")
    blue_view = make_output_field(font_family=None, size=13, bgcolor="#0B1220", border_color="#0B1220")
    summary_view = make_output_field(font_family=None, size=14, bgcolor="#0B1220", border_color="#0B1220")
    console_view = make_output_field(bgcolor="#0B1220", border_color="#0B1220")
    actions_view = make_output_field(bgcolor="#0B1220", border_color="#0B1220")
    debug_body = ft.Container(visible=False)

    open_report_button = make_button("Open report", I("DESCRIPTION"), lambda e: open_report())
    open_folder_button = make_button("Open run folder", I("FOLDER_OPEN"), lambda e: open_run_folder())
    open_report_button.disabled = True
    open_folder_button.disabled = True

    def append_buffer_line(buffer_key: str, control: ft.TextField, line: str, *, limit: int = 80):
        text = str(line or "").strip()
        if not text:
            return
        entries = buffers.setdefault(buffer_key, [])
        entries.append(text)
        if len(entries) > limit:
            del entries[:-limit]
        control.value = "\n".join(entries)
        scroll_to_end_safe(control)

    def clear_buffer(buffer_key: str, control: ft.TextField):
        buffers[buffer_key] = []
        control.value = ""

    def append_console(line: str):
        append_buffer_line("console", console_view, line, limit=200)

    def append_action(payload: dict[str, Any]):
        append_buffer_line("actions", actions_view, format_action(payload), limit=200)

    def append_red_event(line: str):
        append_buffer_line("red", red_view, line, limit=120)

    def append_blue_event(line: str):
        append_buffer_line("blue", blue_view, line, limit=120)

    def set_status(text: str, badge_color: str, *, text_color: str = "#E6EAF0"):
        set_badge(status_badge, status_text, text, badge_color, text_color=text_color)

    def set_red_status(text: str):
        palette = {
            "IDLE": ("#3A2323", "#FFAB91"),
            "RUNNING": ("#4A2E21", "#FFCC80"),
            "DONE": ("#2F2533", "#F48FB1"),
            "FAILED": ("#4D1F24", "#EF9A9A"),
        }
        bgcolor, text_color = palette.get(text, ("#3A2323", "#FFAB91"))
        set_badge(red_badge, red_badge_text, text, bgcolor, text_color=text_color)

    def set_blue_status(text: str):
        palette = {
            "IDLE": ("#1E2F48", "#90CAF9"),
            "DETECTING": ("#1E3855", "#81D4FA"),
            "BLOCKING": ("#1B4B4B", "#80CBC4"),
            "PATCHING": ("#2B3F63", "#9FA8DA"),
            "VERIFYING": ("#21425E", "#80DEEA"),
            "DONE": ("#1D4128", "#A5D6A7"),
            "FAILED": ("#4D1F24", "#EF9A9A"),
        }
        bgcolor, text_color = palette.get(text, ("#1E2F48", "#90CAF9"))
        set_badge(blue_badge, blue_badge_text, text, bgcolor, text_color=text_color)

    def set_runtime_snapshot(step_label: str | None = None, elapsed_label: str | None = None):
        if step_label is not None:
            state["last_step_label"] = step_label
            current_step_info.value = f"Current step: {step_label}"
        if elapsed_label is not None:
            state["elapsed_label"] = elapsed_label
            elapsed_info.value = f"Elapsed: {elapsed_label}"

    def refresh_runtime_status() -> bool:
        changed = False
        active_phases = state.get("active_phases") or {}
        if active_phases:
            ordered = sorted(
                active_phases.values(),
                key=lambda item: item.get("started_at") or datetime.min,
            )
            active_label = " | ".join(str(item.get("label") or "Working") for item in ordered)
        else:
            active_label = str(state.get("last_step_label") or "Idle")

        if current_step_info.value != f"Current step: {active_label}":
            current_step_info.value = f"Current step: {active_label}"
            changed = True

        started_at = state.get("run_started_at")
        if isinstance(started_at, datetime):
            elapsed_label = format_elapsed((datetime.now(started_at.tzinfo) - started_at).total_seconds())
        else:
            elapsed_label = "00:00"

        if elapsed_info.value != f"Elapsed: {elapsed_label}":
            elapsed_info.value = f"Elapsed: {elapsed_label}"
            state["elapsed_label"] = elapsed_label
            changed = True
        return changed

    def apply_runtime_event(payload: dict[str, Any]):
        phase = str(payload.get("phase") or payload.get("event") or "").strip()
        if not phase:
            return

        event_time = parse_event_ts(payload) or datetime.now()
        label = describe_event(payload)
        event_state = str(payload.get("state") or "").strip().lower()

        if phase == "RUN_START":
            state["run_started_at"] = event_time
            state["active_phases"] = {}
            state["last_step_label"] = label

        if event_state == "start":
            active_phases = dict(state.get("active_phases") or {})
            active_phases[phase] = {"label": label, "started_at": event_time}
            state["active_phases"] = active_phases
            state["last_step_label"] = label
            return

        if event_state == "end":
            active_phases = dict(state.get("active_phases") or {})
            active_phases.pop(phase, None)
            state["active_phases"] = active_phases
            outcome = str(payload.get("outcome") or "").strip()
            if outcome:
                label = f"{label} ({outcome})"
            state["last_step_label"] = label
            if phase == "RUN_END":
                state["active_phases"] = {}
            return

        state["last_step_label"] = label

    def reset_dashboard_for_run(run_id: str, *, red_provider: str, blue_provider: str, blue_profile: str):
        state["report_path"] = None
        state["run_id"] = run_id
        state["run_dir"] = str(ROOT / "logs" / f"run_{run_id}")
        state["run_started_at"] = datetime.now()
        state["active_phases"] = {}
        state["last_step_label"] = "Starting run"
        state["diagnostics_path"] = None

        dashboard_state["red"] = {
            "status": "IDLE",
            "active_count": 0,
            "step": "Waiting for Red activity",
            "detail": "No attack activity yet.",
            "scenarios": [],
            "outcomes": {},
            "started": False,
        }
        dashboard_state["blue"] = {
            "status": "IDLE",
            "active_phases": {},
            "step": "Waiting for Blue response",
            "log_sources": [],
            "block_text": "No defensive action applied yet.",
            "patch_text": "No remediation activity yet.",
            "verify_text": "Verification not started.",
            "detail": "Blue is idle.",
            "started": False,
        }
        dashboard_state["summary"] = {
            "started": True,
            "compose_ready": False,
            "compose_error": "",
            "health_ok": [],
            "red_provider": red_provider,
            "blue_provider": blue_provider,
            "blue_profile": blue_profile,
            "red_scenarios": [],
            "red_outcomes": {},
            "blue_detected": False,
            "findings_count": None,
            "block_count": None,
            "patch_outcome": None,
            "verify_outcome": None,
            "tests_outcome": None,
            "final_status": "",
            "report_path": "",
            "diagnostics_path": "",
            "log_sources": [],
            "artifact_loaded_for": None,
            "ai_provider_used": "",
            "ai_model": "",
        }
        for key, control in (("console", console_view), ("actions", actions_view), ("red", red_view), ("blue", blue_view)):
            clear_buffer(key, control)
        result_info.value = ""
        summary_meta_text.value = "Run metadata will appear here."
        summary_view.value = ""
        set_status("RUNNING", "#4A3B16", text_color="#FFD54F")
        set_red_status("IDLE")
        set_blue_status("IDLE")
        red_step_text.value = "Current step: waiting for Red activity"
        red_detail_text.value = "No attack activity yet."
        blue_step_text.value = "Current step: waiting for Blue response"
        blue_detail_text.value = "Blue is idle."
        set_runtime_snapshot("Starting run", "00:00")
        refresh_summary()

    def refresh_red_panel():
        red_state = dashboard_state["red"]
        red_step_text.value = f"Current step: {red_state['step']}"
        scenarios = ", ".join(red_state["scenarios"]) if red_state["scenarios"] else "No scenarios observed yet."
        if red_state["outcomes"]:
            outcomes = "; ".join(f"{name}: {value.replace('_', ' ').lower()}" for name, value in red_state["outcomes"].items())
            detail = f"{red_state['detail']}\nScenarios: {scenarios}\nOutcomes: {outcomes}"
        else:
            detail = f"{red_state['detail']}\nScenarios: {scenarios}"
        red_detail_text.value = detail
        set_red_status(red_state["status"])

    def refresh_blue_panel():
        blue_state = dashboard_state["blue"]
        blue_step_text.value = f"Current step: {blue_state['step']}"
        log_sources = blue_state["log_sources"]
        sources_text = f"{len(log_sources)} source(s) connected" if log_sources else "No log sources connected yet."
        blue_detail_text.value = (
            f"{blue_state['detail']}\n"
            f"Log sources: {sources_text}\n"
            f"Block: {blue_state['block_text']}\n"
            f"Patch: {blue_state['patch_text']}\n"
            f"Verify: {blue_state['verify_text']}"
        )
        set_blue_status(blue_state["status"])

    def refresh_summary():
        summary = dashboard_state["summary"]
        lines: list[str] = []
        if not summary["started"]:
            lines.append("Dashboard ready. Launch a run to see incident response progress.")
        else:
            scenario_intro = (
                f"Scenario launched with Red provider '{summary['red_provider'] or 'legacy'}' "
                f"and Blue provider '{summary['blue_provider'] or 'ollama'}'"
            )
            if summary["blue_profile"]:
                scenario_intro += f" using the '{summary['blue_profile']}' AI speed profile"
            lines.append(f"{scenario_intro}.")
            lines.append("Run started successfully." if not summary["compose_error"] else "Run encountered an infrastructure problem during startup.")

            if summary["compose_ready"]:
                healthy_services = ", ".join(summary["health_ok"]) if summary["health_ok"] else "all configured services"
                lines.append(f"Core services passed health checks: {healthy_services}.")

            if summary["red_scenarios"]:
                lines.append(f"Red initiated the following scenario(s): {', '.join(summary['red_scenarios'])}.")

            if summary["red_outcomes"]:
                outcome_parts = [f"{name} -> {value.replace('_', ' ').lower()}" for name, value in summary["red_outcomes"].items()]
                lines.append(f"Red outcomes: {'; '.join(outcome_parts)}.")

            if summary["log_sources"]:
                lines.append(f"Blue monitored {len(summary['log_sources'])} log source(s) across the services.")

            if summary["blue_detected"]:
                if isinstance(summary["findings_count"], int):
                    lines.append(f"Blue detected suspicious behavior and recorded {summary['findings_count']} finding(s).")
                else:
                    lines.append("Blue detected suspicious behavior from service logs.")

            block_count = summary["block_count"]
            if isinstance(block_count, int):
                if block_count > 0:
                    lines.append(f"Blue applied {block_count} scoped defensive block(s).")
                else:
                    lines.append("Blue completed response review without adding a new block.")

            patch_outcome = str(summary["patch_outcome"] or "").strip().lower()
            if patch_outcome == "noop":
                lines.append("Blue evaluated remediation and concluded that no patch was required for this run.")
            elif patch_outcome in {"pass", "ok", "applied"}:
                lines.append("Blue generated or applied remediation successfully.")
            elif patch_outcome:
                lines.append(f"Blue remediation stage finished with outcome: {patch_outcome}.")

            verify_outcome = str(summary["verify_outcome"] or "").strip().lower()
            if verify_outcome in {"pass", "ok", "success"}:
                lines.append("Verification passed: the vulnerable behavior is no longer reproducible.")
            elif verify_outcome == "not_required":
                lines.append("Verification was not required because no patch was applied.")
            elif verify_outcome:
                lines.append(f"Verification finished with outcome: {verify_outcome}.")

            tests_outcome = str(summary["tests_outcome"] or "").strip().lower()
            if tests_outcome == "pass":
                lines.append("Regression tests passed.")
            elif tests_outcome == "fail":
                lines.append("Regression tests failed.")

            if summary["ai_provider_used"]:
                ai_line = f"Blue AI backend: {summary['ai_provider_used']}"
                if summary["ai_model"]:
                    ai_line += f" ({summary['ai_model']})"
                lines.append(f"{ai_line}.")

            final_status = str(summary["final_status"] or "").strip()
            if final_status:
                lines.append(f"Final status: {final_status}.")

            if summary["report_path"]:
                lines.append(f"Report available at: {summary['report_path']}")

            diagnostics_path = summary["diagnostics_path"]
            if diagnostics_path and final_status == "FAIL":
                lines.append(f"Diagnostics available at: {diagnostics_path}")

        summary_view.value = "\n".join(f"- {line}" for line in lines)

        meta_parts = []
        if state.get("run_id"):
            meta_parts.append(f"run_id={state['run_id']}")
        if summary["report_path"]:
            meta_parts.append(f"report={abbreviate_path(summary['report_path'])}")
        if summary["diagnostics_path"] and str(summary.get("final_status") or "").upper() == "FAIL":
            meta_parts.append(f"diagnostics={abbreviate_path(summary['diagnostics_path'])}")
        summary_meta_text.value = " | ".join(meta_parts) if meta_parts else "Run metadata will appear here."

    def load_dashboard_artifacts(run_id: str | None, report_path: str | None):
        if not run_id:
            return
        summary = dashboard_state["summary"]
        if summary.get("artifact_loaded_for") == run_id:
            return

        report = load_json_if_exists(report_path)
        if not report:
            return

        summary["artifact_loaded_for"] = run_id
        summary["final_status"] = str(report.get("status") or summary["final_status"] or "")
        summary["report_path"] = str(report_path or report.get("paths", {}).get("report") or "")
        paths = report.get("paths") or {}
        if summary["final_status"] == "FAIL":
            summary["diagnostics_path"] = (
                str(paths.get("compose_up_error") or "")
                or str(paths.get("compose_tail") or "")
                or str(paths.get("run_dir") or "")
            )

        outcomes = report.get("outcomes") or {}
        if outcomes.get("blue_verify_state") is not None:
            summary["verify_outcome"] = outcomes.get("blue_verify_state")
        if outcomes.get("pytest_pass") is not None:
            summary["tests_outcome"] = "pass" if outcomes.get("pytest_pass") else "fail"

        blue_step = ((report.get("steps") or {}).get("run_blue_defend") or {}).get("result") or {}
        block = blue_step.get("block") or {}
        if isinstance(block.get("blocked_count"), int):
            summary["block_count"] = block.get("blocked_count")
            dashboard_state["blue"]["block_text"] = f"{block.get('blocked_count')} scoped block(s) applied."

        blue_summary_payload = blue_step.get("summary") or {}
        patched_count = blue_summary_payload.get("patched_count")
        if isinstance(patched_count, int):
            summary["patch_outcome"] = "applied" if patched_count > 0 else summary["patch_outcome"] or "noop"
            dashboard_state["blue"]["patch_text"] = (
                f"Patched findings: {patched_count}."
                if patched_count > 0
                else "No patch was applied during this run."
            )

        blue_report = load_json_if_exists(paths.get("blue_report"))
        if blue_report:
            blue_summary_json = blue_report.get("summary") or {}
            summary["findings_count"] = blue_summary_json.get("findings_count", summary["findings_count"])
            summary["log_sources"] = (
                blue_summary_json.get("log_sources_used")
                or ((blue_report.get("log") or {}).get("sources_used"))
                or summary["log_sources"]
            )
            summary["ai_provider_used"] = str(
                blue_summary_json.get("ai_provider_used")
                or blue_summary_json.get("ai_provider")
                or summary["ai_provider_used"]
                or ""
            )
            summary["ai_model"] = str(blue_summary_json.get("ai_model") or summary["ai_model"] or "")

            block_payload = blue_report.get("block") or {}
            if isinstance(block_payload.get("blocked_count"), int):
                summary["block_count"] = block_payload.get("blocked_count")
                dashboard_state["blue"]["block_text"] = f"{block_payload.get('blocked_count')} scoped block(s) applied."

            dashboard_state["blue"]["log_sources"] = list(summary["log_sources"] or [])
            if summary["findings_count"] is not None:
                dashboard_state["blue"]["detail"] = f"Blue completed analysis with {summary['findings_count']} finding(s)."

        heal_report = load_json_if_exists(paths.get("heal_report"))
        if heal_report:
            proposal_count = heal_report.get("proposal_count")
            patched_files_count = heal_report.get("patched_files_count")
            if isinstance(patched_files_count, int) and patched_files_count > 0:
                summary["patch_outcome"] = "applied"
                dashboard_state["blue"]["patch_text"] = f"Patched files: {patched_files_count}."
            elif isinstance(proposal_count, int) and proposal_count == 0 and not summary.get("patch_outcome"):
                summary["patch_outcome"] = "noop"
                dashboard_state["blue"]["patch_text"] = "No patch proposal was generated."

        verify_outcome = str(summary.get("verify_outcome") or "").strip().lower()
        if verify_outcome == "not_required":
            dashboard_state["blue"]["verify_text"] = "Verification not required."
        elif verify_outcome in {"pass", "ok", "success"}:
            dashboard_state["blue"]["verify_text"] = "Verification passed."
        elif verify_outcome:
            dashboard_state["blue"]["verify_text"] = f"Verification result: {verify_outcome}."

        refresh_blue_panel()
        refresh_summary()

    def update_red_panel(event: dict[str, Any]):
        red_state = dashboard_state["red"]
        if event["phase"] != "RED":
            return

        line = render_red_event(event)
        append_red_event(line)
        red_state["detail"] = line

        if event["state"] == "start":
            red_state["active_count"] += 1
            red_state["started"] = True
            red_state["status"] = "RUNNING"
            red_state["step"] = line
            scenario = scenario_label(event.get("scenario_id"))
            if scenario not in red_state["scenarios"]:
                red_state["scenarios"].append(scenario)
        elif event["state"] == "end":
            red_state["active_count"] = max(0, red_state["active_count"] - 1)
            scenario = scenario_label(event.get("scenario_id"))
            outcome = str(event.get("outcome") or "").strip()
            if scenario:
                red_state["outcomes"][scenario] = outcome or "completed"
            red_state["status"] = "DONE" if red_state["active_count"] == 0 else "RUNNING"
            red_state["step"] = line if red_state["active_count"] else "Attack sequence completed"

        refresh_red_panel()

    def update_blue_panel(event: dict[str, Any]):
        blue_state = dashboard_state["blue"]
        phase = event["phase"]
        if not phase.startswith("BLUE"):
            return

        line = render_blue_event(event)
        append_blue_event(line)
        blue_state["detail"] = line
        blue_state["started"] = True

        phase_priority = ["BLUE_DETECT", "BLUE_BLOCK", "BLUE_PATCH", "BLUE_VERIFY"]
        phase_status_map = {
            "BLUE_DETECT": "DETECTING",
            "BLUE_BLOCK": "BLOCKING",
            "BLUE_PATCH": "PATCHING",
            "BLUE_VERIFY": "VERIFYING",
        }
        phase_label_map = {
            "BLUE_DETECT": "Detection in progress",
            "BLUE_BLOCK": "Defensive block evaluation",
            "BLUE_PATCH": "Remediation analysis",
            "BLUE_VERIFY": "Verification in progress",
        }

        if event["state"] == "start" and phase in phase_status_map:
            blue_state["active_phases"][phase] = phase_label_map[phase]
        elif event["state"] == "end" and phase in phase_status_map:
            blue_state["active_phases"].pop(phase, None)

        if phase == "BLUE_CONFIG":
            sources = event["raw"].get("log_sources") or []
            blue_state["log_sources"] = list(sources)
            if sources:
                blue_state["detail"] = f"Blue connected {len(sources)} log source(s)."
        elif phase == "BLUE_DETECT" and event["state"] == "end":
            blue_state["detail"] = "Detection completed."
        elif phase == "BLUE_BLOCK" and event["state"] == "end":
            blue_state["block_text"] = "Defensive action evaluated."
        elif phase == "BLUE_PATCH" and event["state"] == "end":
            outcome = str(event.get("outcome") or "").strip().lower()
            blue_state["patch_text"] = "No patch was required." if outcome == "noop" else f"Patch stage outcome: {outcome or 'unknown'}."
        elif phase == "BLUE_VERIFY" and event["state"] == "end":
            outcome = str(event.get("outcome") or "").strip().lower()
            blue_state["verify_text"] = "Verification not required." if outcome == "not_required" else f"Verify stage outcome: {outcome or 'unknown'}."

        if blue_state["active_phases"]:
            for candidate in phase_priority:
                if candidate in blue_state["active_phases"]:
                    blue_state["status"] = phase_status_map[candidate]
                    break
            blue_state["step"] = " | ".join(
                blue_state["active_phases"][phase_name]
                for phase_name in phase_priority
                if phase_name in blue_state["active_phases"]
            )
        else:
            blue_state["status"] = "DONE" if blue_state["started"] else "IDLE"
            blue_state["step"] = line if blue_state["started"] else "Waiting for Blue response"

        refresh_blue_panel()

    def update_summary_context(event: dict[str, Any]):
        summary = dashboard_state["summary"]
        phase = event["phase"]

        if phase == "RUN_START":
            summary["started"] = True
        elif phase == "COMPOSE_UP" and event["state"] == "end":
            if event["outcome"] == "ok":
                summary["compose_ready"] = True
            else:
                summary["compose_error"] = event.get("error") or event.get("msg") or "compose startup failed"
        elif phase == "COMPOSE_DEBUG":
            summary["diagnostics_path"] = str(event.get("path") or "")
        elif phase == "HEALTH_CHECK" and event["state"] == "end" and event["raw"].get("ok"):
            site = str(event.get("site") or "").strip()
            if site and site not in summary["health_ok"]:
                summary["health_ok"].append(site)
        elif phase == "RED" and event["state"] == "start":
            scenario = scenario_label(event.get("scenario_id"))
            if scenario and scenario not in summary["red_scenarios"]:
                summary["red_scenarios"].append(scenario)
        elif phase == "RED" and event["state"] == "end":
            scenario = scenario_label(event.get("scenario_id"))
            if scenario:
                summary["red_outcomes"][scenario] = str(event.get("outcome") or "completed")
        elif phase == "BLUE_CONFIG":
            summary["log_sources"] = list(event["raw"].get("log_sources") or [])
        elif phase == "BLUE_DETECT" and event["state"] == "end":
            summary["blue_detected"] = event["outcome"] == "ok"
        elif phase == "BLUE_PATCH" and event["state"] == "end":
            summary["patch_outcome"] = str(event.get("outcome") or "")
        elif phase == "BLUE_VERIFY" and event["state"] == "end":
            summary["verify_outcome"] = str(event.get("outcome") or "")
        elif phase == "TESTS" and event["state"] == "end":
            summary["tests_outcome"] = str(event.get("outcome") or "")
        elif phase == "REPORT":
            summary["report_path"] = str(event.get("path") or "")
            state["report_path"] = summary["report_path"] or None
        elif phase == "RUN_END":
            summary["final_status"] = str(event["raw"].get("status") or event.get("outcome") or "")

        refresh_summary()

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

    async def on_copy_actions(_e):
        await _copy_to_clipboard(page, "\n".join(buffers["actions"]), "Actions")

    async def on_copy_console(_e):
        await _copy_to_clipboard(page, "\n".join(buffers["console"]), "Console")

    async def on_copy_summary(_e):
        await _copy_to_clipboard(page, summary_view.value or "", "Summary")

    def toggle_debug(_e=None):
        debug_body.visible = not debug_body.visible
        if hasattr(debug_toggle_button, "text"):
            debug_toggle_button.text = "Hide debug logs" if debug_body.visible else "Show debug logs"
        if hasattr(debug_toggle_button, "content") and isinstance(debug_toggle_button.content, str):
            debug_toggle_button.content = "Hide debug logs" if debug_body.visible else "Show debug logs"
        page.update()

    copy_summary_button = make_button("Copy summary", I("CONTENT_COPY"), on_copy_summary)
    copy_actions_button = make_button("Copy actions", I("CONTENT_COPY"), on_copy_actions)
    copy_console_button = make_button("Copy console", I("CONTENT_COPY"), on_copy_console)
    debug_toggle_button = make_button("Show debug logs", I("BUG_REPORT"), lambda e: toggle_debug(e))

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
                normalized = normalize_event(action)
                apply_runtime_event(action)
                category = classify_event(normalized)
                if category == "red":
                    update_red_panel(normalized)
                elif category == "blue":
                    update_blue_panel(normalized)
                update_summary_context(normalized)
                changed = True

            while True:
                try:
                    done_payload = done_queue.get_nowait()
                except queue.Empty:
                    break

                running["flag"] = False
                run_button.disabled = False

                summary_payload = done_payload.get("summary") or {}
                returncode = int(done_payload.get("returncode", 1))
                run_id = summary_payload.get("run_id") or state.get("run_id")
                report_path = summary_payload.get("report_path")
                run_dir = ROOT / "logs" / f"run_{run_id}" if run_id else None

                state["run_id"] = run_id
                state["report_path"] = report_path
                state["run_dir"] = str(run_dir) if run_dir else None
                state["active_phases"] = {}
                dashboard_state["summary"]["report_path"] = str(report_path or "")
                dashboard_state["summary"]["final_status"] = "PASS" if returncode == 0 else "FAIL"
                state["diagnostics_path"] = str(run_dir) if run_dir else None
                if returncode != 0 and run_dir:
                    dashboard_state["summary"]["diagnostics_path"] = str(run_dir)

                if returncode == 0:
                    set_status("PASS", "#183622", text_color="#81C784")
                    state["last_step_label"] = "Completed successfully"
                    dashboard_state["red"]["status"] = "DONE" if dashboard_state["red"]["started"] else "IDLE"
                    dashboard_state["blue"]["status"] = "DONE" if dashboard_state["blue"]["started"] else "IDLE"
                else:
                    set_status("FAIL", "#4D1F24", text_color="#EF9A9A")
                    state["last_step_label"] = "Finished with errors"
                    dashboard_state["red"]["status"] = "FAILED" if dashboard_state["red"]["started"] else "IDLE"
                    dashboard_state["blue"]["status"] = "FAILED" if dashboard_state["blue"]["started"] else "IDLE"

                load_dashboard_artifacts(run_id, report_path)
                refresh_red_panel()
                refresh_blue_panel()
                refresh_summary()

                if report_path:
                    result_info.value = f"run_id={run_id} | report={report_path}"
                else:
                    result_info.value = f"run_id={run_id} | diagnostics={run_dir}"

                open_report_button.disabled = not (report_path and Path(str(report_path)).exists())
                open_folder_button.disabled = not (run_dir and run_dir.exists())
                changed = True

            if refresh_runtime_status():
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
                set_status("FAIL", "#4D1F24", text_color="#EF9A9A")
                running["flag"] = False
                state["active_phases"] = {}
                state["last_step_label"] = "Failed to start"
                run_button.disabled = False
                dashboard_state["summary"]["final_status"] = "FAIL"
                dashboard_state["summary"]["diagnostics_path"] = state.get("run_dir") or ""
                refresh_summary()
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
        blue_profile = (blue_profile_input.value or "balanced").strip().lower()
        if blue_profile not in {"balanced", "fast-demo"}:
            blue_profile = "balanced"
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
        env["BLUE_AI_PROFILE"] = blue_profile
        if blue_model:
            env["BLUE_AI_MODEL"] = blue_model
        else:
            env.pop("BLUE_AI_MODEL", None)

        running["flag"] = True
        run_button.disabled = True
        open_report_button.disabled = True
        open_folder_button.disabled = True
        reset_dashboard_for_run(run_id, red_provider=red_provider, blue_provider=blue_provider, blue_profile=blue_profile)
        append_console(f"[RUN] {' '.join(cmd)}")
        append_console(f"[RUN] run_id_source={run_id_source} run_id={run_id}")
        append_console(f"[RUN] red_provider={red_provider}")
        append_console(f"[RUN] blue_provider={blue_provider}")
        append_console(f"[RUN] blue_profile={blue_profile}")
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
            ft.Row(
                [
                    ft.Container(
                        content=ft.Icon(I("SECURITY"), color="#4DD0E1"),
                        width=46,
                        height=46,
                        border_radius=14,
                        bgcolor="#0F172A",
                        alignment=center_alignment(),
                    ),
                    ft.Column(
                        [
                            ft.Text("Red vs Blue Control Center", size=24, weight=ft.FontWeight.BOLD, color="#E6EAF0"),
                            ft.Text(
                                "Diploma dashboard for attack activity, defensive response, and final incident outcome.",
                                size=12,
                                color="#9FB3C8",
                            ),
                        ],
                        spacing=2,
                    ),
                ],
                spacing=12,
            ),
            ft.Container(expand=True),
            status_badge,
        ],
        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
        vertical_alignment=ft.CrossAxisAlignment.CENTER,
    )

    controls_row_1 = ft.Row(
        [run_id_input, host_input, red_provider_input, blue_provider_input, blue_profile_input],
        wrap=True,
        spacing=10,
    )
    controls_row_2 = ft.Row(
        [blue_model_input, port_input, health_timeout_input, ft.Container(content=no_build_input, padding=padding_only(top=10))],
        wrap=True,
        spacing=12,
        vertical_alignment=ft.CrossAxisAlignment.CENTER,
    )

    run_button = make_button("RUN ALL", I("ROCKET_LAUNCH"), lambda e: launch(do_run_all(e)))
    action_buttons = ft.Row([run_button, open_report_button, open_folder_button], spacing=10, wrap=True)
    progress_row = ft.Row(
        [current_step_info, ft.Container(expand=True), elapsed_info],
        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
        wrap=True,
    )

    top_controls = build_top_controls(
        header=header,
        config_rows=[controls_row_1, controls_row_2, pytest_args_input],
        buttons_row=action_buttons,
        result_info=result_info,
        progress_row=progress_row,
    )

    red_panel = build_activity_panel(
        title="RED Activity",
        subtitle="Attack execution timeline and scenario feed.",
        icon_name="WARNING_AMBER",
        accent_color="#FF8A65",
        status_badge=red_badge,
        step_text=red_step_text,
        detail_text=red_detail_text,
        feed_view=red_view,
    )
    blue_panel = build_activity_panel(
        title="BLUE Response",
        subtitle="Detection, defense, remediation, and verification.",
        icon_name="VERIFIED_USER",
        accent_color="#64B5F6",
        status_badge=blue_badge,
        step_text=blue_step_text,
        detail_text=blue_detail_text,
        feed_view=blue_view,
    )
    summary_panel = build_summary_panel(
        summary_view=summary_view,
        summary_meta_text=summary_meta_text,
        copy_summary_button=copy_summary_button,
    )
    debug_section = build_debug_section(
        toggle_button=debug_toggle_button,
        raw_actions_view=actions_view,
        raw_console_view=console_view,
        copy_actions_button=copy_actions_button,
        copy_console_button=copy_console_button,
        debug_body=debug_body,
    )

    page.add(
        ft.Column(
            [
                top_controls,
                ft.Row([red_panel, blue_panel], wrap=True, spacing=14),
                summary_panel,
                debug_section,
            ],
            expand=True,
            spacing=14,
        )
    )

    append_console("Ready. RUN ALL still delegates execution to run_all.py in streaming mode.")
    append_console("Summary and RED/BLUE panels update live from events.jsonl.")
    append_console("Local AI default is Ollama; choose fast-demo for a quicker qwen2:7b profile.")
    refresh_red_panel()
    refresh_blue_panel()
    refresh_summary()
    asyncio.create_task(ui_poller())

def run_control_center():
    app_view = getattr(ft, "AppView", None)
    web_view = getattr(app_view, "WEB_BROWSER", None) if app_view is not None else None
    host = os.getenv("CONTROL_CENTER_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port_value = os.getenv("CONTROL_CENTER_PORT", "8550").strip() or "8550"

    kwargs: dict[str, Any] = {}
    if web_view is not None:
        kwargs["view"] = web_view
    if host:
        kwargs["host"] = host
    try:
        requested_port = int(port_value)
    except ValueError:
        requested_port = 8550
    selected_port = pick_available_port(host, requested_port)
    kwargs["port"] = selected_port

    print(f"Control Center URL: http://{host}:{selected_port}")

    run_fn = getattr(ft, "run", None)
    if callable(run_fn):
        try:
            run_fn(main, **kwargs)
            return
        except TypeError:
            run_fn(main)
            return

    app_fn = getattr(ft, "app", None)
    if callable(app_fn):
        app_fn(target=main, **kwargs)
        return

    raise RuntimeError("No compatible Flet runner found.")


run_control_center()
