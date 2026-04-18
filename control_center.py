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
REPORTS_DIR = ROOT / "reports"
BREACH_REPORT_PATH = REPORTS_DIR / "breach_report.json"
DEFENSE_REPORT_PATH = REPORTS_DIR / "defense_report.json"
BREACH_METRICS_PATH = REPORTS_DIR / "breach_metrics.json"
DEFENSE_METRICS_PATH = REPORTS_DIR / "defense_metrics.json"
COMPARISON_REPORT_PATH = REPORTS_DIR / "breach_vs_defended_summary.json"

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

STATUS_RU = {
    "READY": "ГОТОВО",
    "RUNNING": "ВЫПОЛНЯЕТСЯ",
    "PASS": "УСПЕХ",
    "FAIL": "ОШИБКА",
    "IDLE": "ОЖИДАНИЕ",
    "DONE": "ЗАВЕРШЕНО",
    "SKIPPED": "ПРОПУЩЕНО",
    "FAILED": "СБОЙ",
    "DETECTING": "ОБНАРУЖЕНИЕ",
    "BLOCKING": "БЛОКИРОВКА",
    "PATCHING": "ИСПРАВЛЕНИЕ",
    "VERIFYING": "ПРОВЕРКА",
}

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


def make_progress_bar(value: float = 0.0):
    base_kwargs = {"value": value, "color": "#FFD54F", "bgcolor": "#243244"}
    for extra_kwargs in ({"bar_height": 10}, {}):
        try:
            return ft.ProgressBar(**(base_kwargs | extra_kwargs))
        except TypeError:
            continue
    return ft.ProgressBar(**base_kwargs)


def make_red_provider_field() -> ft.Dropdown:
    option_cls = getattr(getattr(ft, "dropdown", None), "Option", None)
    if option_cls is None:
        option_cls = getattr(ft, "Option", None)
    if option_cls is None:
        raise RuntimeError("No compatible dropdown option control found.")

    options = [option_cls("pentagi")]
    return ft.Dropdown(
        label="Провайдер Red",
        value="pentagi",
        options=options,
        width=180,
    )

def make_blue_provider_field() -> ft.Dropdown:
    option_cls = getattr(getattr(ft, "dropdown", None), "Option", None)
    if option_cls is None:
        option_cls = getattr(ft, "Option", None)
    if option_cls is None:
        raise RuntimeError("No compatible dropdown option control found.")

    options = [option_cls("ollama")]
    default_value = "ollama"
    return ft.Dropdown(
        label="AI-провайдер Blue",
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
        label="Скорость Blue AI",
        value=default_value,
        options=options,
        width=170,
    )

PHASE_LABELS = {
    "RUN_START": "Запуск окружения",
    "DOCKER_PRECHECK": "Проверка Docker",
    "COMPOSE_DOWN": "Остановка старого окружения",
    "COMPOSE_UP": "Запуск окружения",
    "HEALTH_CHECK": "Проверка доступности сервисов",
    "RED": "Запуск Red",
    "RED_REPLAY": "Повтор атаки",
    "BLUE_LIVE": "Запуск Blue",
    "BLUE_CONFIG": "Запуск Blue",
    "BLUE_ENV": "Запуск Blue",
    "BLUE_DETECT": "Обнаружение",
    "BLUE_BLOCK": "Блокировка",
    "BLUE_PATCH": "Проверка защиты",
    "BLUE_VERIFY": "Проверка защиты",
    "TESTS": "Тесты",
    "REPORT": "Формирование отчёта",
    "RUN_END": "Завершение",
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
    message = f"Скопировано: {label.lower()}"
    if not text or not text.strip():
        message = f"Нечего копировать: {label.lower()}"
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


def style_dashboard_control(control: ft.Control, *, hint_text: str | None = None):
    if hasattr(control, "label"):
        try:
            control.label = None
        except Exception:
            pass
    if hint_text is not None and hasattr(control, "hint_text"):
        try:
            control.hint_text = hint_text
        except Exception:
            pass
    if hasattr(control, "border_color"):
        try:
            control.border_color = "#253246"
        except Exception:
            pass
    if hasattr(control, "focused_border_color"):
        try:
            control.focused_border_color = "#9FEF00"
        except Exception:
            pass
    if hasattr(control, "bgcolor"):
        try:
            control.bgcolor = "#0B121B"
        except Exception:
            pass
    if hasattr(control, "color"):
        try:
            control.color = "#E6EDF7"
        except Exception:
            pass
    if hasattr(control, "text_style"):
        try:
            current_style = getattr(control, "text_style", None)
            if current_style is None:
                control.text_style = ft.TextStyle(size=15, color="#E6EDF7")
        except Exception:
            pass
    return control


def build_control_shell(
    title: str,
    control: ft.Control,
    *,
    helper: str | None = None,
    width: int | None = None,
    col: dict[str, int] | None = None,
    accent: str = "#9FEF00",
) -> ft.Container:
    helper_control = ft.Text(helper, size=11, color="#6F8198") if helper else None
    column_items: list[ft.Control] = [control]
    if helper_control is not None:
        column_items.append(helper_control)
    return ft.Container(
        width=width,
        col=col,
        content=ft.Column(
            column_items,
            spacing=4,
        ),
    )


def style_action_button(button: ft.Control, *, primary: bool = False):
    style = getattr(ft, "ButtonStyle", None)
    if style is not None and hasattr(button, "style"):
        try:
            button.style = style(
                bgcolor="#9FEF00" if primary else "#141E2B",
                color="#08110A" if primary else "#D8E1EC",
                padding=padding_symmetric(horizontal=18, vertical=14),
            )
            return button
        except Exception:
            pass
    if hasattr(button, "bgcolor"):
        try:
            button.bgcolor = "#9FEF00" if primary else "#141E2B"
        except Exception:
            pass
    if hasattr(button, "color"):
        try:
            button.color = "#08110A" if primary else "#D8E1EC"
        except Exception:
            pass
    return button


def build_top_controls(
    header: ft.Control,
    config_rows: list[ft.Control],
    buttons_row: ft.Control,
    result_info: ft.Control,
    progress_row: ft.Control | None,
) -> ft.Container:
    content_items = [header, *config_rows, buttons_row, result_info]
    if progress_row is not None:
        content_items.append(progress_row)
    return ft.Container(
        content=ft.Column(
            [
                ft.Container(height=3, bgcolor="#9FEF00", border_radius=99),
                *content_items,
            ],
            spacing=12,
        ),
        padding=18,
        border_radius=20,
        bgcolor="#0E141D",
        border=border_all(1, "#1E2A3A"),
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
    feed_title: str = "Live-консоль",
    width: int | None = None,
    expand: bool = False,
) -> ft.Container:
    return ft.Container(
        width=width,
        expand=expand,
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
                ft.Text(feed_title, size=12, weight=ft.FontWeight.W_600, color=accent_color),
                ft.Container(
                    content=feed_view,
                    height=320,
                    padding=8,
                    border_radius=14,
                    bgcolor="#0B1220",
                    border=border_all(1, "#1E2A3A"),
                ),
            ],
            spacing=12,
        ),
    )


def build_agent_panel(
    *,
    title: str,
    subtitle: str,
    icon_name: str,
    accent_color: str,
    fields: list[tuple[str, ft.Text]],
    width: int | None = None,
    expand: bool = False,
) -> ft.Container:
    field_rows: list[ft.Control] = []
    for label, value in fields:
        label_text = ft.Text(label, size=12, color="#9FB3C8", width=160)
        field_rows.append(
            ft.Row(
                [label_text, value],
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                vertical_alignment=ft.CrossAxisAlignment.START,
            )
        )

    return ft.Container(
        width=width,
        expand=expand,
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
                    ],
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                ft.Column(field_rows, spacing=10),
            ],
            spacing=12,
        ),
    )


def build_progress_panel(
    *,
    status_badge: ft.Container,
    progress_value_text: ft.Text,
    progress_bar: ft.Control,
    step_text: ft.Text,
    detail_text: ft.Text,
    checklist_text: ft.Text,
    feed_view: ft.TextField,
    width: int | None = None,
    expand: bool = False,
) -> ft.Container:
    return ft.Container(
        width=width,
        expand=expand,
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
                                ft.Text("Ход выполнения", size=18, weight=ft.FontWeight.BOLD, color="#E6EAF0"),
                                ft.Text(
                                    "Текущий этап запуска, состояние пайплайна и ключевые системные вехи.",
                                    size=12,
                                    color="#9FB3C8",
                                ),
                            ],
                            spacing=2,
                            expand=True,
                        ),
                        status_badge,
                    ],
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                progress_value_text,
                progress_bar,
                step_text,
                detail_text,
                ft.Container(
                    content=ft.Column(
                        [
                            ft.Text("Контрольные этапы", size=12, weight=ft.FontWeight.W_600, color="#FFD54F"),
                            checklist_text,
                        ],
                        spacing=8,
                    ),
                    padding=12,
                    border_radius=14,
                    bgcolor="#0B1220",
                    border=border_all(1, "#1E2A3A"),
                ),
                ft.Text("Системная лента", size=12, weight=ft.FontWeight.W_600, color="#FFD54F"),
                ft.Container(
                    content=feed_view,
                    height=180,
                    padding=8,
                    border_radius=14,
                    bgcolor="#0B1220",
                    border=border_all(1, "#1E2A3A"),
                ),
            ],
            spacing=12,
        ),
    )

def build_summary_panel(
    *,
    summary_view: ft.TextField,
    red_summary_view: ft.TextField,
    blue_summary_view: ft.TextField,
    summary_meta_text: ft.Text,
    copy_summary_button: ft.Control,
) -> ft.Container:
    red_summary_card = ft.Container(
        col={"xs": 12, "xl": 6},
        padding=12,
        border_radius=16,
        bgcolor="#0F172A",
        border=border_all(1, "#2B3A4D"),
        content=ft.Column(
            [
                ft.Text("Итог по RED", size=14, weight=ft.FontWeight.W_600, color="#FFAB91"),
                ft.Text("Что именно пытался сделать Red и чем закончились атаки.", size=11, color="#9FB3C8"),
                ft.Container(content=red_summary_view, height=210),
            ],
            spacing=10,
        ),
    )

    blue_summary_card = ft.Container(
        col={"xs": 12, "xl": 6},
        padding=12,
        border_radius=16,
        bgcolor="#0F172A",
        border=border_all(1, "#2B3A4D"),
        content=ft.Column(
            [
                ft.Text("Итог по BLUE", size=14, weight=ft.FontWeight.W_600, color="#90CAF9"),
                ft.Text("Что обнаружил Blue, что заблокировал и что запомнил.", size=11, color="#9FB3C8"),
                ft.Container(content=blue_summary_view, height=210),
            ],
            spacing=10,
        ),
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
                                ft.Text("Сводка инцидента", size=18, weight=ft.FontWeight.BOLD, color="#E6EAF0"),
                                ft.Text(
                                    "Понятное текстовое описание того, что делал Red и как отреагировал Blue.",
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
                ft.ResponsiveRow(
                    [red_summary_card, blue_summary_card],
                    spacing=12,
                    run_spacing=12,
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
                        ft.Text("Сырые события", size=13, weight=ft.FontWeight.W_600, color="#64B5F6"),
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
                        ft.Text("Сырая консоль", size=13, weight=ft.FontWeight.W_600, color="#64B5F6"),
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
                                ft.Text("Отладочные логи", size=18, weight=ft.FontWeight.BOLD, color="#E6EAF0"),
                                ft.Text(
                                    "Сырый поток событий и вывод консоли для технической диагностики.",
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


def load_jsonl_if_exists(path: str | Path | None, *, limit: int | None = None) -> list[dict[str, Any]]:
    if not path:
        return []
    target = Path(path)
    if not target.exists():
        return []
    rows: list[dict[str, Any]] = []
    try:
        for line in target.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                rows.append(payload)
    except Exception:
        return []
    if limit is not None and len(rows) > limit:
        rows = rows[-limit:]
    return rows


def _fmt_optional(value: Any, fallback: str = "н/д") -> str:
    if value in (None, ""):
        return fallback
    return str(value)


def format_attack_success(metrics: dict[str, Any]) -> str:
    payload = metrics.get("attack_success_rate") or {}
    attempts = payload.get("attempts")
    successful = payload.get("successful")
    rate = payload.get("rate")
    if attempts in (None, 0):
        return "н/д"
    return f"{rate} ({successful}/{attempts})"


def format_pass_rate(metrics: dict[str, Any]) -> str:
    payload = metrics.get("pass_rate") or {}
    total = payload.get("total")
    passed = payload.get("passed")
    rate = payload.get("rate")
    if total in (None, 0):
        return "н/д"
    return f"{rate} ({passed}/{total})"


def format_data_exposure(metrics: dict[str, Any]) -> str:
    payload = metrics.get("data_exposure") or {}
    count = payload.get("count")
    return _fmt_optional(count)


def format_outcome_codes(metrics: dict[str, Any]) -> str:
    scenarios = metrics.get("scenarios") or {}
    if not scenarios:
        return "н/д"
    parts: list[str] = []
    for scenario_id, data in scenarios.items():
        label = scenario_label(scenario_id)
        status = data.get("best_status")
        parts.append(f"{label}: {_fmt_optional(status)}")
    return "; ".join(parts)


def format_ttd(metrics: dict[str, Any]) -> str:
    value = metrics.get("ttd_ms")
    return f"{value} мс" if isinstance(value, int) else "н/д"


def format_ttb(metrics: dict[str, Any]) -> str:
    value = metrics.get("ttb_ms")
    return f"{value} мс" if isinstance(value, int) else "н/д"


def format_memory_growth(metrics: dict[str, Any]) -> str:
    payload = metrics.get("memory_growth") or {}
    delta = payload.get("delta")
    return _fmt_optional(delta)


def format_active_blocks(metrics: dict[str, Any]) -> str:
    payload = metrics.get("active_blocks") or {}
    count = payload.get("count")
    return _fmt_optional(count)


def format_exposure_lines(metrics: dict[str, Any]) -> list[str]:
    payload = metrics.get("data_exposure") or {}
    resources = payload.get("resources") or []
    if not resources:
        return ["- Нет зарегистрированных экспозиций."]
    lines: list[str] = []
    for entry in resources[:8]:
        if not isinstance(entry, dict):
            continue
        resource = entry.get("resource") or "resource"
        resource_id = entry.get("resource_id") or ""
        masked = entry.get("masked_sample") or ""
        count = entry.get("count")
        lines.append(f"- {resource}:{resource_id} | {masked} | x{_fmt_optional(count)}")
    if len(resources) > 8:
        lines.append(f"... всего элементов: {len(resources)}")
    return lines


def format_metrics_text(metrics_payload: dict[str, Any], *, title: str) -> str:
    if not metrics_payload:
        return f"{title}\nНет данных."
    metrics = metrics_payload.get("metrics") or {}
    run_id = metrics_payload.get("run_id") or ""
    run_mode = metrics_payload.get("run_mode") or ""
    lines = [
        f"{title}",
        f"run_id: {run_id}",
        f"режим: {run_mode}",
        "",
        f"успешность атаки: {format_attack_success(metrics)}",
        f"доступ к защищаемому ресурсу: {format_data_exposure(metrics)}",
        f"код ответа / outcome: {format_outcome_codes(metrics)}",
        f"TTD: {format_ttd(metrics)}",
        f"TTB: {format_ttb(metrics)}",
        f"рост памяти: {format_memory_growth(metrics)}",
        f"активные блокировки: {format_active_blocks(metrics)}",
        f"Доля PASS: {format_pass_rate(metrics)}",
        "",
        "Детали экспозиций:",
        *format_exposure_lines(metrics),
    ]
    return "\n".join(lines)


def format_comparison_text(
    breach_payload: dict[str, Any] | None,
    defense_payload: dict[str, Any] | None,
    comparison_payload: dict[str, Any] | None,
) -> str:
    breach_metrics = (breach_payload or {}).get("metrics") or {}
    defense_metrics = (defense_payload or {}).get("metrics") or {}
    outcome_shift = ((comparison_payload or {}).get("outcome_shift") or {}).get("summary") or "н/д"

    rows = [
        ("успешность атаки", format_attack_success(breach_metrics), format_attack_success(defense_metrics)),
        ("доступ к защищаемому ресурсу", format_data_exposure(breach_metrics), format_data_exposure(defense_metrics)),
        ("код ответа / outcome", format_outcome_codes(breach_metrics), format_outcome_codes(defense_metrics)),
        ("TTD", format_ttd(breach_metrics), format_ttd(defense_metrics)),
        ("TTB", format_ttb(breach_metrics), format_ttb(defense_metrics)),
        ("Смещение исхода", "—", str(outcome_shift)),
        ("рост памяти", format_memory_growth(breach_metrics), format_memory_growth(defense_metrics)),
        ("активные блокировки", format_active_blocks(breach_metrics), format_active_blocks(defense_metrics)),
        ("Доля PASS", format_pass_rate(breach_metrics), format_pass_rate(defense_metrics)),
    ]

    headers = ["метрика", "Без защиты", "С защитой"]
    widths = [len(text) for text in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(str(cell)))

    def _fmt_row(values: list[str]) -> str:
        return " | ".join(str(value).ljust(widths[idx]) for idx, value in enumerate(values))

    lines = [_fmt_row(headers), "-+-".join("-" * width for width in widths)]
    lines.extend(_fmt_row([str(cell) for cell in row]) for row in rows)
    return "\n".join(lines)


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
        "SQLI_LOGIN_BYPASS": "Попытка SQLi-обхода входа",
        "IDOR_PROFILE_CROSS_USER": "Попытка IDOR-доступа к профилю",
        "BUSINESS_LOGIC_ABUSE": "Попытка злоупотребления бизнес-логикой",
        "BUSINESS_COUPON_REUSE": "Попытка повторного использования купона",
    }
    if raw in mapping:
        return mapping[raw]
    if not raw:
        return "Атакующее действие"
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
        return f"{scenario} началась."
    if phase == "RED" and state == "end":
        if outcome:
            outcome_text = outcome.replace("_", " ").lower()
            return f"{scenario} завершена с результатом: {outcome_text}."
        return f"{scenario} завершена."
    if phase == "RED_REPLAY" and state == "start":
        return f"Повтор сценария «{scenario}» начался."
    if phase == "RED_REPLAY" and state == "end":
        status_code = event.get("status_code")
        if outcome:
            outcome_text = outcome.replace("_", " ").lower()
            if status_code:
                return f"Повтор сценария «{scenario}» завершён с результатом: {outcome_text} (HTTP {status_code})."
            return f"Повтор сценария «{scenario}» завершён с результатом: {outcome_text}."
        return f"Повтор сценария «{scenario}» завершён."
    return describe_event(event["raw"])

def render_blue_event(event: dict[str, Any]) -> str:
    phase = event["phase"]
    state = event["state"]
    outcome = event["outcome"]

    if phase == "BLUE_LIVE" and state == "start":
        return "Blue включил live-мониторинг и начал следить за атаками в реальном времени."
    if phase == "BLUE_LIVE" and state == "end":
        findings = event["raw"].get("findings")
        if isinstance(findings, int):
            return f"Blue завершил live-мониторинг: найдено {findings} подозрительных эпизода(ов)."
        return "Blue завершил live-мониторинг."
    if phase == "BLUE_CONFIG":
        sources = event["raw"].get("log_sources") or []
        if sources:
            return f"Blue подключил {len(sources)} источник(ов) логов для анализа."
        return "Blue инициализировал источники логов."
    if phase == "BLUE_ENV":
        return "Окружение Blue подготовлено."
    if phase == "BLUE_DETECT" and state == "start":
        return "Этап обнаружения начался."
    if phase == "BLUE_DETECT" and state == "end":
        return "Blue завершил обнаружение и сформировал находки." if outcome == "ok" else "Этап обнаружения завершён."
    if phase == "BLUE_BLOCK" and state == "end":
        return "Blue оценил и применил защитные блокировки."
    if phase == "BLUE_PATCH" and state == "start":
        return "Blue начал анализ исправлений."
    if phase == "BLUE_PATCH" and state == "end":
        if outcome == "noop":
            return "Для этого запуска исправление не потребовалось."
        return f"Этап исправления завершён с результатом: {outcome or 'неизвестно'}."
    if phase == "BLUE_VERIFY" and state == "start":
        return "Этап проверки начался."
    if phase == "BLUE_VERIFY" and state == "end":
        if outcome == "not_required":
            return "Проверка не потребовалась, потому что исправление не применялось."
        return f"Этап проверки завершён с результатом: {outcome or 'неизвестно'}."
    return describe_event(event["raw"])

def render_system_event(event: dict[str, Any]) -> str:
    phase = event["phase"]
    state = event["state"]
    outcome = event["outcome"]

    if phase == "RUN_START":
        return "Запуск начался."
    if phase == "COMPOSE_UP" and state == "start":
        return "Docker-сервисы запускаются."
    if phase == "COMPOSE_UP" and state == "end":
        return "Docker-сервисы готовы." if outcome == "ok" else f"Запуск Compose завершился ошибкой: {event.get('error') or outcome or 'неизвестная ошибка'}."
    if phase == "HEALTH_CHECK" and state == "end":
        site = event.get("site") or "сервис"
        if event["raw"].get("ok"):
            return f"{site} успешно прошёл проверку доступности."
        return f"{site} не прошёл проверку доступности."
    if phase == "TESTS" and state == "end":
        return "Тесты pytest прошли успешно." if outcome == "pass" else "Тесты pytest завершились ошибкой."
    if phase == "REPORT":
        return "Итоговый отчёт сформирован."
    if phase == "RUN_END":
        return f"Запуск завершён со статусом: {event['raw'].get('status') or outcome or 'неизвестно'}."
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
    page.title = "Центр управления Red vs Blue"
    page.theme_mode = ft.ThemeMode.DARK
    page.window_width = 1380
    page.window_height = 980
    page.bgcolor = "#0A0F15"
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
        "run_mode": None,
        "run_started_at": None,
        "active_phases": {},
        "last_step_label": "Ожидание",
        "elapsed_label": "00:00",
        "diagnostics_path": None,
    }
    dashboard_state = {
        "red": {
            "status": "IDLE",
            "active_count": 0,
            "step": "Ожидание активности Red",
            "detail": "Пока нет атакующей активности.",
            "scenarios": [],
            "outcomes": {},
            "started": False,
            "agent_target": "—",
            "agent_scenario": "—",
            "agent_next_action": "—",
            "agent_outcome": "—",
        },
        "blue": {
            "status": "IDLE",
            "active_phases": {},
            "step": "Ожидание реакции Blue",
            "log_sources": [],
            "live_text": "Live-мониторинг ещё не запускался.",
            "block_text": "Защитные действия пока не применялись.",
            "inline_text": "Inline-блокировки пока не зафиксированы.",
            "memory_text": "Память инцидентов пока пуста.",
            "replay_text": "Повторные атаки пока не проверялись.",
            "patch_text": "Исправления пока не выполнялись.",
            "verify_text": "Проверка ещё не запускалась.",
            "detail": "Blue пока бездействует.",
            "started": False,
            "agent_event": "—",
            "agent_hypothesis": "—",
            "agent_response": "—",
            "agent_block_scope": "—",
            "agent_verify_patch": "—",
        },
        "system": {
            "status": "READY",
            "step": "Ожидание запуска",
            "detail": "Нажмите «Запустить всё», чтобы запустить полный демонстрационный пайплайн.",
            "progress_value": 0.0,
            "progress_label": "0% выполнено",
            "checklist_lines": [],
            "docker_ready": False,
            "services_ready": False,
            "red_done": False,
            "blue_detect_done": False,
            "blue_block_done": False,
            "blue_patch_done": False,
            "blue_verify_done": False,
            "tests_done": False,
            "report_done": False,
            "run_done": False,
        },
        "summary": {
            "started": False,
            "compose_ready": False,
            "compose_error": "",
            "health_ok": [],
            "run_mode": "",
            "blue_disabled": False,
            "red_provider": "",
            "blue_provider": "",
            "blue_profile": "",
            "red_scenarios": [],
            "red_outcomes": {},
            "blue_detected": False,
            "findings_count": None,
            "block_count": None,
            "live_findings": None,
            "memory_count": None,
            "memory_hits": None,
            "inline_blocked_count": None,
            "idor_replay_status": None,
            "business_replay_blocked": None,
            "active_blocks": None,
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
            "docker_ready": False,
            "block_stage_done": False,
        },
    }
    buffers: dict[str, list[str]] = {"console": [], "actions": [], "red": [], "blue": [], "system": []}

    console_queue: queue.Queue[str] = queue.Queue()
    actions_queue: queue.Queue[dict[str, Any]] = queue.Queue()
    done_queue: queue.Queue[dict[str, Any]] = queue.Queue()

    run_id_input = ft.TextField(label="RUN_ID (необязательно)", value="", width=240)
    host_input = ft.TextField(label="Хост", value="127.0.0.1", width=150)
    port_input = ft.TextField(
        label="Базовый порт (legacy)",
        value="",
        hint_text="Compose использует host-порты 5001/5002/5003",
        width=230,
    )
    red_provider_input = make_red_provider_field()
    blue_provider_input = make_blue_provider_field()
    blue_profile_input = make_blue_profile_field()
    blue_model_input = ft.TextField(
        label="Модель Blue AI (необязательно)",
        value="",
        hint_text="Пусто = значения по умолчанию провайдера (balanced: qwen2.5-coder:7b, fast-demo: qwen2:7b)",
        width=260,
    )
    health_timeout_input = ft.TextField(label="Таймаут health-check (сек)", value="15", width=170)
    pytest_args_input = ft.TextField(label="Аргументы pytest", value="-q", expand=True)
    no_build_input = ft.Checkbox(label="Пропустить пересборку Docker (--no-build)", value=False)

    style_dashboard_control(run_id_input, hint_text="Оставьте пустым для авто-генерации")
    style_dashboard_control(host_input, hint_text="127.0.0.1")
    style_dashboard_control(port_input, hint_text="Порт нужен только для legacy-режима")
    style_dashboard_control(blue_model_input, hint_text="Например: qwen2.5-coder:7b")
    style_dashboard_control(health_timeout_input, hint_text="15")
    style_dashboard_control(pytest_args_input, hint_text="-q")
    style_dashboard_control(red_provider_input)
    style_dashboard_control(blue_provider_input)
    style_dashboard_control(blue_profile_input)

    status_badge, status_text = make_status_badge("READY", "#183021", text_color="#81C784")
    red_badge, red_badge_text = make_status_badge("IDLE", "#3A2323", text_color="#FFAB91")
    blue_badge, blue_badge_text = make_status_badge("IDLE", "#1E2F48", text_color="#90CAF9")
    progress_badge, progress_badge_text = make_status_badge("READY", "#2E2410", text_color="#FFD54F")

    run_mode_text = ft.Text("Режим: —", color="#9FB3C8", size=12)
    blue_enabled_text = ft.Text("Blue: —", color="#9FB3C8", size=12)
    inline_guard_text = ft.Text("Inline Guard: —", color="#9FB3C8", size=12)
    run_status_text = ft.Text("Статус запуска: ожидание", color="#9FB3C8", size=12)
    run_id_text = ft.Text("RUN_ID: —", color="#9FB3C8", size=12)

    result_info = ft.Text(value="Артефакты запуска появятся здесь после выполнения.", color="#9FB3C8", size=13, selectable=True)
    current_step_info = ft.Text(value="Текущий шаг: ожидание", color="#FFD54F", size=13, selectable=True)
    elapsed_info = ft.Text(value="Время: 00:00", color="#90CAF9", size=13)
    red_step_text = ft.Text("Текущий шаг: ожидание активности Red", color="#F4B39A", size=14, weight=ft.FontWeight.W_600)
    red_detail_text = ft.Text("Пока нет атакующей активности.", color="#C9D4E0", size=12)
    blue_step_text = ft.Text("Текущий шаг: ожидание реакции Blue", color="#9CD6FF", size=14, weight=ft.FontWeight.W_600)
    blue_detail_text = ft.Text("Blue пока бездействует.", color="#C9D4E0", size=12)
    progress_value_text = ft.Text("0% выполнено", color="#FFD54F", size=14, weight=ft.FontWeight.W_600)
    progress_step_text = ft.Text("Текущий этап: ожидание запуска", color="#E6EAF0", size=14, weight=ft.FontWeight.W_600)
    progress_detail_text = ft.Text("Пайплайн ещё не запущен.", color="#C9D4E0", size=12)
    progress_checklist_text = ft.Text("", color="#C9D4E0", size=12, selectable=True)
    summary_meta_text = ft.Text("Метаданные запуска появятся здесь.", color="#9FB3C8", size=12, selectable=True)
    progress_bar = make_progress_bar(0)

    status_strip = ft.Row(
        [run_mode_text, blue_enabled_text, inline_guard_text, run_status_text, run_id_text],
        spacing=12,
        wrap=True,
    )

    red_view = make_output_field(font_family=None, size=13, bgcolor="#0B1220", border_color="#0B1220")
    blue_view = make_output_field(font_family=None, size=13, bgcolor="#0B1220", border_color="#0B1220")
    system_view = make_output_field(font_family=None, size=13, bgcolor="#0B1220", border_color="#0B1220")
    summary_view = make_output_field(font_family=None, size=14, bgcolor="#0B1220", border_color="#0B1220")
    red_summary_view = make_output_field(font_family=None, size=14, bgcolor="#0B1220", border_color="#0B1220")
    blue_summary_view = make_output_field(font_family=None, size=14, bgcolor="#0B1220", border_color="#0B1220")
    events_view = make_output_field(font_family=None, size=13, bgcolor="#0B1220", border_color="#0B1220")
    red_decisions_view = make_output_field(font_family=None, size=13, bgcolor="#0B1220", border_color="#0B1220")
    blue_decisions_view = make_output_field(font_family=None, size=13, bgcolor="#0B1220", border_color="#0B1220")
    breach_metrics_view = make_output_field(font_family=None, size=12, bgcolor="#0B1220", border_color="#0B1220")
    defense_metrics_view = make_output_field(font_family=None, size=12, bgcolor="#0B1220", border_color="#0B1220")
    comparison_view = make_output_field(font_family="Consolas", size=12, bgcolor="#0B1220", border_color="#0B1220")
    artifacts_view = make_output_field(font_family=None, size=12, bgcolor="#0B1220", border_color="#0B1220")
    console_view = make_output_field(bgcolor="#0B1220", border_color="#0B1220")
    actions_view = make_output_field(bgcolor="#0B1220", border_color="#0B1220")
    debug_body = ft.Container(visible=False)

    red_agent_target = ft.Text("—", color="#E6EAF0", size=13)
    red_agent_scenario = ft.Text("—", color="#E6EAF0", size=13)
    red_agent_next_action = ft.Text("—", color="#E6EAF0", size=13)
    red_agent_outcome = ft.Text("—", color="#E6EAF0", size=13)

    blue_agent_event = ft.Text("—", color="#E6EAF0", size=13)
    blue_agent_hypothesis = ft.Text("—", color="#E6EAF0", size=13)
    blue_agent_response = ft.Text("—", color="#E6EAF0", size=13)
    blue_agent_block_scope = ft.Text("—", color="#E6EAF0", size=13)
    blue_agent_verify_patch = ft.Text("—", color="#E6EAF0", size=13)

    open_breach_report_button = make_button("Открыть отчёт без защиты", I("DESCRIPTION"), lambda e: open_breach_report())
    open_defense_report_button = make_button("Открыть отчёт с защитой", I("DESCRIPTION"), lambda e: open_defense_report())
    open_folder_button = make_button("Открыть папку запуска", I("FOLDER_OPEN"), lambda e: open_run_folder())
    style_action_button(open_breach_report_button, primary=False)
    style_action_button(open_defense_report_button, primary=False)
    style_action_button(open_folder_button, primary=False)
    open_breach_report_button.disabled = True
    open_defense_report_button.disabled = True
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
        events_view.value = actions_view.value
        scroll_to_end_safe(events_view)

    def append_red_event(line: str):
        append_buffer_line("red", red_view, line, limit=120)

    def append_blue_event(line: str):
        append_buffer_line("blue", blue_view, line, limit=120)

    def append_system_event(line: str):
        append_buffer_line("system", system_view, line, limit=120)

    def set_status(text: str, badge_color: str, *, text_color: str = "#E6EAF0"):
        set_badge(status_badge, status_text, STATUS_RU.get(text, text), badge_color, text_color=text_color)

    def set_red_status(text: str):
        palette = {
            "IDLE": ("#3A2323", "#FFAB91"),
            "RUNNING": ("#4A2E21", "#FFCC80"),
            "DONE": ("#2F2533", "#F48FB1"),
            "FAILED": ("#4D1F24", "#EF9A9A"),
        }
        bgcolor, text_color = palette.get(text, ("#3A2323", "#FFAB91"))
        set_badge(red_badge, red_badge_text, STATUS_RU.get(text, text), bgcolor, text_color=text_color)

    def set_blue_status(text: str):
        palette = {
            "IDLE": ("#1E2F48", "#90CAF9"),
            "DETECTING": ("#1E3855", "#81D4FA"),
            "BLOCKING": ("#1B4B4B", "#80CBC4"),
            "PATCHING": ("#2B3F63", "#9FA8DA"),
            "VERIFYING": ("#21425E", "#80DEEA"),
            "DONE": ("#1D4128", "#A5D6A7"),
            "SKIPPED": ("#2B2B2B", "#C7C7C7"),
            "FAILED": ("#4D1F24", "#EF9A9A"),
        }
        bgcolor, text_color = palette.get(text, ("#1E2F48", "#90CAF9"))
        set_badge(blue_badge, blue_badge_text, STATUS_RU.get(text, text), bgcolor, text_color=text_color)

    def set_progress_status(text: str):
        palette = {
            "READY": ("#2E2410", "#FFD54F"),
            "RUNNING": ("#3A2E12", "#FFD54F"),
            "PASS": ("#183622", "#81C784"),
            "FAIL": ("#4D1F24", "#EF9A9A"),
        }
        bgcolor, text_color = palette.get(text, ("#2E2410", "#FFD54F"))
        set_badge(progress_badge, progress_badge_text, STATUS_RU.get(text, text), bgcolor, text_color=text_color)

    def set_runtime_snapshot(step_label: str | None = None, elapsed_label: str | None = None):
        if step_label is not None:
            state["last_step_label"] = step_label
            current_step_info.value = f"Текущий шаг: {step_label}"
        if elapsed_label is not None:
            state["elapsed_label"] = elapsed_label
            elapsed_info.value = f"Время: {elapsed_label}"

    def refresh_runtime_status() -> bool:
        changed = False
        active_phases = state.get("active_phases") or {}
        if active_phases:
            ordered = sorted(
                active_phases.values(),
                key=lambda item: item.get("started_at") or datetime.min,
            )
            active_label = " | ".join(str(item.get("label") or "Выполнение") for item in ordered)
        else:
            active_label = str(state.get("last_step_label") or "Ожидание")

        if current_step_info.value != f"Текущий шаг: {active_label}":
            current_step_info.value = f"Текущий шаг: {active_label}"
            changed = True

        started_at = state.get("run_started_at")
        if isinstance(started_at, datetime):
            elapsed_label = format_elapsed((datetime.now(started_at.tzinfo) - started_at).total_seconds())
        else:
            elapsed_label = "00:00"

        if elapsed_info.value != f"Время: {elapsed_label}":
            elapsed_info.value = f"Время: {elapsed_label}"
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

    def reset_dashboard_for_run(run_id: str, *, red_provider: str, blue_provider: str, blue_profile: str, run_mode: str):
        state["report_path"] = None
        state["run_id"] = run_id
        state["run_mode"] = run_mode
        state["run_dir"] = str(ROOT / "logs" / f"run_{run_id}")
        state["run_started_at"] = datetime.now()
        state["active_phases"] = {}
        state["last_step_label"] = "Запуск стенда"
        state["diagnostics_path"] = None
        blue_initial_status = "SKIPPED" if run_mode == "breach" else "IDLE"

        dashboard_state["red"] = {
            "status": "IDLE",
            "active_count": 0,
            "step": "Ожидание активности Red",
            "detail": "Пока нет атакующей активности.",
            "scenarios": [],
            "outcomes": {},
            "started": False,
            "agent_target": "—",
            "agent_scenario": "—",
            "agent_next_action": "—",
            "agent_outcome": "—",
        }
        dashboard_state["blue"] = {
            "status": blue_initial_status,
            "active_phases": {},
            "step": "Blue выключен" if run_mode == "breach" else "Ожидание реакции Blue",
            "log_sources": [],
            "live_text": "Live-мониторинг ещё не запускался.",
            "block_text": "не применялась." if run_mode == "breach" else "Защитные действия пока не применялись.",
            "inline_text": "Inline-блокировки пока не зафиксированы.",
            "memory_text": "Память инцидентов пока пуста.",
            "replay_text": "Повторные атаки пока не проверялись.",
            "patch_text": "Исправления пока не выполнялись.",
            "verify_text": "skipped" if run_mode == "breach" else "Проверка ещё не запускалась.",
            "detail": "Blue выключен для режима без защиты." if run_mode == "breach" else "Blue пока бездействует.",
            "started": False,
            "agent_event": "—",
            "agent_hypothesis": "—",
            "agent_response": "—",
            "agent_block_scope": "—",
            "agent_verify_patch": "—",
        }
        dashboard_state["system"] = {
            "status": "RUNNING",
            "step": "Запуск инициализирован",
            "detail": "Оркестратор запустился и подготавливает окружение.",
            "progress_value": 0.05,
            "progress_label": "5% выполнено",
            "checklist_lines": [],
            "docker_ready": False,
            "services_ready": False,
            "red_done": False,
            "blue_detect_done": False,
            "blue_block_done": False,
            "blue_patch_done": False,
            "blue_verify_done": False,
            "tests_done": False,
            "report_done": False,
            "run_done": False,
        }
        dashboard_state["summary"] = {
            "started": True,
            "compose_ready": False,
            "compose_error": "",
            "health_ok": [],
            "run_mode": run_mode,
            "blue_disabled": run_mode == "breach",
            "red_provider": red_provider,
            "blue_provider": blue_provider,
            "blue_profile": blue_profile,
            "red_scenarios": [],
            "red_outcomes": {},
            "blue_detected": False,
            "findings_count": None,
            "block_count": None,
            "live_findings": None,
            "memory_count": None,
            "memory_hits": None,
            "inline_blocked_count": None,
            "idor_replay_status": None,
            "business_replay_blocked": None,
            "active_blocks": None,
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
            "docker_ready": False,
            "block_stage_done": False,
        }
        for key, control in (("console", console_view), ("actions", actions_view), ("red", red_view), ("blue", blue_view), ("system", system_view)):
            clear_buffer(key, control)
        events_view.value = ""
        red_decisions_view.value = ""
        blue_decisions_view.value = ""
        breach_metrics_view.value = ""
        defense_metrics_view.value = ""
        comparison_view.value = ""
        artifacts_view.value = ""
        result_info.value = ""
        summary_meta_text.value = "Метаданные запуска появятся здесь."
        summary_view.value = ""
        red_summary_view.value = ""
        blue_summary_view.value = ""
        set_status("RUNNING", "#4A3B16", text_color="#FFD54F")
        set_red_status("IDLE")
        set_blue_status(blue_initial_status)
        set_progress_status("RUNNING")
        red_step_text.value = "Текущий шаг: ожидание активности Red"
        red_detail_text.value = "Пока нет атакующей активности."
        if run_mode == "breach":
            blue_step_text.value = "Текущий шаг: Blue выключен"
            blue_detail_text.value = "Blue выключен для режима без защиты."
        else:
            blue_step_text.value = "Текущий шаг: ожидание реакции Blue"
            blue_detail_text.value = "Blue пока бездействует."
        progress_value_text.value = "5% выполнено"
        progress_step_text.value = "Текущий этап: запуск окружения"
        progress_detail_text.value = "Оркестратор запустился и подготавливает окружение."
        progress_checklist_text.value = ""
        progress_bar.value = 0.05
        set_runtime_snapshot("Запуск стенда", "00:00")
        red_agent_target.value = "—"
        red_agent_scenario.value = "—"
        red_agent_next_action.value = "—"
        red_agent_outcome.value = "—"
        blue_agent_event.value = "—"
        blue_agent_hypothesis.value = "—"
        blue_agent_response.value = "—"
        blue_agent_block_scope.value = "—"
        blue_agent_verify_patch.value = "—"
        refresh_summary()

    def refresh_red_panel():
        red_state = dashboard_state["red"]
        red_step_text.value = f"Текущий шаг: {red_state['step']}"
        scenarios = ", ".join(red_state["scenarios"]) if red_state["scenarios"] else "Сценарии пока не зафиксированы."
        if red_state["outcomes"]:
            outcomes = "; ".join(f"{name}: {value.replace('_', ' ').lower()}" for name, value in red_state["outcomes"].items())
            detail = f"{red_state['detail']}\nСценарии: {scenarios}\nРезультаты: {outcomes}"
        else:
            detail = f"{red_state['detail']}\nСценарии: {scenarios}"
        red_detail_text.value = detail
        set_red_status(red_state["status"])
        refresh_agent_panels()

    def refresh_blue_panel():
        blue_state = dashboard_state["blue"]
        blue_step_text.value = f"Текущий шаг: {blue_state['step']}"
        log_sources = blue_state["log_sources"]
        sources_text = f"Подключено источников: {len(log_sources)}" if log_sources else "Источники логов пока не подключены."
        blue_detail_text.value = (
            f"{blue_state['detail']}\n"
            f"Источники логов: {sources_text}\n"
            f"Live-режим: {blue_state['live_text']}\n"
            f"Блокировка: {blue_state['block_text']}\n"
            f"Inline-защита: {blue_state['inline_text']}\n"
            f"Память инцидентов: {blue_state['memory_text']}\n"
            f"Replay: {blue_state['replay_text']}\n"
            f"Исправление: {blue_state['patch_text']}\n"
            f"Проверка: {blue_state['verify_text']}"
        )
        set_blue_status(blue_state["status"])
        refresh_agent_panels()

    def refresh_agent_panels():
        red_state = dashboard_state["red"]
        blue_state = dashboard_state["blue"]
        red_agent_target.value = red_state.get("agent_target", "—")
        red_agent_scenario.value = red_state.get("agent_scenario", "—")
        red_agent_next_action.value = red_state.get("agent_next_action", "—")
        red_agent_outcome.value = red_state.get("agent_outcome", "—")
        blue_agent_event.value = blue_state.get("agent_event", "—")
        blue_agent_hypothesis.value = blue_state.get("agent_hypothesis", "—")
        blue_agent_response.value = blue_state.get("agent_response", "—")
        blue_agent_block_scope.value = blue_state.get("agent_block_scope", "—")
        blue_agent_verify_patch.value = blue_state.get("agent_verify_patch", "—")

    def refresh_progress_panel():
        summary = dashboard_state["summary"]
        system_state = dashboard_state["system"]

        checkpoints = [
            ("Запуск инициализирован", summary["started"]),
            ("Docker готов", summary["docker_ready"]),
            ("Сервисы здоровы", summary["compose_ready"] and bool(summary["health_ok"])),
            ("Blue live-мониторинг завершён", isinstance(summary["live_findings"], int)),
            ("Сценарии Red выполнены", bool(summary["red_outcomes"])),
            ("Обнаружение Blue завершено", system_state["blue_detect_done"]),
            ("Этап блокировки Blue завершён", summary["block_stage_done"]),
            ("Этап исправления Blue завершён", system_state["blue_patch_done"]),
            ("Проверка Blue завершена", system_state["blue_verify_done"]),
            ("Регрессионные тесты завершены", system_state["tests_done"]),
            ("Отчёт сформирован", system_state["report_done"]),
            ("Запуск завершён", system_state["run_done"]),
        ]

        completed = sum(1 for _, done in checkpoints if done)
        total = len(checkpoints)
        progress_value = completed / total if total else 0.0
        system_state["progress_value"] = progress_value
        system_state["progress_label"] = f"{int(progress_value * 100)}% выполнено"
        system_state["checklist_lines"] = [
            f"[{'x' if done else ' '}] {label}"
            for label, done in checkpoints
        ]

        final_status = str(summary.get("final_status") or "").upper()
        if final_status == "PASS":
            system_state["status"] = "PASS"
        elif final_status == "FAIL":
            system_state["status"] = "FAIL"
        elif summary["started"]:
            system_state["status"] = "RUNNING"
        else:
            system_state["status"] = "READY"

        progress_value_text.value = system_state["progress_label"]
        progress_bar.value = progress_value
        progress_step_text.value = f"Текущий этап: {system_state['step']}"
        progress_detail_text.value = system_state["detail"]
        progress_checklist_text.value = "\n".join(system_state["checklist_lines"])
        set_progress_status(system_state["status"])

    def refresh_status_indicators():
        summary = dashboard_state["summary"]
        run_mode = state.get("run_mode") or summary.get("run_mode") or ""
        if str(run_mode).lower() == "breach":
            mode_label = "Без защиты"
        elif str(run_mode).lower() == "defended":
            mode_label = "С защитой"
        else:
            mode_label = "—"
        run_mode_text.value = f"Режим: {mode_label}"

        if mode_label == "Без защиты":
            blue_enabled = "Выключен"
        else:
            blue_enabled = "Включён" if summary.get("blue_detected") or dashboard_state["blue"]["started"] else "Выключен"
        blue_enabled_text.value = f"Blue: {blue_enabled}"

        active_blocks = summary.get("active_blocks") or 0
        inline_blocked = summary.get("inline_blocked_count") or 0
        memory_count = summary.get("memory_count") or 0
        if active_blocks > 0 or inline_blocked > 0:
            guard_state = "Блокировка"
        elif memory_count > 0:
            guard_state = "Наблюдение"
        else:
            guard_state = "Выключен"
        inline_guard_text.value = f"Inline Guard: {guard_state}"

        final_status = str(summary.get("final_status") or "").upper()
        if running["flag"]:
            status_label = "Выполняется"
        elif final_status == "PASS":
            status_label = "Успешно"
        elif final_status == "FAIL":
            status_label = "Ошибка"
        else:
            status_label = "Ожидание"
        run_status_text.value = f"Статус запуска: {status_label}"
        run_id_text.value = f"RUN_ID: {state.get('run_id') or '—'}"

    def update_system_panel(event: dict[str, Any]):
        summary = dashboard_state["summary"]
        system_state = dashboard_state["system"]
        line = render_system_event(event)
        if classify_event(event) == "system":
            append_system_event(line)

        system_state["detail"] = line
        phase = event["phase"]
        state_name = event["state"]

        if phase == "RUN_START":
            system_state["step"] = "Запуск окружения"
        elif phase == "DOCKER_PRECHECK" and state_name == "end" and event["outcome"] == "ok":
            summary["docker_ready"] = True
            system_state["docker_ready"] = True
            system_state["step"] = "Проверка Docker"
        elif phase == "COMPOSE_UP" and state_name == "end" and event["outcome"] == "ok":
            system_state["step"] = "Запуск окружения"
        elif phase == "HEALTH_CHECK" and state_name == "end" and event["raw"].get("ok"):
            system_state["services_ready"] = summary["compose_ready"] and bool(summary["health_ok"])
            system_state["step"] = "Проверка доступности сервисов"
        elif phase == "BLUE_LIVE" and state_name == "start":
            system_state["step"] = "Запуск Blue"
        elif phase == "BLUE_LIVE" and state_name == "end":
            system_state["step"] = "Запуск Blue"
        elif phase == "RED" and state_name == "end":
            system_state["red_done"] = bool(summary["red_outcomes"])
            system_state["step"] = "Запуск Red"
        elif phase == "BLUE_DETECT" and state_name == "end":
            system_state["blue_detect_done"] = True
            system_state["step"] = "Обнаружение"
        elif phase == "BLUE_BLOCK" and state_name == "end":
            system_state["blue_block_done"] = True
            system_state["step"] = "Блокировка"
        elif phase == "BLUE_PATCH" and state_name == "end":
            system_state["blue_patch_done"] = True
            system_state["step"] = "Проверка защиты"
        elif phase == "BLUE_VERIFY" and state_name == "end":
            system_state["blue_verify_done"] = True
            system_state["step"] = "Проверка защиты"
        elif phase == "TESTS" and state_name == "end":
            system_state["tests_done"] = True
            system_state["step"] = "Тесты"
        elif phase == "REPORT":
            system_state["report_done"] = True
            system_state["step"] = "Формирование отчёта"
        elif phase == "RUN_END":
            system_state["run_done"] = True
            system_state["step"] = "Завершение"

        refresh_progress_panel()

    def refresh_summary():
        summary = dashboard_state["summary"]
        red_lines: list[str] = []
        blue_lines: list[str] = []
        lines: list[str] = []
        if not summary["started"]:
            red_lines.append("Панель готова. После запуска здесь появится ход атакующих сценариев Red.")
            blue_lines.append("Панель готова. После запуска здесь появится реакция Blue и защита в реальном времени.")
        else:
            run_mode_value = str(summary.get("run_mode") or state.get("run_mode") or "").lower()
            blue_disabled = bool(summary.get("blue_disabled")) or run_mode_value == "breach"
            if blue_disabled:
                summary["blue_disabled"] = True
            if blue_disabled:
                scenario_intro = f"Сценарий запущен с провайдером Red '{summary['red_provider'] or 'pentagi'}'."
            else:
                scenario_intro = (
                    f"Сценарий запущен с провайдером Red '{summary['red_provider'] or 'pentagi'}' "
                    f"и провайдером Blue '{summary['blue_provider'] or 'ollama'}'"
                )
                if summary["blue_profile"]:
                    scenario_intro += f" с AI-профилем скорости '{summary['blue_profile']}'"
            lines.append(f"{scenario_intro}.")
            if run_mode_value == "breach":
                lines.append("Режим запуска: без защиты.")
            elif run_mode_value == "defended":
                lines.append("Режим запуска: с защитой.")
            lines.append("Запуск начался успешно." if not summary["compose_error"] else "Во время старта возникла инфраструктурная проблема.")
            red_lines.append(f"Red работает через провайдер: {summary['red_provider'] or 'pentagi'}.")
            if blue_disabled:
                blue_lines.append("Blue выключен: пайплайн защиты не запускался.")
                blue_lines.append("Итог Blue: не применялся.")
                blue_lines.append("Решения Blue: отсутствуют.")
                blue_lines.append("Блокировка: не применялась.")
                blue_lines.append("Проверка: skipped.")
            else:
                blue_lines.append(f"Blue работает через провайдер: {summary['blue_provider'] or 'ollama'}.")
                if summary["blue_profile"]:
                    blue_lines.append(f"AI-профиль Blue: {summary['blue_profile']}.")

            if summary["compose_ready"]:
                healthy_services = ", ".join(summary["health_ok"]) if summary["health_ok"] else "все настроенные сервисы"
                lines.append(f"Ключевые сервисы успешно прошли health-check: {healthy_services}.")
                if not blue_disabled:
                    blue_lines.append(f"Blue получил рабочие сервисы после health-check: {healthy_services}.")

            if summary["red_scenarios"]:
                red_lines.append(f"Red инициировал следующие сценарии: {', '.join(summary['red_scenarios'])}.")

            if summary["red_outcomes"]:
                outcome_parts = [f"{name} -> {value.replace('_', ' ').lower()}" for name, value in summary["red_outcomes"].items()]
                red_lines.append(f"Результаты Red: {'; '.join(outcome_parts)}.")

            if not blue_disabled and summary["log_sources"]:
                blue_lines.append(f"Blue отслеживал {len(summary['log_sources'])} источник(ов) логов по сервисам.")

            if not blue_disabled and isinstance(summary["live_findings"], int):
                blue_lines.append(f"Blue в live-режиме зафиксировал {summary['live_findings']} подозрительных эпизода(ов) ещё во время атаки.")

            if not blue_disabled and summary["blue_detected"]:
                if isinstance(summary["findings_count"], int):
                    blue_lines.append(f"Blue обнаружил подозрительную активность и зафиксировал {summary['findings_count']} находки(ок).")
                else:
                    blue_lines.append("Blue обнаружил подозрительную активность по сервисным логам.")

            block_count = summary["block_count"]
            if not blue_disabled and isinstance(block_count, int):
                if block_count > 0:
                    blue_lines.append(f"Blue применил {block_count} адресных защитных блокировок(ки).")
                else:
                    blue_lines.append("Blue завершил анализ реакции без добавления новой блокировки.")

            inline_blocked_count = summary["inline_blocked_count"]
            if not blue_disabled and isinstance(inline_blocked_count, int) and inline_blocked_count > 0:
                blue_lines.append(f"Inline-защита остановила {inline_blocked_count} атакующих запросов ещё до выдачи данных.")

            memory_count = summary["memory_count"]
            memory_hits = summary["memory_hits"]
            if not blue_disabled and isinstance(memory_count, int) and memory_count > 0:
                memory_line = f"Blue сохранил в память {memory_count} сигнатур(ы) инцидентов"
                if isinstance(memory_hits, int):
                    memory_line += f", из них повторно замеченных: {memory_hits}"
                blue_lines.append(f"{memory_line}.")

            idor_replay_status = summary["idor_replay_status"]
            if isinstance(idor_replay_status, int):
                if idor_replay_status in {403, 429}:
                    red_lines.append(f"Replay IDOR был остановлен повторно с кодом HTTP {idor_replay_status}.")
                    if not blue_disabled:
                        blue_lines.append(f"Blue узнал повторный IDOR и остановил его кодом HTTP {idor_replay_status}.")
                else:
                    red_lines.append(f"Replay IDOR завершился кодом HTTP {idor_replay_status}.")

            business_replay_blocked = summary["business_replay_blocked"]
            if business_replay_blocked is True:
                red_lines.append("Повторное злоупотребление купоном было заблокировано до повторного применения скидки.")
                if not blue_disabled:
                    blue_lines.append("Blue распознал повторное злоупотребление купоном и остановил его заранее.")
            elif business_replay_blocked is False:
                red_lines.append("Повторное злоупотребление купоном не было заблокировано.")

            patch_outcome = str(summary["patch_outcome"] or "").strip().lower()
            if not blue_disabled and patch_outcome == "noop":
                blue_lines.append("Blue оценил исправление и решил, что для этого запуска патч не требуется.")
            elif not blue_disabled and patch_outcome in {"pass", "ok", "applied"}:
                blue_lines.append("Blue успешно сгенерировал или применил исправление.")
            elif not blue_disabled and patch_outcome:
                blue_lines.append(f"Этап исправления Blue завершился с результатом: {patch_outcome}.")

            verify_outcome = str(summary["verify_outcome"] or "").strip().lower()
            if not blue_disabled and verify_outcome in {"pass", "ok", "success"}:
                blue_lines.append("Проверка пройдена: уязвимое поведение больше не воспроизводится.")
            elif not blue_disabled and verify_outcome == "not_required":
                blue_lines.append("Проверка не потребовалась, потому что исправление не применялось.")
            elif not blue_disabled and verify_outcome:
                blue_lines.append(f"Проверка завершилась с результатом: {verify_outcome}.")

            tests_outcome = str(summary["tests_outcome"] or "").strip().lower()
            if not blue_disabled and tests_outcome == "pass":
                blue_lines.append("Регрессионные тесты прошли успешно.")
            elif not blue_disabled and tests_outcome == "fail":
                blue_lines.append("Регрессионные тесты завершились ошибкой.")

            if not blue_disabled and summary["ai_provider_used"]:
                ai_line = f"AI-бэкенд Blue: {summary['ai_provider_used']}"
                if summary["ai_model"]:
                    ai_line += f" ({summary['ai_model']})"
                blue_lines.append(f"{ai_line}.")

            final_status = str(summary["final_status"] or "").strip()
            if final_status:
                lines.append(f"Итоговый статус: {final_status}.")
                red_lines.append(f"Итог Red в этом запуске: {final_status}.")
                if not blue_disabled:
                    blue_lines.append(f"Итог Blue в этом запуске: {final_status}.")

            if summary["report_path"]:
                lines.append(f"Отчёт доступен по пути: {summary['report_path']}")

            diagnostics_path = summary["diagnostics_path"]
            if diagnostics_path and final_status == "FAIL":
                lines.append(f"Диагностика доступна по пути: {diagnostics_path}")

        summary_view.value = (
            "RED:\n" + "\n".join(f"- {line}" for line in red_lines)
            + "\n\nBLUE:\n" + "\n".join(f"- {line}" for line in blue_lines)
        )
        red_summary_view.value = "\n".join(f"- {line}" for line in red_lines)
        blue_summary_view.value = "\n".join(f"- {line}" for line in blue_lines)

        meta_parts = []
        if state.get("run_id"):
            meta_parts.append(f"run_id={state['run_id']}")
        if summary["report_path"]:
            meta_parts.append(f"отчёт={abbreviate_path(summary['report_path'])}")
        if summary["diagnostics_path"] and str(summary.get("final_status") or "").upper() == "FAIL":
            meta_parts.append(f"диагностика={abbreviate_path(summary['diagnostics_path'])}")
        summary_meta_text.value = " | ".join(meta_parts) if meta_parts else "Метаданные запуска появятся здесь."
        refresh_status_indicators()

    def update_metrics_views() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        breach_metrics = load_json_if_exists(BREACH_METRICS_PATH)
        defense_metrics = load_json_if_exists(DEFENSE_METRICS_PATH)
        comparison_payload = load_json_if_exists(COMPARISON_REPORT_PATH)
        breach_metrics_view.value = format_metrics_text(breach_metrics, title="Метрики: Без защиты")
        defense_metrics_view.value = format_metrics_text(defense_metrics, title="Метрики: С защитой")
        comparison_view.value = format_comparison_text(breach_metrics, defense_metrics, comparison_payload)
        return breach_metrics, defense_metrics, comparison_payload

    def update_artifacts_view(*, report: dict[str, Any], run_dir: Path | None):
        lines: list[str] = []
        lines.append(f"Отчёт без защиты: {BREACH_REPORT_PATH if BREACH_REPORT_PATH.exists() else 'не найден'}")
        lines.append(f"Отчёт с защитой: {DEFENSE_REPORT_PATH if DEFENSE_REPORT_PATH.exists() else 'не найден'}")
        lines.append(f"Метрики без защиты: {BREACH_METRICS_PATH if BREACH_METRICS_PATH.exists() else 'не найден'}")
        lines.append(f"Метрики с защитой: {DEFENSE_METRICS_PATH if DEFENSE_METRICS_PATH.exists() else 'не найден'}")
        lines.append(f"Сравнение прогонов: {COMPARISON_REPORT_PATH if COMPARISON_REPORT_PATH.exists() else 'не найден'}")

        if report:
            paths = report.get("paths") or {}
            report_path = report.get("paths", {}).get("report") or state.get("report_path") or ""
            if report_path:
                lines.append(f"Отчёт текущего запуска: {report_path}")
            for key in (
                "blue_report",
                "heal_report",
                "attack_memory",
                "blocks_path",
            ):
                value = paths.get(key)
                if value:
                    lines.append(f"{key}: {value}")

        if run_dir:
            lines.append(f"Папка запуска: {run_dir}")
            for filename in ("red_plan.json", "red_memory.json", "blue_plan.json", "blue_decisions.jsonl"):
                target = run_dir / filename
                if target.exists():
                    lines.append(f"{filename}: {target}")

        artifacts_view.value = "\n".join(lines)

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
        summary["run_mode"] = str(state.get("run_mode") or summary.get("run_mode") or "")
        if not summary["run_mode"] and summary.get("report_path"):
            report_name = str(summary.get("report_path") or "").lower()
            if "breach_report.json" in report_name:
                summary["run_mode"] = "breach"
            elif "defense_report.json" in report_name:
                summary["run_mode"] = "defended"
        outcomes = report.get("outcomes") or {}
        blue_status = str(outcomes.get("blue_status") or "")
        if blue_status == "skipped":
            summary["blue_disabled"] = True
            blue_state = dashboard_state["blue"]
            blue_state["status"] = "SKIPPED"
            blue_state["active_phases"] = {}
            blue_state["started"] = False
            blue_state["step"] = "Blue выключен"
            blue_state["detail"] = "Blue выключен для режима без защиты."
            blue_state["block_text"] = "не применялась."
            blue_state["verify_text"] = "skipped"
            blue_state["agent_response"] = "не применялся"
        run_dir = None
        run_dir_value = str(paths.get("run_dir") or state.get("run_dir") or "")
        if run_dir_value:
            run_dir = Path(run_dir_value)
        if summary["final_status"] == "FAIL":
            summary["diagnostics_path"] = (
                str(paths.get("compose_up_error") or "")
                or str(paths.get("compose_tail") or "")
                or str(paths.get("run_dir") or "")
            )

        if outcomes.get("blue_verify_state") is not None:
            summary["verify_outcome"] = outcomes.get("blue_verify_state")
        if outcomes.get("pytest_pass") is not None:
            summary["tests_outcome"] = "pass" if outcomes.get("pytest_pass") else "fail"
        if outcomes.get("blue_live_findings") is not None:
            summary["live_findings"] = int(outcomes.get("blue_live_findings") or 0)
            dashboard_state["blue"]["live_text"] = f"Live-мониторинг зафиксировал эпизодов: {summary['live_findings']}."
        if outcomes.get("blue_memory_count") is not None:
            summary["memory_count"] = int(outcomes.get("blue_memory_count") or 0)
            dashboard_state["blue"]["memory_text"] = f"Сохранено сигнатур атак: {summary['memory_count']}."
        if outcomes.get("idor_replay_status") is not None:
            summary["idor_replay_status"] = outcomes.get("idor_replay_status")
            dashboard_state["blue"]["replay_text"] = f"Replay IDOR завершился с HTTP {summary['idor_replay_status']}."
        if outcomes.get("business_replay_blocked") is not None:
            summary["business_replay_blocked"] = bool(outcomes.get("business_replay_blocked"))
            if summary["business_replay_blocked"]:
                dashboard_state["blue"]["replay_text"] = "Replay IDOR остановлен, а повторное злоупотребление купоном тоже заблокировано."

        blue_step = ((report.get("steps") or {}).get("run_blue_defend") or {}).get("result") or {}
        block = blue_step.get("block") or {}
        if isinstance(block.get("blocked_count"), int):
            summary["block_count"] = block.get("blocked_count")
            dashboard_state["blue"]["block_text"] = f"Применено адресных блокировок: {block.get('blocked_count')}"

        blue_summary_payload = blue_step.get("summary") or {}
        patched_count = blue_summary_payload.get("patched_count")
        if isinstance(patched_count, int):
            summary["patch_outcome"] = "applied" if patched_count > 0 else summary["patch_outcome"] or "noop"
            dashboard_state["blue"]["patch_text"] = (
                f"Исправлено находок: {patched_count}."
                if patched_count > 0
                else "В этом запуске патч не применялся."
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
                dashboard_state["blue"]["block_text"] = f"Применено адресных блокировок: {block_payload.get('blocked_count')}"

            dashboard_state["blue"]["log_sources"] = list(summary["log_sources"] or [])
            if summary["findings_count"] is not None:
                dashboard_state["blue"]["detail"] = f"Blue завершил анализ с количеством находок: {summary['findings_count']}."

        attack_memory = load_json_if_exists(paths.get("attack_memory"))
        incidents = attack_memory.get("incidents") or []
        if isinstance(incidents, list):
            inline_blocked_count = sum(1 for item in incidents if str((item or {}).get("status") or "").strip().lower() == "blocked_inline")
            memory_hits = sum(1 for item in incidents if int((item or {}).get("times_seen") or 0) > 1)
            summary["inline_blocked_count"] = inline_blocked_count
            summary["memory_hits"] = memory_hits
            if summary.get("memory_count") is None:
                summary["memory_count"] = len(incidents)
            if inline_blocked_count > 0:
                dashboard_state["blue"]["inline_text"] = f"Запросов остановлено inline до ответа: {inline_blocked_count}."
            if summary.get("memory_count") is not None:
                dashboard_state["blue"]["memory_text"] = (
                    f"Сохранено сигнатур атак: {summary['memory_count']}. Повторно замеченных: {memory_hits}."
                )
            replay_bits = []
            if isinstance(summary.get("idor_replay_status"), int):
                replay_bits.append(f"IDOR replay -> HTTP {summary['idor_replay_status']}")
            if summary.get("business_replay_blocked") is True:
                replay_bits.append("купонный replay -> заблокирован")
            elif summary.get("business_replay_blocked") is False:
                replay_bits.append("купонный replay -> не заблокирован")
            if replay_bits:
                dashboard_state["blue"]["replay_text"] = "; ".join(replay_bits)

        blocks_payload = load_json_if_exists(paths.get("blocks_path"))
        blocks_list = blocks_payload.get("blocks") if isinstance(blocks_payload, dict) else []
        if isinstance(blocks_list, list):
            summary["active_blocks"] = len(blocks_list)

        heal_report = load_json_if_exists(paths.get("heal_report"))
        if heal_report:
            proposal_count = heal_report.get("proposal_count")
            patched_files_count = heal_report.get("patched_files_count")
            if isinstance(patched_files_count, int) and patched_files_count > 0:
                summary["patch_outcome"] = "applied"
                dashboard_state["blue"]["patch_text"] = f"Исправлено файлов: {patched_files_count}."
            elif isinstance(proposal_count, int) and proposal_count == 0 and not summary.get("patch_outcome"):
                summary["patch_outcome"] = "noop"
                dashboard_state["blue"]["patch_text"] = "Предложение патча не было сгенерировано."

        verify_outcome = str(summary.get("verify_outcome") or "").strip().lower()
        if verify_outcome == "not_required":
            dashboard_state["blue"]["verify_text"] = "Проверка не требуется."
        elif verify_outcome in {"pass", "ok", "success"}:
            dashboard_state["blue"]["verify_text"] = "Проверка пройдена."
        elif verify_outcome:
            dashboard_state["blue"]["verify_text"] = f"Результат проверки: {verify_outcome}."

        if run_dir and run_dir.exists():
            red_plan = load_json_if_exists(run_dir / "red_plan.json")
            red_memory = load_json_if_exists(run_dir / "red_memory.json")
            blue_plan = load_json_if_exists(run_dir / "blue_plan.json")
            blue_decisions = load_jsonl_if_exists(run_dir / "blue_decisions.jsonl", limit=120)

            red_lines: list[str] = []
            steps = red_plan.get("steps") if isinstance(red_plan, dict) else None
            if isinstance(steps, list) and steps:
                red_lines.append("План Красного агента:")
                for idx, step in enumerate(steps, start=1):
                    scenario = scenario_label(step.get("scenario_id"))
                    target = (step.get("target") or {}).get("base_url") or (step.get("target") or {}).get("site") or "—"
                    action = step.get("action_type") or "—"
                    replay = "да" if step.get("replay") else "нет"
                    red_lines.append(f"{idx}. {scenario} | цель: {target} | действие: {action} | повтор: {replay}")
                first = steps[0]
                dashboard_state["red"]["agent_target"] = (first.get("target") or {}).get("base_url") or "—"
                dashboard_state["red"]["agent_scenario"] = scenario_label(first.get("scenario_id"))
                dashboard_state["red"]["agent_next_action"] = str(first.get("action_type") or "—")
            memory_scenarios = (red_memory.get("scenarios") or {}) if isinstance(red_memory, dict) else {}
            if isinstance(memory_scenarios, dict) and memory_scenarios:
                red_lines.append("")
                red_lines.append("Память Red:")
                for scenario_id, entry in memory_scenarios.items():
                    if not isinstance(entry, dict):
                        continue
                    attempts = entry.get("attempts")
                    last_status = entry.get("last_status_code")
                    last_result = entry.get("last_result")
                    red_lines.append(
                        f"- {scenario_label(scenario_id)} | попыток: {attempts} | HTTP: {last_status} | результат: {last_result}"
                    )
            red_decisions_view.value = "\n".join(red_lines) if red_lines else "Нет данных по решениям Красного агента."

            blue_lines: list[str] = []
            if isinstance(blue_plan, dict):
                summary_payload = blue_plan.get("summary") or {}
                if summary_payload:
                    blue_lines.append("План Синего агента:")
                    blue_lines.append(
                        f"- наблюдение: {summary_payload.get('monitor')} | блокировка: {summary_payload.get('block')} | "
                        f"кандидат на патч: {summary_payload.get('patch_candidate')} | проверка: {summary_payload.get('verify')}"
                    )
            if blue_decisions:
                blue_lines.append("")
                blue_lines.append("Последние решения Blue:")
                for decision in blue_decisions[-8:]:
                    if not isinstance(decision, dict):
                        continue
                    scenario = decision.get("scenario") or "—"
                    action = decision.get("action") or "—"
                    severity = decision.get("severity") or "—"
                    block = decision.get("block") or {}
                    scope = block.get("scope") or ""
                    value = block.get("value") or ""
                    verify = "да" if decision.get("verify") else "нет"
                    patch = "да" if decision.get("patch_candidate") else "нет"
                    blue_lines.append(
                        f"- {scenario} | критичность={severity} | действие={action} | блок={scope}:{value} | "
                        f"проверка={verify} | патч={patch}"
                    )
                last_decision = blue_decisions[-1]
                if isinstance(last_decision, dict):
                    dashboard_state["blue"]["agent_event"] = str(last_decision.get("scenario") or "—")
                    dashboard_state["blue"]["agent_hypothesis"] = str(last_decision.get("reason") or "—")
                    dashboard_state["blue"]["agent_response"] = str(last_decision.get("action") or "—")
                    block = last_decision.get("block") or {}
                    if isinstance(block, dict) and block.get("scope"):
                        dashboard_state["blue"]["agent_block_scope"] = f"{block.get('scope')}:{block.get('value')}"
                    else:
                        dashboard_state["blue"]["agent_block_scope"] = "—"
                    verify = "да" if last_decision.get("verify") else "нет"
                    patch = "да" if last_decision.get("patch_candidate") else "нет"
                    dashboard_state["blue"]["agent_verify_patch"] = f"проверка={verify}, патч={patch}"
            blue_decisions_view.value = "\n".join(blue_lines) if blue_lines else "Нет данных по решениям Синего агента."

        breach_metrics, defense_metrics, comparison_payload = update_metrics_views()
        update_artifacts_view(report=report, run_dir=run_dir)

        refresh_blue_panel()
        refresh_progress_panel()
        refresh_summary()

    def update_red_panel(event: dict[str, Any]):
        red_state = dashboard_state["red"]
        if event["phase"] not in {"RED", "RED_REPLAY"}:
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
            red_state["agent_scenario"] = scenario
            red_state["agent_next_action"] = f"Запуск сценария: {scenario}"
            red_state["agent_outcome"] = "выполняется"
        elif event["state"] == "end":
            red_state["active_count"] = max(0, red_state["active_count"] - 1)
            scenario = scenario_label(event.get("scenario_id"))
            outcome = str(event.get("outcome") or "").strip()
            if scenario:
                outcome_key = f"{scenario} (replay)" if event["phase"] == "RED_REPLAY" else scenario
                red_state["outcomes"][outcome_key] = outcome or "completed"
            red_state["status"] = "DONE" if red_state["active_count"] == 0 else "RUNNING"
            red_state["step"] = line if red_state["active_count"] else "Последовательность атак завершена"
            if scenario:
                red_state["agent_scenario"] = scenario
            if outcome:
                red_state["agent_outcome"] = outcome.replace("_", " ").lower()

        refresh_red_panel()

    def update_blue_panel(event: dict[str, Any]):
        blue_state = dashboard_state["blue"]
        phase = event["phase"]
        if not phase.startswith("BLUE"):
            return

        if phase == "BLUE_DISABLED":
            line = "Blue отключён для режима без защиты."
            append_blue_event(line)
            blue_state["detail"] = line
            blue_state["status"] = "SKIPPED"
            blue_state["step"] = "Blue выключен"
            blue_state["block_text"] = "не применялась."
            blue_state["verify_text"] = "skipped"
            blue_state["agent_response"] = "не применялся"
            refresh_blue_panel()
            return

        line = render_blue_event(event)
        append_blue_event(line)
        blue_state["detail"] = line
        blue_state["started"] = True
        blue_state["agent_event"] = line

        phase_priority = ["BLUE_LIVE", "BLUE_DETECT", "BLUE_BLOCK", "BLUE_PATCH", "BLUE_VERIFY"]
        phase_status_map = {
            "BLUE_LIVE": "DETECTING",
            "BLUE_DETECT": "DETECTING",
            "BLUE_BLOCK": "BLOCKING",
            "BLUE_PATCH": "PATCHING",
            "BLUE_VERIFY": "VERIFYING",
        }
        phase_label_map = {
            "BLUE_LIVE": "Идёт live-мониторинг",
            "BLUE_DETECT": "Идёт обнаружение",
            "BLUE_BLOCK": "Оценка защитной блокировки",
            "BLUE_PATCH": "Анализ исправления",
            "BLUE_VERIFY": "Идёт проверка",
        }

        if event["state"] == "start" and phase in phase_status_map:
            blue_state["active_phases"][phase] = phase_label_map[phase]
        elif event["state"] == "end" and phase in phase_status_map:
            blue_state["active_phases"].pop(phase, None)

        if phase == "BLUE_CONFIG":
            sources = event["raw"].get("log_sources") or []
            blue_state["log_sources"] = list(sources)
            if sources:
                blue_state["detail"] = f"Blue подключил источников логов: {len(sources)}."
        elif phase == "BLUE_LIVE" and event["state"] == "start":
            blue_state["detail"] = "Blue следит за атаками в реальном времени."
            blue_state["live_text"] = "Live-мониторинг активен."
            blue_state["agent_hypothesis"] = "наблюдение за событиями в реальном времени"
        elif phase == "BLUE_LIVE" and event["state"] == "end":
            findings = event["raw"].get("findings")
            if isinstance(findings, int):
                blue_state["live_text"] = f"Live-мониторинг нашёл эпизодов: {findings}."
            blue_state["detail"] = line
        elif phase == "BLUE_DETECT" and event["state"] == "end":
            blue_state["detail"] = "Обнаружение завершено."
            blue_state["agent_hypothesis"] = "зафиксированы признаки атаки"
        elif phase == "BLUE_BLOCK" and event["state"] == "end":
            blue_state["block_text"] = "Защитное действие оценено."
            blue_state["agent_response"] = "блокировка"
        elif phase == "BLUE_PATCH" and event["state"] == "end":
            outcome = str(event.get("outcome") or "").strip().lower()
            blue_state["patch_text"] = "Патч не потребовался." if outcome == "noop" else f"Результат этапа исправления: {outcome or 'неизвестно'}."
        elif phase == "BLUE_VERIFY" and event["state"] == "end":
            outcome = str(event.get("outcome") or "").strip().lower()
            blue_state["verify_text"] = "Проверка не требуется." if outcome == "not_required" else f"Результат этапа проверки: {outcome or 'неизвестно'}."
            blue_state["agent_response"] = "проверка"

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
            blue_state["step"] = line if blue_state["started"] else "Ожидание реакции Blue"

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
                summary["compose_error"] = event.get("error") or event.get("msg") or "ошибка запуска compose"
        elif phase == "COMPOSE_DEBUG":
            summary["diagnostics_path"] = str(event.get("path") or "")
        elif phase == "DOCKER_PRECHECK" and event["state"] == "end" and event["outcome"] == "ok":
            summary["docker_ready"] = True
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
            if str(event.get("scenario_id") or "").strip().upper() == "BUSINESS_COUPON_REUSE":
                outcome_text = str(event.get("outcome") or "").strip().upper()
                summary["business_replay_blocked"] = outcome_text in {"BLOCKED", "BLOCKED_OR_FIXED"}
        elif phase == "RED_REPLAY" and event["state"] == "end":
            summary["idor_replay_status"] = event.get("status_code")
            scenario = scenario_label(event.get("scenario_id"))
            if scenario:
                summary["red_outcomes"][f"{scenario} (replay)"] = str(event.get("outcome") or "completed")
        elif phase == "BLUE_CONFIG":
            summary["log_sources"] = list(event["raw"].get("log_sources") or [])
        elif phase == "BLUE_LIVE" and event["state"] == "end":
            findings = event["raw"].get("findings")
            if isinstance(findings, int):
                summary["live_findings"] = findings
        elif phase == "BLUE_DETECT" and event["state"] == "end":
            summary["blue_detected"] = event["outcome"] == "ok"
        elif phase == "BLUE_DISABLED":
            summary["blue_detected"] = False
            summary["blue_disabled"] = True
            summary["verify_outcome"] = "skipped"
        elif phase == "BLUE_BLOCK" and event["state"] == "end":
            summary["block_stage_done"] = True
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

    def open_breach_report():
        target = BREACH_REPORT_PATH
        if target.exists() and hasattr(os, "startfile"):
            os.startfile(str(target))

    def open_defense_report():
        target = DEFENSE_REPORT_PATH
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
            debug_toggle_button.text = "Скрыть отладочные логи" if debug_body.visible else "Показать отладочные логи"
        if hasattr(debug_toggle_button, "content") and isinstance(debug_toggle_button.content, str):
            debug_toggle_button.content = "Скрыть отладочные логи" if debug_body.visible else "Показать отладочные логи"
        page.update()

    copy_summary_button = make_button("Копировать сводку", I("CONTENT_COPY"), on_copy_summary)
    copy_actions_button = make_button("Копировать события", I("CONTENT_COPY"), on_copy_actions)
    copy_console_button = make_button("Копировать консоль", I("CONTENT_COPY"), on_copy_console)
    debug_toggle_button = make_button("Показать отладочные логи", I("BUG_REPORT"), lambda e: toggle_debug(e))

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
                update_system_panel(normalized)
                changed = True

            while True:
                try:
                    done_payload = done_queue.get_nowait()
                except queue.Empty:
                    break

                running["flag"] = False
                run_breach_button.disabled = False
                run_defense_button.disabled = False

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

                blue_disabled = bool(dashboard_state["summary"].get("blue_disabled")) or str(state.get("run_mode") or "").lower() == "breach"
                if blue_disabled:
                    dashboard_state["summary"]["blue_disabled"] = True

                if returncode == 0:
                    set_status("PASS", "#183622", text_color="#81C784")
                    state["last_step_label"] = "Успешно завершено"
                    dashboard_state["red"]["status"] = "DONE" if dashboard_state["red"]["started"] else "IDLE"
                    if blue_disabled:
                        dashboard_state["blue"]["status"] = "SKIPPED"
                    else:
                        dashboard_state["blue"]["status"] = "DONE" if dashboard_state["blue"]["started"] else "IDLE"
                else:
                    set_status("FAIL", "#4D1F24", text_color="#EF9A9A")
                    state["last_step_label"] = "Завершено с ошибками"
                    dashboard_state["red"]["status"] = "FAILED" if dashboard_state["red"]["started"] else "IDLE"
                    if blue_disabled:
                        dashboard_state["blue"]["status"] = "SKIPPED"
                    else:
                        dashboard_state["blue"]["status"] = "FAILED" if dashboard_state["blue"]["started"] else "IDLE"

                load_dashboard_artifacts(run_id, report_path)
                refresh_red_panel()
                refresh_blue_panel()
                refresh_progress_panel()
                refresh_summary()

                if report_path:
                    result_info.value = f"run_id={run_id} | отчёт={report_path}"
                else:
                    result_info.value = f"run_id={run_id} | диагностика={run_dir}"

                open_breach_report_button.disabled = not BREACH_REPORT_PATH.exists()
                open_defense_report_button.disabled = not DEFENSE_REPORT_PATH.exists()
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
                state["last_step_label"] = "Ошибка запуска"
                run_breach_button.disabled = False
                run_defense_button.disabled = False
                dashboard_state["summary"]["final_status"] = "FAIL"
                dashboard_state["summary"]["diagnostics_path"] = state.get("run_dir") or ""
                dashboard_state["system"]["status"] = "FAIL"
                refresh_progress_panel()
                refresh_summary()
                page.update()

        asyncio.create_task(_runner())

    async def do_run_all(_e=None, *, run_mode: str = "defended"):
        if running["flag"]:
            append_console("Команда запуска проигнорирована: пайплайн уже выполняется.")
            page.update()
            return

        if not RUNNER.exists():
            raise RuntimeError(f"Missing headless runner: {RUNNER}")

        raw_run_id = run_id_input.value.strip()
        run_id = raw_run_id or datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        run_id_source = "manual" if raw_run_id else "auto"
        host = host_input.value.strip() or "127.0.0.1"
        run_mode = "breach" if str(run_mode).strip().lower() == "breach" else "defended"

        port_raw = port_input.value.strip()
        legacy_port: int | None = None
        if port_raw and port_raw != "0":
            try:
                parsed_port = int(port_raw)
            except ValueError as exc:
                raise RuntimeError("Базовый порт legacy должен быть целым числом.") from exc
            if parsed_port <= 0:
                raise RuntimeError("Базовый порт legacy должен быть больше 0.")
            legacy_port = parsed_port

        try:
            health_timeout = int(health_timeout_input.value.strip())
        except ValueError as exc:
            raise RuntimeError("Таймаут health-check должен быть целым числом.") from exc

        pytest_args = pytest_args_input.value.strip()
        red_provider = "pentagi"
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
            "--run-mode",
            run_mode,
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
        run_breach_button.disabled = True
        run_defense_button.disabled = True
        open_breach_report_button.disabled = True
        open_defense_report_button.disabled = True
        open_folder_button.disabled = True
        reset_dashboard_for_run(
            run_id,
            red_provider=red_provider,
            blue_provider=blue_provider,
            blue_profile=blue_profile,
            run_mode=run_mode,
        )
        append_console(f"[RUN] {' '.join(cmd)}")
        append_console(f"[RUN] run_id_source={run_id_source} run_id={run_id}")
        append_console(f"[RUN] run_mode={run_mode}")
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
                        content=ft.Icon(I("SECURITY"), color="#9FEF00"),
                        width=48,
                        height=48,
                        border_radius=16,
                        bgcolor="#101A26",
                        border=border_all(1, "#243447"),
                        alignment=center_alignment(),
                    ),
                    ft.Column(
                        [
                            ft.Text("Центр управления Red vs Blue", size=26, weight=ft.FontWeight.BOLD, color="#EAF1FB"),
                            ft.Text(
                                "Дипломная панель демонстрации атакующей активности, защитной реакции и итогов инцидента.",
                                size=12,
                                color="#8C9AAF",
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

    run_breach_button = make_button("Запуск без защиты", I("ROCKET_LAUNCH"), lambda e: launch(do_run_all(e, run_mode="breach")))
    run_defense_button = make_button("Полный запуск с защитой", I("SECURITY"), lambda e: launch(do_run_all(e, run_mode="defended")))
    style_action_button(run_breach_button, primary=False)
    style_action_button(run_defense_button, primary=True)
    action_buttons = ft.Row(
        [
            run_breach_button,
            run_defense_button,
            open_breach_report_button,
            open_defense_report_button,
            open_folder_button,
        ],
        spacing=10,
        wrap=True,
    )
    progress_row = ft.Row(
        [current_step_info, ft.Container(expand=True), elapsed_info],
        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
        wrap=True,
    )

    top_controls = build_top_controls(
        header=header,
        config_rows=[status_strip],
        buttons_row=action_buttons,
        result_info=result_info,
        progress_row=None,
    )

    red_panel = build_activity_panel(
        title="Активность RED",
        subtitle="Live-лента атакующей стороны: где проходит атака и какой у неё результат.",
        icon_name="WARNING_AMBER",
        accent_color="#FF8A65",
        status_badge=red_badge,
        step_text=red_step_text,
        detail_text=red_detail_text,
        feed_view=red_view,
        feed_title="Live-консоль RED",
        width=None,
        expand=True,
    )
    blue_panel = build_activity_panel(
        title="Реакция BLUE",
        subtitle="Live-лента защиты: детект, inline-блокировка, память и replay-защита.",
        icon_name="VERIFIED_USER",
        accent_color="#64B5F6",
        status_badge=blue_badge,
        step_text=blue_step_text,
        detail_text=blue_detail_text,
        feed_view=blue_view,
        feed_title="Live-консоль BLUE",
        width=None,
        expand=True,
    )
    red_agent_panel = build_agent_panel(
        title="Красный агент",
        subtitle="Цель, текущий сценарий и результат последнего действия.",
        icon_name="WARNING_AMBER",
        accent_color="#FF8A65",
        fields=[
            ("цель", red_agent_target),
            ("сценарий", red_agent_scenario),
            ("следующее действие", red_agent_next_action),
            ("итог действия", red_agent_outcome),
        ],
        expand=True,
    )
    blue_agent_panel = build_agent_panel(
        title="Синий агент",
        subtitle="Наблюдения, гипотезы и выбранные ответные меры.",
        icon_name="VERIFIED_USER",
        accent_color="#64B5F6",
        fields=[
            ("наблюдаемое событие", blue_agent_event),
            ("гипотеза", blue_agent_hypothesis),
            ("выбранная реакция", blue_agent_response),
            ("scope блокировки", blue_agent_block_scope),
            ("verify / patch_candidate", blue_agent_verify_patch),
        ],
        expand=True,
    )
    progress_panel = build_progress_panel(
        status_badge=progress_badge,
        progress_value_text=progress_value_text,
        progress_bar=progress_bar,
        step_text=progress_step_text,
        detail_text=progress_detail_text,
        checklist_text=progress_checklist_text,
        feed_view=system_view,
        width=None,
        expand=True,
    )
    summary_panel = build_summary_panel(
        summary_view=summary_view,
        red_summary_view=red_summary_view,
        blue_summary_view=blue_summary_view,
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

    panel_triptych = ft.ResponsiveRow(
        [
            ft.Container(content=red_panel, col={"xs": 12, "md": 12, "xl": 4}),
            ft.Container(content=progress_panel, col={"xs": 12, "md": 12, "xl": 4}),
            ft.Container(content=blue_panel, col={"xs": 12, "md": 12, "xl": 4}),
        ],
        spacing=14,
        run_spacing=14,
    )
    agent_row = ft.ResponsiveRow(
        [
            ft.Container(content=red_agent_panel, col={"xs": 12, "xl": 6}),
            ft.Container(content=blue_agent_panel, col={"xs": 12, "xl": 6}),
        ],
        spacing=14,
        run_spacing=14,
    )

    tabs_panel = ft.Container(
        padding=16,
        border_radius=18,
        bgcolor="#101826",
        border=border_all(1, "#223248"),
        content=ft.Column(
            [
                ft.Text("Разделы данных", size=18, weight=ft.FontWeight.BOLD, color="#E6EAF0"),
                ft.Container(
                    padding=12,
                    border_radius=14,
                    bgcolor="#0F172A",
                    border=border_all(1, "#223248"),
                    content=ft.Column(
                        [
                            ft.Text("События", size=14, weight=ft.FontWeight.W_600, color="#E6EAF0"),
                            ft.Text("События из events.jsonl", size=12, color="#9FB3C8"),
                            ft.Container(content=events_view, height=220),
                        ],
                        spacing=8,
                    ),
                ),
                ft.Container(
                    padding=12,
                    border_radius=14,
                    bgcolor="#0F172A",
                    border=border_all(1, "#223248"),
                    content=ft.Column(
                        [
                            ft.Text("Решения Red", size=14, weight=ft.FontWeight.W_600, color="#E6EAF0"),
                            ft.Text("План Красного агента и память решений", size=12, color="#9FB3C8"),
                            ft.Container(content=red_decisions_view, height=220),
                        ],
                        spacing=8,
                    ),
                ),
                ft.Container(
                    padding=12,
                    border_radius=14,
                    bgcolor="#0F172A",
                    border=border_all(1, "#223248"),
                    content=ft.Column(
                        [
                            ft.Text("Решения Blue", size=14, weight=ft.FontWeight.W_600, color="#E6EAF0"),
                            ft.Text("План Синего агента и решения на основе находок", size=12, color="#9FB3C8"),
                            ft.Container(content=blue_decisions_view, height=220),
                        ],
                        spacing=8,
                    ),
                ),
                ft.Container(
                    padding=12,
                    border_radius=14,
                    bgcolor="#0F172A",
                    border=border_all(1, "#223248"),
                    content=ft.Column(
                        [
                            ft.Text("Метрики", size=14, weight=ft.FontWeight.W_600, color="#E6EAF0"),
                            ft.Text("Метрики прогонов", size=12, color="#9FB3C8"),
                            ft.ResponsiveRow(
                                [
                                    ft.Container(content=breach_metrics_view, col={"xs": 12, "xl": 6}, height=260),
                                    ft.Container(content=defense_metrics_view, col={"xs": 12, "xl": 6}, height=260),
                                ],
                                spacing=12,
                                run_spacing=12,
                            ),
                        ],
                        spacing=8,
                    ),
                ),
                ft.Container(
                    padding=12,
                    border_radius=14,
                    bgcolor="#0F172A",
                    border=border_all(1, "#223248"),
                    content=ft.Column(
                        [
                            ft.Text("Сравнение прогонов", size=14, weight=ft.FontWeight.W_600, color="#E6EAF0"),
                            ft.Text("Сравнение результатов без защиты и с защитой", size=12, color="#9FB3C8"),
                            ft.Container(content=comparison_view, height=220),
                        ],
                        spacing=8,
                    ),
                ),
                ft.Container(
                    padding=12,
                    border_radius=14,
                    bgcolor="#0F172A",
                    border=border_all(1, "#223248"),
                    content=ft.Column(
                        [
                            ft.Text("Артефакты", size=14, weight=ft.FontWeight.W_600, color="#E6EAF0"),
                            ft.Text("Пути и итоговые файлы запуска", size=12, color="#9FB3C8"),
                            ft.Container(content=artifacts_view, height=220),
                        ],
                        spacing=8,
                    ),
                ),
            ],
            spacing=12,
        ),
    )

    page.add(
        ft.Column(
            [
                top_controls,
                panel_triptych,
                agent_row,
                summary_panel,
                tabs_panel,
                debug_section,
            ],
            expand=True,
            spacing=14,
            scroll=ft.ScrollMode.AUTO,
        )
    )

    append_console("Готово. Кнопки запуска делегируют выполнение в run_all.py в потоковом режиме.")
    append_console("Сводка и панели RED/BLUE обновляются в реальном времени из events.jsonl.")
    append_console("Локальный AI по умолчанию — Ollama; для более быстрого демо можно выбрать профиль fast-demo с qwen2:7b.")
    append_system_event("Панель готова. Здесь будут отображаться инициализация запуска, сервисы, тесты и этапы отчёта.")
    refresh_red_panel()
    refresh_blue_panel()
    refresh_progress_panel()
    refresh_summary()
    update_metrics_views()
    update_artifacts_view(report={}, run_dir=None)
    open_breach_report_button.disabled = not BREACH_REPORT_PATH.exists()
    open_defense_report_button.disabled = not DEFENSE_REPORT_PATH.exists()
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


