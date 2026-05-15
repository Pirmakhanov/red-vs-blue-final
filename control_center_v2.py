from __future__ import annotations
import asyncio
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any
try:
    import yaml
except Exception:  # pragma: no cover - GUI fallback only
    yaml = None
import flet as ft
from common.incident_memory import MEMORY_FILENAME, get_memory_summary, load_memory
ROOT = Path(__file__).resolve().parent
LOGS_DIR = ROOT / "logs"
ROUND_SCRIPT = ROOT / "scripts" / "run_autonomous_round.py"
ALL_ROUNDS_SCRIPT = ROOT / "scripts" / "run_all_rounds.py"
SITE_BRIEFINGS = ROOT / "configs" / "site_briefings.yaml"
BG = "#0a0f1a"
CARD = "#10192b"
BORDER = "#22395f"
SELECTED = "#2ee59d"
RED = "#ff5c5c"
BLUE = "#5c9eff"
MUTED = "#9cb1cf"
ERROR = "#ff8f8f"
TEXT = "#e7eef9"
SITE_META = {
    "site1": {"icon": "🔓", "name": "SQLi", "desc": "Обход логина", "port": "5001"},
    "site2": {"icon": "👤", "name": "IDOR", "desc": "Доступ к чужим данным", "port": "5002"},
    "site3": {"icon": "🎫", "name": "Business Logic", "desc": "Повтор купона", "port": "5003"},
}
SITE_ORDER = ("site1", "site2", "site3")
DEFAULT_MODEL = "llama3.1:8b"
def now_run_id(suffix: str) -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S") + f"_{suffix}"
def python_executable() -> str:
    win = ROOT / ".venv" / "Scripts" / "python.exe"
    posix = ROOT / ".venv" / "bin" / "python"
    if win.exists():
        return str(win)
    if posix.exists():
        return str(posix)
    return sys.executable
def read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return {}
    return payload if isinstance(payload, dict) else {}
def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except Exception:
            continue
        if isinstance(payload, dict):
            rows.append(payload)
    return rows
def load_sites() -> list[dict[str, str]]:
    briefings: dict[str, Any] = {}
    if yaml is not None and SITE_BRIEFINGS.exists():
        try:
            payload = yaml.safe_load(SITE_BRIEFINGS.read_text(encoding="utf-8"))
            briefings = payload if isinstance(payload, dict) else {}
        except Exception:
            briefings = {}
    sites: list[dict[str, str]] = []
    for site_id in ("site1", "site2", "site3"):
        meta = SITE_META[site_id]
        site = briefings.get(site_id) if isinstance(briefings.get(site_id), dict) else {}
        base_url = str(site.get("base_url") or f"http://localhost:{meta['port']}")
        port_match = re.search(r":(\d+)(?:/)?$", base_url)
        sites.append(
            {
                "id": site_id,
                "icon": meta["icon"],
                "name": meta["name"],
                "desc": meta["desc"],
                "port": port_match.group(1) if port_match else meta["port"],
            }
        )
    return sites
def short(value: Any, limit: int = 120) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"
def parse_detail(detail: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in re.findall(r"(\w+)=([^\s]+)", str(detail or "")):
        result[key] = value
    result_match = re.search(r"\bresult=(.*)$", str(detail or ""))
    if result_match:
        result["result"] = result_match.group(1)
    return result
def result_field(result: str, key: str) -> str:
    match = re.search(rf'"{re.escape(key)}"\s*:\s*("([^"]*)"|true|false|null|-?\d+)', str(result or ""))
    if not match:
        return ""
    return match.group(2) if match.group(2) is not None else match.group(1).strip('"')
def path_only(url: str) -> str:
    text = str(url or "").strip()
    match = re.match(r"^https?://[^/]+(/.*)$", text)
    return match.group(1) if match else text
def event_time(payload: dict[str, Any]) -> str:
    raw = str(payload.get("ts") or "")
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).strftime("%H:%M:%S")
    except Exception:
        return datetime.now().strftime("%H:%M:%S")
def make_button(label: str, on_click, *, primary: bool = False, icon: str | None = None):
    style = ft.ButtonStyle(
        bgcolor=SELECTED if primary else "#142136",
        color="#05120b" if primary else TEXT,
        padding=ft.padding.symmetric(horizontal=18, vertical=14),
    )
    try:
        return ft.ElevatedButton(text=label, icon=icon, on_click=on_click, style=style)
    except TypeError:
        return ft.ElevatedButton(label, on_click=on_click, style=style)
def dropdown_option(value: str):
    option_cls = getattr(getattr(ft, "dropdown", None), "Option", None) or getattr(ft, "Option", None)
    return option_cls(value) if option_cls else value
def open_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.startfile(str(path))  # type: ignore[attr-defined]
    except Exception:
        opener = "open" if sys.platform == "darwin" else "xdg-open"
        try:
            subprocess.Popen([opener, str(path)])
        except Exception:
            print(f"Не удалось открыть папку: {path}", flush=True)
def main(page: ft.Page):
    page.title = "Red vs Blue — Autonomous Agents"
    page.theme_mode = ft.ThemeMode.DARK
    page.window_width = 1200
    page.window_height = 800
    page.bgcolor = BG
    page.scroll = ft.ScrollMode.AUTO
    try:
        page.padding = 18
    except Exception:
        pass
    ui_lock = threading.RLock()
    sites = load_sites()
    default_provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower() or "ollama"
    default_provider = default_provider if default_provider in {"ollama", "groq"} else "ollama"
    user_prefs: dict[str, str] = {
        "provider": default_provider,
        "model": DEFAULT_MODEL,
    }
    state: dict[str, Any] = {
        "screen": "start",
        "selected_site": "site1",
        "settings_open": False,
        "provider": user_prefs["provider"],
        "model": user_prefs["model"],
        "user_prefs": user_prefs,
        "running": False,
        "terminating": False,
        "is_tournament": False,
        "run_id": "",
        "run_dir": None,
        "events_path": None,
        "process": None,
        "start_time": None,
        "elapsed": "0:00",
        "last_timeline_event_at": 0.0,
        "loading_dots": 0,
        "timeline": [],
        "console": [],
        "current_site": "",
        "site_rounds": {},
        "campaign_status": {site_id: "waiting" for site_id in SITE_ORDER},
        "campaign_started_sites": set(),
        "campaign_finished_sites": set(),
        "round_completed": False,
        "rounds_finished": 0,
        "winner": "",
        "access_index": 0,
        "seen_turn_keys": set(),
        "red": {},
        "blue": {},
        "error": "",
    }
    ui_refs: dict[str, Any] = {}
    event_queue: queue.Queue[dict[str, Any]] = queue.Queue()
    def reset_agents() -> None:
        state["timeline"] = []
        state["console"] = []
        state["site_rounds"] = {}
        state["campaign_status"] = {site_id: "waiting" for site_id in SITE_ORDER}
        state["campaign_started_sites"] = set()
        state["campaign_finished_sites"] = set()
        state["round_completed"] = False
        state["rounds_finished"] = 0
        state["winner"] = ""
        state["access_index"] = 0
        state["seen_turn_keys"] = set()
        state["red"] = {
            "turn": 0,
            "last_tool": "—",
            "last_result": "Ожидание",
            "requests": 0,
            "findings": 0,
            "success": False,
            "accepted_success": False,
            "final_tool": "",
            "vuln": "—",
            "final": "",
        }
        state["blue"] = {
            "turn": 0,
            "last_tool": "—",
            "last_result": "Ожидание",
            "blocks": 0,
            "patterns": 0,
            "memory_used": False,
            "final": "",
        }
    def safe_update() -> None:
        try:
            page.update()
        except Exception as exc:
            print(f"Ошибка обновления UI: {exc}", flush=True)
    def memory_data() -> tuple[int, str]:
        memory = load_memory(LOGS_DIR)
        signatures = list(memory.get("known_signatures") or [])
        summary = get_memory_summary(LOGS_DIR)
        if summary.strip() == "No prior incidents recorded.":
            summary = "Память пуста — Blue начнёт с нуля"
        return len(signatures), summary
    def current_provider() -> str:
        provider = str(user_prefs.get("provider") or state.get("provider") or "ollama").strip().lower()
        return provider if provider in {"ollama", "groq"} else "ollama"
    def current_model() -> str:
        model = str(user_prefs.get("model") or state.get("model") or "")
        return model or DEFAULT_MODEL
    def set_model(value: str) -> None:
        user_prefs["model"] = str(value or "")
        state["model"] = user_prefs["model"]
    def sync_prefs_to_state() -> None:
        state["provider"] = current_provider()
        state["model"] = current_model()
    def site_index(site_id: str) -> int:
        try:
            return SITE_ORDER.index(site_id) + 1
        except ValueError:
            return 1
    def round_title(site_id: str, *, with_desc: bool = True) -> str:
        meta = SITE_META.get(site_id, SITE_META["site1"])
        title = f"Раунд {site_index(site_id)}/3: {meta['name']}"
        return f"{title} ({meta['desc'].lower()})" if with_desc else title
    def current_campaign_site() -> str:
        current = str(state.get("current_site") or "")
        if current in SITE_ORDER:
            return current
        for site_id in SITE_ORDER:
            if state["campaign_status"].get(site_id) != "finished":
                return site_id
        return SITE_ORDER[-1]
    def campaign_score() -> tuple[int, int]:
        red_wins = 0
        blue_wins = 0
        for site_id in SITE_ORDER:
            if state["campaign_status"].get(site_id) != "finished":
                continue
            if state["site_rounds"].get(site_id, {}).get("red_success"):
                red_wins += 1
            else:
                blue_wins += 1
        return red_wins, blue_wins
    def campaign_score_text() -> str:
        red_wins, blue_wins = campaign_score()
        return f"Общий счёт: Red {red_wins} — {blue_wins} Blue"
    def battle_timeline_title() -> str:
        if state.get("is_tournament"):
            return f"⚡ Live Timeline — {round_title(current_campaign_site())}"
        site_id = str(state.get("current_site") or state.get("selected_site") or "site1")
        meta = SITE_META.get(site_id, SITE_META["site1"])
        return f"⚡ Live Timeline — {meta['name']} ({meta['desc'].lower()})"
    def update_loading_indicator() -> None:
        loading_text = ui_refs.get("loading_text")
        if loading_text is None:
            return
        last_event = float(state.get("last_timeline_event_at") or state.get("start_time") or time.time())
        waiting = (
            state["screen"] == "battle"
            and state["running"]
            and not state["round_completed"]
            and time.time() - last_event >= 2.0
        )
        loading_text.visible = waiting
        if not waiting:
            return
        state["loading_dots"] = (int(state.get("loading_dots") or 0) + 1) % 3
        dots = "." * (int(state["loading_dots"]) + 1)
        loading_text.value = f"Ожидание ответа ИИ {dots}"
    def render() -> None:
        with ui_lock:
            page.controls.clear()
            if state["screen"] == "battle":
                page.add(build_battle_screen())
            elif state["screen"] == "results":
                page.add(build_results_screen())
            else:
                page.add(build_start_screen())
            safe_update()
    def site_card(site: dict[str, str]) -> ft.Container:
        selected = state["selected_site"] == site["id"]
        return ft.Container(
            expand=True,
            padding=18,
            border_radius=18,
            bgcolor=CARD,
            border=ft.border.all(2 if selected else 1, SELECTED if selected else BORDER),
            on_click=lambda _e, site_id=site["id"]: select_site(site_id),
            content=ft.Column(
                [
                    ft.Text(f"{site['icon']} {site['name']}", size=22, weight=ft.FontWeight.BOLD, color=TEXT),
                    ft.Text(site["desc"], size=14, color=MUTED),
                    ft.Text(site["id"], size=13, color=SELECTED if selected else MUTED),
                    ft.Text(f"port {site['port']}", size=12, color=MUTED),
                ],
                spacing=8,
            ),
        )
    def build_start_screen() -> ft.Control:
        sig_count, summary = memory_data()
        provider_dropdown = ft.Dropdown(
            value=current_provider(),
            options=[dropdown_option("ollama"), dropdown_option("groq")],
            width=180,
        )
        provider_dropdown.on_change = lambda e: set_provider(str(e.control.value))
        model_field = ft.TextField(
            value=current_model(),
            hint_text=DEFAULT_MODEL,
            width=340,
            border_color=BORDER,
            focused_border_color=SELECTED,
            bgcolor="#0b1321",
            color=TEXT,
        )
        model_field.on_change = lambda e: set_model(str(e.control.value or ""))
        settings_body = ft.Container(
            visible=state["settings_open"],
            padding=14,
            border_radius=14,
            bgcolor="#0b1321",
            border=ft.border.all(1, BORDER),
            content=ft.Column(
                [
                    ft.Row(
                        [
                            ft.Text("Провайдер", color=MUTED, size=13, width=90),
                            provider_dropdown,
                            ft.Text("Модель", color=MUTED, size=13, width=60),
                            model_field,
                        ],
                        spacing=12,
                        wrap=True,
                    ),
                    make_button("🗑 Сброс памяти Blue", lambda _e: reset_memory(), primary=False),
                ],
                spacing=12,
            ),
        )
        return ft.Column(
            [
                ft.Text("⚔ Red vs Blue — Автономное противоборство", size=28, weight=ft.FontWeight.BOLD, color=TEXT),
                ft.Text("Два ИИ-агента сражаются в реальном времени", size=14, color=MUTED),
                ft.Row([site_card(site) for site in sites], spacing=14),
                ft.Row(
                    [
                        make_button("▶ Запуск раунда", lambda _e: launch(False), primary=True),
                        make_button("▶▶ Все 3 раунда", lambda _e: launch(True), primary=False),
                    ],
                    spacing=12,
                    wrap=True,
                ),
                ft.Container(
                    padding=16,
                    border_radius=18,
                    bgcolor=CARD,
                    border=ft.border.all(1, BORDER),
                    content=ft.Column(
                        [
                            ft.Container(
                                on_click=lambda _e: toggle_settings(),
                                content=ft.Text(
                                    "⚙ Настройки " + ("▲" if state["settings_open"] else "▼"),
                                    size=16,
                                    weight=ft.FontWeight.BOLD,
                                    color=TEXT,
                                ),
                            ),
                            settings_body,
                        ],
                        spacing=12,
                    ),
                ),
                ft.Container(
                    padding=16,
                    border_radius=18,
                    bgcolor=CARD,
                    border=ft.border.all(1, BORDER),
                    content=ft.Column(
                        [
                            ft.Text(f"🧠 Память Blue: {sig_count} сигнатур выучено", size=16, color=TEXT),
                            ft.Text(summary, size=12, color=MUTED, selectable=True),
                        ],
                        spacing=10,
                    ),
                ),
            ],
            spacing=18,
            scroll=ft.ScrollMode.AUTO,
        )
    def build_stat_card(title: str, color: str, fields: list[tuple[str, str]], progress: float) -> ft.Container:
        return ft.Container(
            expand=True,
            padding=16,
            border_radius=18,
            bgcolor=CARD,
            border=ft.border.all(1, BORDER),
            content=ft.Column(
                [
                    ft.Text(title, size=20, weight=ft.FontWeight.BOLD, color=color),
                    *[
                        ft.Row(
                            [ft.Text(label, color=MUTED, size=13), ft.Text(value, color=TEXT, size=13)],
                            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        )
                        for label, value in fields
                    ],
                    ft.ProgressBar(value=max(0.0, min(progress, 1.0)), color=color, bgcolor="#1a2638"),
                ],
                spacing=12,
            ),
        )
    def timeline_row(item: dict[str, Any]) -> ft.Container:
        agent = str(item.get("agent") or "")
        color = str(item.get("color") or (RED if agent == "red" else BLUE if agent == "blue" else SELECTED))
        bg = str(item.get("bg") or ("#1a0f0f" if agent == "red" else "#0f0f1a" if agent == "blue" else "#10190f"))
        icon = "🔴" if agent == "red" else "🔵" if agent == "blue" else "⚙"
        if agent == "system":
            line = f"[{item.get('time')}] {item.get('result')}"
        else:
            line = f"[{item.get('time')}] {icon} turn={item.get('turn')} tool={item.get('tool')} {item.get('result')}"
        return ft.Container(
            padding=10,
            border_radius=12,
            bgcolor=bg,
            border=ft.border.all(1, color),
            content=ft.Text(short(line, 190), size=12, color=TEXT, font_family="Consolas"),
        )
    def campaign_round_card(site_id: str) -> ft.Container:
        status = str(state["campaign_status"].get(site_id) or "waiting")
        meta = SITE_META[site_id]
        site_data = state["site_rounds"].get(site_id, {})
        status_labels = {"waiting": "ожидает", "running": "идёт", "finished": "завершён"}
        status_icons = {"waiting": "○", "running": "▶", "finished": "✔"}
        if status == "finished":
            color = RED if site_data.get("red_success") else BLUE
            winner = "Red" if site_data.get("red_success") else "Blue"
            status_text = f"{status_labels[status]} — {winner}"
        elif status == "running":
            color = SELECTED
            status_text = status_labels[status]
        else:
            color = MUTED
            status_text = status_labels[status]
        return ft.Container(
            expand=True,
            padding=10,
            border_radius=14,
            bgcolor="#0b1321",
            border=ft.border.all(1, color),
            content=ft.Column(
                [
                    ft.Text(f"{status_icons.get(status, '○')} Раунд {site_index(site_id)}: {meta['name']}", size=13, weight=ft.FontWeight.BOLD, color=TEXT),
                    ft.Text(status_text, size=12, color=color),
                ],
                spacing=4,
            ),
        )
    def campaign_progress_panel() -> ft.Control:
        if not state["is_tournament"]:
            return ft.Container(visible=False)
        return ft.Container(
            padding=12,
            border_radius=18,
            bgcolor=CARD,
            border=ft.border.all(1, BORDER),
            content=ft.Column(
                [
                    ft.Row(
                        [
                            ft.Text("Кампания: все 3 раунда", size=15, weight=ft.FontWeight.BOLD, color=TEXT),
                            ft.Container(expand=True),
                            ft.Text(campaign_score_text(), size=14, color=SELECTED),
                        ],
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Row([campaign_round_card(site_id) for site_id in SITE_ORDER], spacing=10),
                ],
                spacing=10,
            ),
        )
    def completion_banner() -> ft.Control:
        if not state["round_completed"]:
            return ft.Container(visible=False)
        red_won = state.get("winner") == "red" if state["is_tournament"] else red_accepted_success()
        color = RED if red_won else SELECTED
        text = "🔴 Раунд завершён — Red победил!" if red_won else "✅ Раунд завершён — Blue победил!"
        return ft.Container(
            padding=12,
            border_radius=14,
            bgcolor="#1a0f0f" if red_won else "#0f1a13",
            border=ft.border.all(1, color),
            content=ft.Text(text, size=16, weight=ft.FontWeight.BOLD, color=color, text_align=ft.TextAlign.CENTER),
        )
    def build_battle_screen() -> ft.Control:
        red_state = state["red"]
        blue_state = state["blue"]
        timer_text = ft.Text(f"Модель: {current_model()}   ⏱ {state['elapsed']}", size=18, color=SELECTED)
        ui_refs["timer_text"] = timer_text
        timeline_view = ft.ListView(expand=True, spacing=8, auto_scroll=True)
        timeline_view.controls.extend(timeline_row(item) for item in state["timeline"][-120:])
        ui_refs["timeline_view"] = timeline_view
        loading_text = ft.Text("", size=12, color=MUTED, font_family="Consolas", visible=False)
        ui_refs["loading_text"] = loading_text
        update_loading_indicator()
        red_fields = [
            ("Turn", f"{red_state['turn']}/15"),
            ("Последнее действие", str(red_state["last_tool"])),
            ("Результат", short(red_state["last_result"], 44)),
            ("HTTP-запросов", str(red_state["requests"])),
            ("Findings", str(red_state["findings"])),
        ]
        blue_fields = [
            ("Turn", f"{blue_state['turn']}/20"),
            ("Последнее действие", str(blue_state["last_tool"])),
            ("Результат", short(blue_state["last_result"], 44)),
            ("Блокировок", str(blue_state["blocks"])),
            ("Паттернов", str(blue_state["patterns"])),
            ("Память", "да" if blue_state["memory_used"] else "нет"),
        ]
        bottom = (
            make_button("← Назад к выбору", lambda _e: back_to_start(), primary=True)
            if state["round_completed"]
            else ft.Text("Останавливается...", size=13, color=ERROR)
            if state["terminating"]
            else make_button("Остановить кампанию" if state["is_tournament"] else "Остановить раунд", lambda _e: cancel_run(), primary=False)
        )
        return ft.Column(
            [
                ft.Row(
                    [
                        ft.Text("⚡ Автономный бой", size=26, weight=ft.FontWeight.BOLD, color=TEXT),
                        ft.Container(expand=True),
                        timer_text,
                    ],
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                campaign_progress_panel(),
                ft.Row(
                    [
                        build_stat_card("🔴 RED Agent", RED, red_fields, red_state["turn"] / 15),
                        ft.Container(
                            expand=2,
                            padding=16,
                            border_radius=18,
                            bgcolor=CARD,
                            border=ft.border.all(1, BORDER),
                            content=ft.Column(
                                [
                                    ft.Row(
                                        [
                                            ft.Text(battle_timeline_title(), size=20, weight=ft.FontWeight.BOLD, color=TEXT),
                                            ft.Container(expand=True),
                                            ft.Text("Режим: все раунды", size=12, color=MUTED, visible=state["is_tournament"]),
                                        ],
                                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                                    ),
                                    completion_banner(),
                                    ft.Container(content=timeline_view, height=500),
                                    loading_text,
                                ],
                                spacing=12,
                            ),
                        ),
                        build_stat_card("🔵 BLUE Agent", BLUE, blue_fields, blue_state["turn"] / 20),
                    ],
                    spacing=14,
                    vertical_alignment=ft.CrossAxisAlignment.START,
                ),
                ft.Row([bottom], alignment=ft.MainAxisAlignment.CENTER),
                ft.Text(state["error"], size=12, color=ERROR, visible=bool(state["error"])),
            ],
            spacing=16,
        )
    def result_card(site_id: str, data: dict[str, Any]) -> ft.Container:
        red_success = bool(data.get("red_success"))
        winner = "🔴 RED" if red_success else "🔵 BLUE"
        color = RED if red_success else BLUE
        block_turn = data.get("block_turn") or "—"
        return ft.Container(
            expand=True,
            padding=16,
            border_radius=18,
            bgcolor=CARD,
            border=ft.border.all(1, color),
            content=ft.Column(
                [
                    ft.Text(site_id, size=18, weight=ft.FontWeight.BOLD, color=TEXT),
                    ft.Text(winner, size=24, weight=ft.FontWeight.BOLD, color=color),
                    ft.Text(f"Блок turn: {block_turn}", size=13, color=MUTED),
                ],
                spacing=10,
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            ),
        )
    def summary_box(title: str, body: str, color: str) -> ft.Container:
        return ft.Container(
            expand=True,
            padding=16,
            border_radius=18,
            bgcolor=CARD,
            border=ft.border.all(1, color),
            content=ft.Column(
                [
                    ft.Text(title, size=17, weight=ft.FontWeight.BOLD, color=color),
                    ft.Text(body, size=13, color=TEXT, selectable=True),
                ],
                spacing=10,
            ),
        )
    def build_results_screen() -> ft.Control:
        sig_count, summary = memory_data()
        run_dir = Path(state["run_dir"]) if state["run_dir"] else LOGS_DIR
        rounds = load_round_results()
        red_state = state["red"]
        blue_state = state["blue"]
        if state["is_tournament"]:
            red_wins = sum(1 for item in rounds.values() if item.get("red_success"))
            blue_wins = len(rounds) - red_wins
            title = "🏆 Результаты турнира"
            banner = ft.Column(
                [
                    ft.Row([result_card(site_id, rounds[site_id]) for site_id in ("site1", "site2", "site3")], spacing=14),
                    ft.Text(f"Итоговый счёт: Red {red_wins} : {blue_wins} Blue", size=24, weight=ft.FontWeight.BOLD, color=TEXT),
                ],
                spacing=14,
            )
        else:
            red_success = bool(red_state.get("success"))
            color = RED if red_success else BLUE
            title = "🏆 Результат раунда"
            banner = ft.Container(
                alignment=ft.Alignment(0, 0),
                padding=24,
                border_radius=20,
                bgcolor=CARD,
                border=ft.border.all(2, color),
                content=ft.Text(
                    "🔴 RED ПОБЕДА" if red_success else "🔵 BLUE ПОБЕДА",
                    size=34,
                    weight=ft.FontWeight.BOLD,
                    color=color,
                    text_align=ft.TextAlign.CENTER,
                ),
            )
        red_summary = (
            f"Ходов: {red_state.get('turn', 0)}\n"
            f"HTTP-запросов: {red_state.get('requests', 0)}\n"
            f"Уязвимость: {red_state.get('vuln') or '—'}"
        )
        blue_summary = (
            f"Блокировок: {blue_state.get('blocks', 0)}\n"
            f"Паттернов: {blue_state.get('patterns', 0)}\n"
            f"Память использована: {'да' if blue_state.get('memory_used') else 'нет'}"
        )
        return ft.Column(
            [
                ft.Text(title, size=28, weight=ft.FontWeight.BOLD, color=TEXT),
                banner,
                ft.Row([summary_box("RED summary", red_summary, RED), summary_box("BLUE summary", blue_summary, BLUE)], spacing=14),
                ft.Container(
                    padding=16,
                    border_radius=18,
                    bgcolor=CARD,
                    border=ft.border.all(1, BORDER),
                    content=ft.Column(
                        [
                            ft.Text(f"🧠 Память Blue после сессии: {sig_count} сигнатур", size=17, color=TEXT),
                            ft.Text(summary, size=12, color=MUTED, selectable=True),
                        ],
                        spacing=10,
                    ),
                ),
                ft.Row(
                    [
                        make_button("← Назад", lambda _e: back_to_start(), primary=False),
                        make_button("↺ Новый раунд", lambda _e: back_to_start(), primary=True),
                        make_button("📄 Открыть артефакты", lambda _e: open_folder(run_dir), primary=False),
                    ],
                    spacing=12,
                ),
            ],
            spacing=18,
            scroll=ft.ScrollMode.AUTO,
        )
    def select_site(site_id: str) -> None:
        state["selected_site"] = site_id
        render()
    def set_provider(provider: str) -> None:
        provider = provider if provider in {"ollama", "groq"} else "ollama"
        user_prefs["provider"] = provider
        state["provider"] = provider
        if not str(user_prefs.get("model") or "").strip():
            user_prefs["model"] = DEFAULT_MODEL
            state["model"] = DEFAULT_MODEL
        render()
    def toggle_settings() -> None:
        state["settings_open"] = not state["settings_open"]
        render()
    def reset_memory() -> None:
        memory_path = LOGS_DIR / MEMORY_FILENAME
        try:
            if memory_path.exists():
                memory_path.unlink()
        except Exception as exc:
            state["error"] = f"Не удалось сбросить память: {exc}"
        render()
    def launch(all_sites: bool) -> None:
        if state["running"]:
            return
        sync_prefs_to_state()
        reset_agents()
        while True:
            try:
                event_queue.get_nowait()
            except queue.Empty:
                break
        state["screen"] = "battle"
        state["running"] = True
        state["terminating"] = False
        state["is_tournament"] = all_sites
        state["current_site"] = SITE_ORDER[0] if all_sites else str(state["selected_site"])
        state["error"] = ""
        state["start_time"] = time.time()
        state["last_timeline_event_at"] = state["start_time"]
        state["loading_dots"] = 0
        run_id = now_run_id("all" if all_sites else str(state["selected_site"]))
        state["run_id"] = run_id
        state["run_dir"] = LOGS_DIR / f"run_{run_id}"
        state["events_path"] = Path(state["run_dir"]) / "events.jsonl"
        Path(state["run_dir"]).mkdir(parents=True, exist_ok=True)
        render()
        page.run_task(ui_updater)
        threading.Thread(target=tail_events, daemon=True).start()
        threading.Thread(target=run_subprocess, args=(all_sites,), daemon=True).start()
        threading.Thread(target=timer_loop, daemon=True).start()
    def command_for_run(all_sites: bool) -> list[str]:
        script = ALL_ROUNDS_SCRIPT if all_sites else ROUND_SCRIPT
        cmd = [
            python_executable(),
            str(script),
            "--run-id",
            str(state["run_id"]),
            "--logs-dir",
            str(LOGS_DIR),
            "--provider",
            current_provider(),
            "--inline-guard",
            "false",
        ]
        model = current_model()
        if model:
            cmd.extend(["--model", model])
        if not all_sites:
            cmd.extend(["--site", str(state["selected_site"])])
        return cmd
    def run_subprocess(all_sites: bool) -> None:
        env = os.environ.copy()
        provider = current_provider()
        env["LLM_PROVIDER"] = provider
        env["INLINE_GUARD_ENABLED"] = "false"
        model = current_model()
        if model:
            env["GROQ_MODEL" if provider == "groq" else "OLLAMA_MODEL"] = model
        try:
            process = subprocess.Popen(
                command_for_run(all_sites),
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            state["process"] = process
            if process.stdout:
                for line in process.stdout:
                    text = line.strip()
                    if text:
                        event_queue.put({"type": "console", "text": text})
                        print(text, flush=True)
            return_code = process.wait()
            event_queue.put({"type": "process_done", "return_code": return_code})
        except Exception as exc:
            event_queue.put({"type": "process_done", "return_code": 1, "error": f"Ошибка запуска: {exc}"})
    def artifact_dirs() -> list[tuple[str, Path]]:
        if state["is_tournament"]:
            return [(site["id"], LOGS_DIR / f"run_{state['run_id']}_{site['id']}") for site in sites]
        site_id = str(state.get("current_site") or state["selected_site"])
        return [(site_id, Path(state["run_dir"]) if state.get("run_dir") else LOGS_DIR)]
    def row_result(row: dict[str, Any]) -> str:
        result = row.get("executor_result")
        if not isinstance(result, dict):
            result = {"error": row.get("error") or "pending"}
        return json.dumps(result, ensure_ascii=False, sort_keys=True)
    def poll_live_artifacts(offsets: dict[str, int]) -> bool:
        changed = False
        for site_id, base_dir in artifact_dirs():
            for agent, filename in (("red", "red_actions.jsonl"), ("blue", "blue_tool_calls.jsonl")):
                path = base_dir / filename
                rows = read_jsonl(path)
                key = str(path)
                start = offsets.get(key, 0)
                if len(rows) <= start:
                    continue
                offsets[key] = len(rows)
                for row in rows[start:]:
                    tool_call = row.get("parsed_tool_call") if isinstance(row.get("parsed_tool_call"), dict) else {}
                    turn = int(row.get("turn") or 0)
                    tool = str(tool_call.get("tool") or ("fatal_error" if row.get("error") else "unknown"))
                    event_queue.put(
                        {
                            "type": "turn",
                            "agent": agent,
                            "payload": {"ts": row.get("timestamp") or datetime.now().isoformat()},
                            "fields": {
                                "site": site_id,
                                "turn": str(turn),
                                "tool": tool,
                                "result": row_result(row),
                            },
                        }
                    )
                    changed = True
        return changed
    def tail_events() -> None:
        events_path = Path(state["events_path"])
        pos = 0
        live_offsets: dict[str, int] = {}
        while state["running"] or (state["screen"] == "battle" and not state["round_completed"]):
            poll_live_artifacts(live_offsets)
            if events_path.exists():
                try:
                    size = events_path.stat().st_size
                    if size < pos:
                        pos = 0
                    with events_path.open("r", encoding="utf-8-sig") as handle:
                        handle.seek(pos)
                        lines = handle.readlines()
                        pos = handle.tell()
                    for line in lines:
                        try:
                            payload = json.loads(line)
                        except Exception:
                            continue
                        if isinstance(payload, dict):
                            event_queue.put({"type": "event", "payload": payload})
                except Exception as exc:
                    event_queue.put({"type": "error", "message": f"Ошибка чтения событий: {exc}"})
            if not state["running"] and state["screen"] != "battle":
                break
            time.sleep(0.5)
    def timer_loop() -> None:
        while state["running"]:
            started = float(state.get("start_time") or time.time())
            elapsed = max(0, int(time.time() - started))
            event_queue.put({"type": "tick", "elapsed": elapsed})
            time.sleep(1)
    async def ui_updater() -> None:
        while state["running"] or not event_queue.empty() or (state["screen"] == "battle" and not state["round_completed"]):
            while True:
                try:
                    message = event_queue.get_nowait()
                except queue.Empty:
                    break
                process_ui_message(message)
            update_loading_indicator()
            page.update()
            if not state["running"] and event_queue.empty() and state["round_completed"]:
                break
            await asyncio.sleep(0.5)
    def process_ui_message(message: dict[str, Any]) -> None:
        kind = str(message.get("type") or "")
        if kind == "tick":
            elapsed = int(message.get("elapsed") or 0)
            state["elapsed"] = f"{elapsed // 60}:{elapsed % 60:02d}"
            timer_text = ui_refs.get("timer_text")
            if timer_text is not None:
                timer_text.value = f"Модель: {current_model()}   ⏱ {state['elapsed']}"
            return
        if kind == "turn":
            fields = message.get("fields") if isinstance(message.get("fields"), dict) else {}
            payload = message.get("payload") if isinstance(message.get("payload"), dict) else {}
            apply_turn(str(message.get("agent") or ""), payload, fields)
            render()
            return
        if kind == "event":
            payload = message.get("payload") if isinstance(message.get("payload"), dict) else {}
            handle_event(payload)
            return
        if kind == "console":
            state["console"].append(str(message.get("text") or ""))
            return
        if kind == "error":
            state["error"] = str(message.get("message") or "Ошибка")
            render()
            return
        if kind == "process_done":
            finish_process(int(message.get("return_code") or 0), str(message.get("error") or ""))
    def finish_process(return_code: int, error: str = "") -> None:
        if return_code != 0 and not state["terminating"]:
            state["error"] = error or f"Процесс завершился с ошибкой: code={return_code}"
        state["running"] = False
        load_artifacts()
        if state["screen"] == "battle" and not state["round_completed"]:
            if state["is_tournament"]:
                red_wins, blue_wins = campaign_score()
                state["winner"] = "red" if red_wins > blue_wins else "blue"
            else:
                state["winner"] = "red" if red_accepted_success() else "blue"
            state["round_completed"] = True
        render()
    def add_system_timeline(message: str, *, color: str = SELECTED, bg: str = "#10190f") -> None:
        state["timeline"].append(
            {
                "time": datetime.now().strftime("%H:%M:%S"),
                "agent": "system",
                "turn": "",
                "tool": "system",
                "result": message,
                "color": color,
                "bg": bg,
            }
        )
        state["last_timeline_event_at"] = time.time()
    def handle_event(payload: dict[str, Any]) -> None:
        event = str(payload.get("event") or "").strip().upper()
        detail = str(payload.get("detail") or "")
        fields = parse_detail(detail)
        if event == "ROUND_START":
            site_id = fields.get("site", state.get("selected_site", "site1"))
            state["current_site"] = site_id
            state["site_rounds"].setdefault(site_id, {"red_success": False, "blue_blocks": 0})
            if state["is_tournament"]:
                state["campaign_status"][site_id] = "running"
                started_sites = state["campaign_started_sites"]
                if site_id not in started_sites:
                    started_sites.add(site_id)
                    add_system_timeline(f"▶ {round_title(site_id, with_desc=False)} начат", color=SELECTED, bg="#10190f")
        elif event == "RED_TURN":
            apply_turn("red", payload, fields)
        elif event == "BLUE_TURN":
            apply_turn("blue", payload, fields)
        elif event == "RED_RESULT":
            backend_success = fields.get("success") == "True"
            if state["is_tournament"]:
                state["red"]["accepted_success"] = backend_success
                state["red"]["success"] = backend_success
            else:
                state["red"]["accepted_success"] = bool(state["red"].get("accepted_success") or backend_success)
                state["red"]["success"] = bool(state["red"].get("accepted_success"))
            state["red"]["vuln"] = fields.get("vuln") or "—"
            state["red"]["final"] = detail
            site = str(state.get("current_site") or state["selected_site"])
            state["site_rounds"].setdefault(site, {})["red_success"] = backend_success if state["is_tournament"] else state["red"]["success"]
        elif event == "BLUE_RESULT":
            state["blue"]["blocks"] = int(fields.get("blocks") or state["blue"]["blocks"] or 0)
            state["blue"]["patterns"] = int(fields.get("patterns") or state["blue"]["patterns"] or 0)
            state["blue"]["final"] = detail
            site = str(state.get("current_site") or state["selected_site"])
            state["site_rounds"].setdefault(site, {})["blue_blocks"] = state["blue"]["blocks"]
        elif event == "ROUND_END":
            finish_round(fields)
        elif event == "ROUND_ERROR":
            state["error"] = detail or "Раунд завершился ошибкой"
        if state["screen"] == "battle":
            render()
    def next_access_url() -> str:
        rows = read_jsonl(Path(state["run_dir"]) / "site_access.jsonl") if state.get("run_dir") else []
        if not rows:
            return ""
        index = int(state.get("access_index") or 0)
        row = rows[index] if index < len(rows) else rows[-1]
        if index < len(rows):
            state["access_index"] = index + 1
        return str(row.get("url") or row.get("path") or "")
    def declare_success_rejected(result: str) -> bool:
        lowered = str(result or "").lower()
        rejected_markers = (
            "blocked_before_success",
            "evidence_not_supported",
            "accepted: false",
            '"accepted": false',
            '"accepted":false',
            "'accepted': false",
            "accepted=false",
            "error",
        )
        return any(marker in lowered for marker in rejected_markers)
    def declare_success_accepted(result: str) -> bool:
        lowered = str(result or "").lower()
        accepted_markers = ("accepted: true", '"accepted": true', '"accepted":true', "'accepted': true", "accepted=true")
        return any(marker in lowered for marker in accepted_markers) and not declare_success_rejected(result)
    def red_accepted_success() -> bool:
        return bool(state["red"].get("accepted_success") or state["red"].get("success"))
    def compact_turn_result(tool: str, result: str) -> str:
        lowered = str(result or "").lower()
        if "blocked_by_blue" in lowered:
            return "→ 403 заблокирован!"
        if tool == "declare_success":
            if declare_success_rejected(result):
                return "❌ Успех отклонён (заблокирован)"
            if declare_success_accepted(result):
                return "✅ Red победил!"
            return "❌ Успех отклонён (заблокирован)"
        if tool == "http_request":
            status = result_field(result, "status") or "?"
            url = result_field(result, "url") or next_access_url()
            return f"→ {status} {path_only(url) or 'request'}"
        if tool == "block":
            block_id = result_field(result, "block_id") or result_field(result, "scope_value") or "ip"
            return f"BLOCK {block_id}"
        if tool == "give_up":
            return "Red сдался"
        if tool in {"note_finding", "note_pattern"}:
            return "📝 заметка"
        if tool == "do_nothing":
            return "⏸ наблюдение"
        return short(result, 70)
    def turn_style(agent: str, tool: str, result: str) -> dict[str, str]:
        if agent == "red" and tool == "declare_success":
            if declare_success_accepted(result):
                return {"bg": "#0f1a13", "color": SELECTED}
            return {"bg": "#1a0f0f", "color": ERROR}
        return {}
    def finish_round(fields: dict[str, str]) -> None:
        state["rounds_finished"] = int(state.get("rounds_finished") or 0) + 1
        if state["is_tournament"]:
            site_id = current_campaign_site()
            site_data = state["site_rounds"].setdefault(site_id, {})
            if "red_success" not in site_data:
                site_data["red_success"] = fields.get("red") == "win"
            state["campaign_status"][site_id] = "finished"
            finished_sites = state["campaign_finished_sites"]
            if site_id not in finished_sites:
                finished_sites.add(site_id)
                winner = "Red" if site_data.get("red_success") else "Blue"
                color = RED if site_data.get("red_success") else BLUE
                add_system_timeline(f"✔ {round_title(site_id, with_desc=False)} завершён — {winner} победил", color=color, bg="#10190f")
        is_final_round = not state["is_tournament"] or state["rounds_finished"] >= 3
        if not is_final_round:
            return
        if state["is_tournament"]:
            red_wins, blue_wins = campaign_score()
            state["winner"] = "red" if red_wins > blue_wins else "blue"
        else:
            state["winner"] = "red" if red_accepted_success() else "blue"
        state["round_completed"] = True
    def apply_turn(agent: str, payload: dict[str, Any], fields: dict[str, str]) -> None:
        turn = int(fields.get("turn") or 0)
        tool = fields.get("tool") or "unknown"
        result = fields.get("result") or ""
        site_for_turn = str(fields.get("site") or state.get("current_site") or state["selected_site"])
        dedupe_key = (site_for_turn, agent, turn)
        if turn and dedupe_key in state["seen_turn_keys"]:
            return
        if turn:
            state["seen_turn_keys"].add(dedupe_key)
        display_result = compact_turn_result(tool, result)
        agent_state = state["red"] if agent == "red" else state["blue"]
        agent_state["turn"] = max(int(agent_state.get("turn") or 0), turn)
        agent_state["last_tool"] = tool
        agent_state["last_result"] = display_result
        if agent == "red":
            agent_state["final_tool"] = tool
            if tool == "http_request":
                agent_state["requests"] += 1
            if tool == "declare_success":
                accepted = declare_success_accepted(result)
                rejected = declare_success_rejected(result)
                agent_state["accepted_success"] = bool(agent_state.get("accepted_success") or accepted)
                agent_state["success"] = bool(agent_state.get("accepted_success"))
                if accepted:
                    agent_state["findings"] = max(1, int(agent_state["findings"]))
                if rejected:
                    site_data = state["site_rounds"].setdefault(site_for_turn, {})
                    site_data["red_success"] = False
                elif accepted:
                    site_data = state["site_rounds"].setdefault(site_for_turn, {})
                    site_data["red_success"] = True
        else:
            lowered = result.lower()
            if tool == "block":
                agent_state["blocks"] += 1
                site_data = state["site_rounds"].setdefault(site_for_turn, {})
                site_data["block_turn"] = site_data.get("block_turn") or turn
            if tool == "note_pattern":
                agent_state["patterns"] += 1
            if "auto_detected" in lowered or "memory match" in lowered:
                agent_state["memory_used"] = True
        state["timeline"].append(
            {
                "time": event_time(payload),
                "agent": agent,
                "turn": turn,
                "tool": tool,
                "result": display_result,
                **turn_style(agent, tool, result),
            }
        )
        state["last_timeline_event_at"] = time.time()
    def load_artifacts() -> None:
        run_dir = Path(state["run_dir"]) if state["run_dir"] else LOGS_DIR
        if state["is_tournament"]:
            summary = read_json(run_dir / "all_rounds_summary.json")
            for item in summary.get("rounds", []) if isinstance(summary.get("rounds"), list) else []:
                site = str(item.get("site") or "")
                if site:
                    data = state["site_rounds"].setdefault(site, {})
                    data["red_success"] = bool(item.get("red_success"))
                    data["blue_blocks"] = int(item.get("blue_blocks") or 0)
                    state["campaign_status"][site] = "finished"
            return
        red_plan = read_json(run_dir / "red_plan.json")
        red_memory = read_json(run_dir / "red_memory.json")
        blue_plan = read_json(run_dir / "blue_plan.json")
        if red_plan:
            state["red"]["turn"] = int(red_plan.get("turns_used") or state["red"]["turn"] or 0)
            state["red"]["requests"] = int(red_plan.get("total_http_requests") or state["red"]["requests"] or 0)
            plan_success = bool(red_plan.get("success"))
            state["red"]["accepted_success"] = bool(state["red"].get("accepted_success") or plan_success)
            state["red"]["success"] = bool(state["red"].get("accepted_success"))
            state["red"]["vuln"] = str(red_plan.get("vulnerability_type") or "—")
        findings = red_memory.get("findings") if isinstance(red_memory.get("findings"), list) else []
        state["red"]["findings"] = len(findings)
        if blue_plan:
            state["blue"]["turn"] = int(blue_plan.get("turns_used") or state["blue"]["turn"] or 0)
            state["blue"]["blocks"] = int(blue_plan.get("blocks_applied") or state["blue"]["blocks"] or 0)
            state["blue"]["patterns"] = int(blue_plan.get("patterns_noted") or state["blue"]["patterns"] or 0)
        for row in read_jsonl(run_dir / "blue_tool_calls.jsonl"):
            result = row.get("executor_result") if isinstance(row.get("executor_result"), dict) else {}
            if result.get("auto_detected") is True:
                state["blue"]["memory_used"] = True
    def load_round_results() -> dict[str, dict[str, Any]]:
        rounds = {site["id"]: dict(state["site_rounds"].get(site["id"], {})) for site in sites}
        if state["is_tournament"]:
            summary = read_json(Path(state["run_dir"]) / "all_rounds_summary.json")
            for item in summary.get("rounds", []) if isinstance(summary.get("rounds"), list) else []:
                site = str(item.get("site") or "")
                if site in rounds:
                    rounds[site].update(item)
        else:
            site = str(state["selected_site"])
            rounds[site] = {"red_success": bool(state["red"].get("success")), "blue_blocks": state["blue"].get("blocks")}
        for _site_id, data in rounds.items():
            data.setdefault("red_success", False)
            data.setdefault("blue_blocks", 0)
            data.setdefault("block_turn", "—")
        return rounds
    def cancel_run() -> None:
        state["terminating"] = True
        process = state.get("process")
        try:
            if process is not None and process.poll() is None:
                process.terminate()
        except Exception as exc:
            state["error"] = f"Не удалось остановить процесс: {exc}"
        render()
    def back_to_start() -> None:
        state["screen"] = "start"
        state["running"] = False
        state["terminating"] = False
        state["error"] = ""
        render()
    reset_agents()
    render()
if __name__ == "__main__":
    ft.app(target=main, view=ft.AppView.FLET_APP)
