# control_center.py
import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import warnings
from datetime import datetime
from pathlib import Path

import flet as ft
import requests

# Чтобы терминал не засыпало DeprecationWarning
warnings.filterwarnings("ignore", category=DeprecationWarning)

ROOT = Path(__file__).resolve().parent
APP_DIR = ROOT / "app"
REPORTS_DIR = ROOT / "reports"
LOG_FILE = ROOT / "logs" / "server.log"

HOST = "127.0.0.1"
PORT = 5000
BASE_URL = f"http://{HOST}:{PORT}"
LOGIN_URL = f"{BASE_URL}/login"

# Иконки: ft.icons (старое) / ft.Icons (новое)
ICONS = getattr(ft, "icons", None) or getattr(ft, "Icons", None)


def I(name: str):
    if ICONS is None:
        return None
    return getattr(ICONS, name, getattr(ICONS, "SECURITY", getattr(ICONS, "INFO", None)))


def border_all(width: int, color: str):
    Border = getattr(ft, "Border", None)
    if Border and hasattr(Border, "all"):
        return Border.all(width, color)
    if hasattr(ft, "border") and hasattr(ft.border, "all"):
        return ft.border.all(width, color)
    return None


def make_button(label: str, icon, on_click):
    """
    Делает кнопку максимально совместимо:
    1) ft.Button(content=...) (актуальные версии)
    2) ft.Button(text=...) / ft.Button(label, ...)
    3) ft.ElevatedButton(...) как fallback
    """
    Btn = getattr(ft, "Button", None)
    if Btn is not None:
        # Самый частый вариант (у тебя именно он): content=
        try:
            return Btn(content=label, icon=icon, on_click=on_click)
        except TypeError:
            pass
        # Иногда встречается text=
        try:
            return Btn(text=label, icon=icon, on_click=on_click)
        except TypeError:
            pass
        # Иногда первый позиционный аргумент
        try:
            return Btn(label, icon=icon, on_click=on_click)
        except TypeError:
            pass

    # Fallback (всегда был в старых версиях)
    EB = getattr(ft, "ElevatedButton", None)
    if EB is not None:
        try:
            return EB(text=label, icon=icon, on_click=on_click)
        except TypeError:
            return EB(label, icon=icon, on_click=on_click)

    raise RuntimeError("No Button/ElevatedButton control found in this Flet version.")


# Цвета (HEX)
CLR_CYAN = "#4DD0E1"
CLR_BLUE = "#64B5F6"
CLR_GREEN = "#81C784"
CLR_AMBER = "#FFD54F"
CLR_RED = "#E57373"
CLR_TEXT = "#E6EAF0"
CLR_BG = "#0B0F14"
CLR_PANEL = "#111827"
CLR_PANEL2 = "#0F172A"
CLR_BORDER = "#243244"


class Pipeline:
    def __init__(self):
        self.server_proc: subprocess.Popen | None = None
        self.server_external: bool = False
        self.python_executable = self.resolve_python_executable()
        self.runtime_env = self.build_runtime_env()

    @staticmethod
    def resolve_python_executable() -> str:
        win_venv = ROOT / ".venv" / "Scripts" / "python.exe"
        posix_venv = ROOT / ".venv" / "bin" / "python"
        if win_venv.exists():
            return str(win_venv)
        if posix_venv.exists():
            return str(posix_venv)
        return sys.executable

    @staticmethod
    def build_runtime_env() -> dict[str, str]:
        env = os.environ.copy()
        env.setdefault("SEED_ADMIN_PASSWORD", "secret123")
        return env

    @staticmethod
    def is_port_open(host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            return False

    def init_db(self):
        db_script = APP_DIR / "db_init.py"
        if not db_script.exists():
            return 2, "", f"Missing file: {db_script}"

        p = subprocess.run(
            [self.python_executable, str(db_script)],
            cwd=str(APP_DIR),
            capture_output=True,
            text=True,
            env=self.runtime_env,
        )
        return p.returncode, p.stdout, p.stderr

    def start_server(self):
        # если порт занят — считаем, что сервер уже работает
        if self.is_port_open(HOST, PORT):
            self.server_external = True
            return True, "Server already running (external)."

        main_py = APP_DIR / "main.py"
        if not main_py.exists():
            return False, f"Missing file: {main_py}"

        self.server_external = False
        self.server_proc = subprocess.Popen(
            [self.python_executable, str(main_py)],
            cwd=str(APP_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=self.runtime_env,
        )
        return True, f"Server process started ({self.python_executable})."

    def wait_server_ready(self, timeout_sec=12) -> bool:
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < timeout_sec:
            if self.is_port_open(HOST, PORT):
                return True
            time.sleep(0.2)
        return False

    def stop_server(self):
        if self.server_external:
            return False, "External server detected: not stopping it."

        if not self.server_proc:
            return True, "No server process to stop."

        if self.server_proc.poll() is None:
            self.server_proc.terminate()
            try:
                self.server_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.server_proc.kill()

        self.server_proc = None
        return True, "Server stopped."

    def run_red_sqli(self):
        payload = {"username": "admin", "password": "' OR '1'='1"}
        r = requests.post(LOGIN_URL, data=payload, timeout=5)
        return r.status_code, r.text

    def run_blue_scan(self):
        if not LOG_FILE.exists():
            return []
        suspicious = []
        for line in LOG_FILE.read_text(encoding="utf-8").splitlines():
            up = line.upper()
            if (" OR " in up) or ("UNION" in up) or ("SELECT" in up) or ("--" in up) or ("/*" in up):
                suspicious.append(line)
        return suspicious

    def run_pytest(self):
        p = subprocess.run(
            [self.python_executable, "-m", "pytest", "blue_agent/test_patch.py", "-q"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            env=self.runtime_env,
        )
        return p.returncode, p.stdout, p.stderr

    def save_metrics(self, metrics: dict) -> Path:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        out = REPORTS_DIR / f"run_{run_id}.json"
        out.write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
        return out


def main(page: ft.Page):
    page.title = "Red vs Blue • Control Center"
    page.theme_mode = ft.ThemeMode.DARK
    page.window_width = 980
    page.window_height = 720
    page.bgcolor = CLR_BG

    # гарантируем директории
    (ROOT / "logs").mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    pipe = Pipeline()
    running = {"flag": False}

    console = ft.TextField(
        value="",
        multiline=True,
        read_only=True,
        expand=True,
        border_color=CLR_BORDER,
        text_style=ft.TextStyle(font_family="Consolas", size=13, color=CLR_TEXT),
        bgcolor=CLR_PANEL2,
    )

    def log(msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        console.value += f"[{ts}] {msg}\n"
        page.update()

    status = ft.Text(value="READY", color=CLR_GREEN, size=14)

    def set_status(text: str, color: str):
        status.value = text
        status.color = color
        page.update()

    async def run_safe(title: str, action_coro):
        set_status(f"RUNNING: {title}", CLR_AMBER)
        t0 = time.perf_counter()
        try:
            result = await action_coro
            dt = time.perf_counter() - t0
            set_status(f"OK: {title} ({dt:.2f}s)", CLR_GREEN)
            return True, result, dt
        except Exception as e:
            dt = time.perf_counter() - t0
            set_status(f"FAIL: {title} ({dt:.2f}s)", CLR_RED)
            log(f"[ERROR] {title}: {e}")
            return False, None, dt

    def launch(coro):
        async def _runner():
            try:
                await coro
            except Exception as e:
                # сюда попадает только то, что не поймали внутри run_safe
                log(f"[TASK ERROR] {e}")

        asyncio.create_task(_runner())

    async def do_init_db(_e=None):
        rc, out, err = await asyncio.to_thread(pipe.init_db)
        log("db_init.py executed")
        if out.strip():
            log(out.strip())
        if err.strip():
            log(err.strip())
        if rc != 0:
            raise RuntimeError(f"DB init failed (rc={rc})")
        return rc

    async def do_start_server(_e=None):
        ok, msg = await asyncio.to_thread(pipe.start_server)
        log(msg)
        if not ok:
            raise RuntimeError(msg)

        ready = await asyncio.to_thread(pipe.wait_server_ready, 12)
        if not ready:
            raise RuntimeError(f"Server not ready on {BASE_URL}")
        log(f"Server is listening on {BASE_URL}")
        return True

    async def do_stop_server(_e=None):
        ok, msg = await asyncio.to_thread(pipe.stop_server)
        log(msg)
        if not ok:
            raise RuntimeError(msg)
        return True

    async def do_red(_e=None):
        code, text = await asyncio.to_thread(pipe.run_red_sqli)
        log(f"[RED] status={code} resp={text[:160]}")
        return code

    async def do_blue(_e=None):
        findings = await asyncio.to_thread(pipe.run_blue_scan)
        log(f"[BLUE] findings={len(findings)}")
        if findings:
            log(f"[BLUE] first: {findings[0][:200]}")
        return len(findings)

    async def do_pytest(_e=None):
        rc, out, err = await asyncio.to_thread(pipe.run_pytest)
        log(f"[PYTEST] returncode={rc}")
        tail = "\n".join(out.splitlines()[-14:])
        if tail.strip():
            log(tail)
        if err.strip():
            log(err.strip())
        if rc != 0:
            raise RuntimeError("Pytest failed")
        return rc

    async def do_run_all(_e=None):
        if running["flag"]:
            log("RUN ALL ignored: already running.")
            return
        running["flag"] = True

        metrics = {"steps": {}, "results": {}}
        try:
            ok, _, dt = await run_safe("Init DB", do_init_db())
            metrics["steps"]["init_db_sec"] = round(dt, 4)
            if not ok:
                return

            ok, _, dt = await run_safe("Start Server", do_start_server())
            metrics["steps"]["start_server_sec"] = round(dt, 4)
            if not ok:
                return

            ok, red_code, dt = await run_safe("Red SQLi", do_red())
            metrics["steps"]["red_sec"] = round(dt, 4)
            metrics["results"]["red_status"] = red_code
            if not ok:
                return

            ok, blue_cnt, dt = await run_safe("Blue Scan", do_blue())
            metrics["steps"]["blue_sec"] = round(dt, 4)
            metrics["results"]["blue_findings"] = blue_cnt
            if not ok:
                return

            ok, _, dt = await run_safe("Pytest", do_pytest())
            metrics["steps"]["pytest_sec"] = round(dt, 4)
            if not ok:
                return

            out_path = await asyncio.to_thread(pipe.save_metrics, metrics)
            log(f"[REPORT] saved: {out_path}")

        finally:
            running["flag"] = False

    header = ft.Container(
        content=ft.Row(
            [
                ft.Icon(I("SECURITY"), color=CLR_CYAN),
                ft.Text("Red vs Blue • Control Center", size=22, weight=ft.FontWeight.BOLD, color=CLR_TEXT),
                ft.Container(expand=True),
                status,
            ],
            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
        ),
        padding=12,
        bgcolor=CLR_PANEL,
        border_radius=12,
        border=border_all(1, CLR_BORDER),
    )

    # Wrap нет в твоей версии -> Row(wrap=True)
    buttons = ft.Row(
        wrap=True,
        spacing=10,
        controls=[
            make_button("Init SQLite", I("STORAGE"), lambda e: launch(run_safe("Init DB", do_init_db(e)))),
            make_button("Start Server", I("PLAY_ARROW"), lambda e: launch(run_safe("Start Server", do_start_server(e)))),
            make_button("Stop Server", I("STOP"), lambda e: launch(run_safe("Stop Server", do_stop_server(e)))),
            make_button("Run Red (SQLi)", I("BUG_REPORT"), lambda e: launch(run_safe("Red SQLi", do_red(e)))),
            make_button("Run Blue (Scan)", I("SEARCH"), lambda e: launch(run_safe("Blue Scan", do_blue(e)))),
            make_button("Run Pytest", I("CHECK_CIRCLE"), lambda e: launch(run_safe("Pytest", do_pytest(e)))),
            make_button("RUN ALL", I("ROCKET_LAUNCH"), lambda e: launch(do_run_all(e))),
        ],
    )

    page.add(
        ft.Column(
            [
                header,
                buttons,
                ft.Text("Console", size=14, weight=ft.FontWeight.W_600, color=CLR_BLUE),
                ft.Container(content=console, expand=True, padding=8, border_radius=12, bgcolor=CLR_PANEL2),
            ],
            expand=True,
            spacing=12,
        )
    )

    log("Ready. Use buttons or RUN ALL. (Local lab only.)")


if hasattr(ft, "run"):
    ft.run(main)
else:
    ft.app(main)
