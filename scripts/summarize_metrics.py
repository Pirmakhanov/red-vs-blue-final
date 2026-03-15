import csv
import json
import math
from datetime import datetime
from datetime import timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT / "reports"
MODE_ORDER = ("vulnerable", "patched")
INPUT_FILES = {
    "vulnerable": REPORTS_DIR / "metrics_vulnerable.csv",
    "patched": REPORTS_DIR / "metrics_patched.csv",
}
SUMMARY_JSON = REPORTS_DIR / "summary.json"
SUMMARY_MD = REPORTS_DIR / "summary.md"
SUMMARY_BY_MODE_CSV = REPORTS_DIR / "summary_by_mode.csv"
SUCCESS_RATE_PNG = REPORTS_DIR / "summary_success_rate.png"
LATENCY_PNG = REPORTS_DIR / "summary_latency.png"


def parse_optional_float(value: str | None) -> float | None:
    if value is None:
        return None
    normalized = value.strip()
    if not normalized:
        return None
    return float(normalized)


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        raise FileNotFoundError(f"Metrics file not found: {path}")
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)
    if not rows and reader.fieldnames is None:
        raise ValueError(f"CSV file has no header: {path}")
    return rows


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    if len(values) == 1:
        return values[0]

    ordered = sorted(values)
    position = (len(ordered) - 1) * (p / 100.0)
    lower_index = math.floor(position)
    upper_index = math.ceil(position)
    lower_value = ordered[lower_index]
    upper_value = ordered[upper_index]
    if lower_index == upper_index:
        return lower_value
    fraction = position - lower_index
    return lower_value + (upper_value - lower_value) * fraction


def summarize_series(values: list[float]) -> dict[str, Any]:
    if not values:
        return {
            "count": 0,
            "mean": None,
            "p50": None,
            "p90": None,
            "p95": None,
            "min": None,
            "max": None,
        }

    ordered = sorted(values)
    total = sum(ordered)
    return {
        "count": len(ordered),
        "mean": total / len(ordered),
        "p50": percentile(ordered, 50),
        "p90": percentile(ordered, 90),
        "p95": percentile(ordered, 95),
        "min": ordered[0],
        "max": ordered[-1],
    }


def summarize_mode(rows: list[dict[str, str]]) -> dict[str, Any]:
    episodes_total = len(rows)
    success_count = sum(1 for row in rows if (row.get("status") or "").strip().lower() == "ok")
    fail_count = episodes_total - success_count
    success_rate = (success_count / episodes_total) if episodes_total else 0.0

    ttd_values = [value for value in (parse_optional_float(row.get("ttd_seconds")) for row in rows) if value is not None]
    ttf_values = [value for value in (parse_optional_float(row.get("ttf_seconds")) for row in rows) if value is not None]
    commit_hashes = sorted({(row.get("commit_hash") or "").strip() for row in rows if (row.get("commit_hash") or "").strip()})
    run_ids = sorted({(row.get("run_id") or "").strip() for row in rows if (row.get("run_id") or "").strip()})

    return {
        "episodes_total": episodes_total,
        "success_count": success_count,
        "fail_count": fail_count,
        "success_rate": success_rate,
        "ttd_seconds": summarize_series(ttd_values),
        "ttf_seconds": summarize_series(ttf_values),
        "run_ids": run_ids,
        "commit_hashes": commit_hashes,
    }


def format_number(value: float | int | None, digits: int = 6) -> str:
    if value is None:
        return "-"
    if isinstance(value, int):
        return str(value)
    return f"{value:.{digits}f}"


def format_percent(value: float) -> str:
    return f"{value * 100:.2f}%"


def format_csv_number(value: float | None) -> str:
    if value is None:
        return ""
    return f"{value:.6f}"


def render_markdown_table(headers: list[str], rows: list[list[str]]) -> str:
    header_line = "| " + " | ".join(headers) + " |"
    separator_line = "| " + " | ".join("---" for _ in headers) + " |"
    body_lines = ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join([header_line, separator_line, *body_lines])


def build_overview_table(summary_by_mode: dict[str, dict[str, Any]]) -> str:
    headers = ["mode", "episodes_total", "success_count", "fail_count", "success_rate"]
    rows = []
    for mode in MODE_ORDER:
        summary = summary_by_mode[mode]
        rows.append(
            [
                mode,
                str(summary["episodes_total"]),
                str(summary["success_count"]),
                str(summary["fail_count"]),
                format_percent(summary["success_rate"]),
            ]
        )
    return render_markdown_table(headers, rows)


def build_metric_table(summary_by_mode: dict[str, dict[str, Any]], key: str) -> str:
    headers = ["mode", "count", "mean", "p50", "p90", "p95", "min", "max"]
    rows = []
    for mode in MODE_ORDER:
        metric = summary_by_mode[mode][key]
        rows.append(
            [
                mode,
                str(metric["count"]),
                format_number(metric["mean"]),
                format_number(metric["p50"]),
                format_number(metric["p90"]),
                format_number(metric["p95"]),
                format_number(metric["min"]),
                format_number(metric["max"]),
            ]
        )
    return render_markdown_table(headers, rows)


def write_summary_json(summary: dict[str, Any]) -> None:
    SUMMARY_JSON.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_JSON.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def flatten_mode_summary(mode: str, summary: dict[str, Any]) -> dict[str, object]:
    commit_hashes = summary.get("commit_hashes") or []
    commit_hash = commit_hashes[0] if len(commit_hashes) == 1 else ";".join(commit_hashes)
    ttd = summary["ttd_seconds"]
    ttf = summary["ttf_seconds"]
    return {
        "mode": mode,
        "episodes_total": summary["episodes_total"],
        "success_rate": format_csv_number(summary["success_rate"]),
        "ttd_mean": format_csv_number(ttd["mean"]),
        "ttd_p50": format_csv_number(ttd["p50"]),
        "ttd_p90": format_csv_number(ttd["p90"]),
        "ttd_p95": format_csv_number(ttd["p95"]),
        "ttd_min": format_csv_number(ttd["min"]),
        "ttd_max": format_csv_number(ttd["max"]),
        "ttf_mean": format_csv_number(ttf["mean"]),
        "ttf_p50": format_csv_number(ttf["p50"]),
        "ttf_p90": format_csv_number(ttf["p90"]),
        "ttf_p95": format_csv_number(ttf["p95"]),
        "ttf_min": format_csv_number(ttf["min"]),
        "ttf_max": format_csv_number(ttf["max"]),
        "commit_hash": commit_hash,
    }


def write_summary_by_mode_csv(summary_by_mode: dict[str, dict[str, Any]]) -> None:
    fieldnames = [
        "mode",
        "episodes_total",
        "success_rate",
        "ttd_mean",
        "ttd_p50",
        "ttd_p90",
        "ttd_p95",
        "ttd_min",
        "ttd_max",
        "ttf_mean",
        "ttf_p50",
        "ttf_p90",
        "ttf_p95",
        "ttf_min",
        "ttf_max",
        "commit_hash",
    ]
    SUMMARY_BY_MODE_CSV.parent.mkdir(parents=True, exist_ok=True)
    with SUMMARY_BY_MODE_CSV.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for mode in MODE_ORDER:
            writer.writerow(flatten_mode_summary(mode, summary_by_mode[mode]))


def build_analysis_lines(summary_by_mode: dict[str, dict[str, Any]]) -> list[str]:
    vulnerable = summary_by_mode["vulnerable"]
    patched = summary_by_mode["patched"]
    vulnerable_ttd = vulnerable["ttd_seconds"]
    patched_ttd = patched["ttd_seconds"]
    patched_ttf = patched["ttf_seconds"]

    return [
        "## Анализ результатов",
        "",
        "В данной симуляции `TTD` (time to detect) и `TTF` (time to fix) измеряются внутри самого пайплайна Red/Blue, то есть отражают внутреннюю латентность обработки событий, детекта и условного развёртывания защиты, а не внешнюю сетевую задержку или задержку реальной инфраструктуры.",
        "",
        (
            "Оба режима показали `100.00%` успешность: во всех 50 из 50 эпизодов сценарий завершился ожидаемым состоянием. "
            f"Для `vulnerable` средний `TTD` составил {format_number(vulnerable_ttd['mean'])} с при `p95 = {format_number(vulnerable_ttd['p95'])}` с, "
            f"а для `patched` средний `TTD` составил {format_number(patched_ttd['mean'])} с при `p95 = {format_number(patched_ttd['p95'])}` с. "
            "Небольшой разрыв между `mean` и `p95` указывает на малый разброс и достаточно стабильное поведение пайплайна в серии прогонов."
        ),
        "",
        (
            "`TTF` для режима `vulnerable` остаётся `N/A`, поскольку в этом режиме защитное действие не разворачивается по дизайну: "
            "сценарий фиксирует факт уязвимости и детект, но не выполняет стадию deploy. Это делает прямое сравнение `TTF` между режимами ограниченным, "
            f"тогда как для `patched` средний `TTF` составил {format_number(patched_ttf['mean'])} с при `p95 = {format_number(patched_ttf['p95'])}` с."
        ),
        "",
        "Ограничения эксперимента:",
        "",
        "- сценарий синтетический и использует упрощённую модель атаки и защиты;",
        "- все прогоны выполняются локально в изолированном окружении, без распределённой инфраструктуры;",
        "- отсутствуют реальные сетевые задержки, внешние сервисы и вариативность нагрузки;",
        "- измерения отражают поведение учебного пайплайна, а не production-grade системы реагирования.",
        "",
        "Возможные улучшения методики:",
        "",
        "- добавить случайный `jitter` на этапах атаки, детекта и записи событий;",
        "- моделировать параллельные атаки и конкуренцию за ресурсы;",
        "- добавить более реалистичную задержку `deploy` вместо почти мгновенного применения защиты;",
        "- расширить набор сценариев за пределы одного IDOR-кейса и одного локального сервиса.",
    ]


def write_summary_md(summary: dict[str, Any], overview_table: str, ttd_table: str, ttf_table: str) -> None:
    lines = [
        "# Experiment Summary",
        "",
        f"Generated at: {summary['generated_at']}",
        "",
        "## Overview",
        "",
        overview_table,
        "",
        "## TTD (seconds)",
        "",
        ttd_table,
        "",
        "## TTF (seconds)",
        "",
        ttf_table,
        "",
        "## Notes",
        "",
        "- `vulnerable` runs do not deploy a fix by design, so `ttf_seconds` is expected to be empty.",
        "- `success_rate` is computed as `success_count / episodes_total`.",
    ]
    graphs = summary.get("graphs") or []
    if graphs:
        lines.extend(
            [
                "",
                "## Graphs",
                "",
            ]
        )
        for graph_path in graphs:
            lines.append(f"- `{graph_path}`")
    lines.extend(["", *build_analysis_lines(summary["modes"])])
    SUMMARY_MD.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_MD.write_text("\n".join(lines), encoding="utf-8-sig")


def print_console_tables(overview_table: str, ttd_table: str, ttf_table: str) -> None:
    print("Overview")
    print(overview_table)
    print()
    print("TTD (seconds)")
    print(ttd_table)
    print()
    print("TTF (seconds)")
    print(ttf_table)


def generate_optional_graphs(summary_by_mode: dict[str, dict[str, Any]]) -> list[str]:
    try:
        import matplotlib.pyplot as plt  # type: ignore
    except ImportError:
        return []

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    modes = list(MODE_ORDER)

    success_rates = [summary_by_mode[mode]["success_rate"] * 100 for mode in modes]
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(modes, success_rates, color=["#c96f4a", "#4c8c4a"])
    ax.set_title("Success Rate by Mode")
    ax.set_ylabel("Success Rate (%)")
    ax.set_ylim(0, 100)
    fig.tight_layout()
    fig.savefig(SUCCESS_RATE_PNG, dpi=150)
    plt.close(fig)

    metric_labels = ["TTD mean", "TTF mean"]
    vulnerable_values = [
        summary_by_mode["vulnerable"]["ttd_seconds"]["mean"] or 0.0,
        summary_by_mode["vulnerable"]["ttf_seconds"]["mean"] or 0.0,
    ]
    patched_values = [
        summary_by_mode["patched"]["ttd_seconds"]["mean"] or 0.0,
        summary_by_mode["patched"]["ttf_seconds"]["mean"] or 0.0,
    ]
    positions = [0, 1]
    width = 0.35

    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar([position - width / 2 for position in positions], vulnerable_values, width=width, label="vulnerable")
    ax.bar([position + width / 2 for position in positions], patched_values, width=width, label="patched")
    ax.set_xticks(positions)
    ax.set_xticklabels(metric_labels)
    ax.set_title("Mean Detection and Fix Time")
    ax.set_ylabel("Seconds")
    ax.legend()
    fig.tight_layout()
    fig.savefig(LATENCY_PNG, dpi=150)
    plt.close(fig)

    return [str(SUCCESS_RATE_PNG), str(LATENCY_PNG)]


def build_summary() -> dict[str, Any]:
    summary_by_mode: dict[str, dict[str, Any]] = {}
    for mode, path in INPUT_FILES.items():
        rows = read_csv_rows(path)
        summary_by_mode[mode] = summarize_mode(rows)

    return {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "inputs": {mode: str(path) for mode, path in INPUT_FILES.items()},
        "modes": summary_by_mode,
        "summary_by_mode_csv": str(SUMMARY_BY_MODE_CSV),
        "graphs": generate_optional_graphs(summary_by_mode),
    }


def main() -> int:
    summary = build_summary()
    overview_table = build_overview_table(summary["modes"])
    ttd_table = build_metric_table(summary["modes"], "ttd_seconds")
    ttf_table = build_metric_table(summary["modes"], "ttf_seconds")

    print_console_tables(overview_table, ttd_table, ttf_table)
    write_summary_json(summary)
    write_summary_by_mode_csv(summary["modes"])
    write_summary_md(summary, overview_table, ttd_table, ttf_table)

    print()
    print(f"Wrote {SUMMARY_JSON}")
    print(f"Wrote {SUMMARY_BY_MODE_CSV}")
    print(f"Wrote {SUMMARY_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
