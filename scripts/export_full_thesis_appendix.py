import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT / "reports"
SUMMARY_BY_MODE_CSV = REPORTS_DIR / "summary_by_mode.csv"
SUMMARY_MD = REPORTS_DIR / "summary.md"
THESIS_SECTION_MD = REPORTS_DIR / "thesis_experiment_section.md"
METRICS_FILES = [
    REPORTS_DIR / "metrics_vulnerable.csv",
    REPORTS_DIR / "metrics_patched.csv",
]
OUTPUT_MD = REPORTS_DIR / "thesis_appendix.md"
MODE_ORDER = ("vulnerable", "patched")


def read_text(path: Path) -> str:
    if not path.exists():
        raise FileNotFoundError(f"Missing input file: {path}")
    return path.read_text(encoding="utf-8-sig")


def read_summary_by_mode_rows() -> list[dict[str, str]]:
    if not SUMMARY_BY_MODE_CSV.exists():
        raise FileNotFoundError(f"Missing input file: {SUMMARY_BY_MODE_CSV}")
    with SUMMARY_BY_MODE_CSV.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)

    rows_by_mode = {(row.get("mode") or "").strip(): row for row in rows if (row.get("mode") or "").strip()}
    missing = [mode for mode in MODE_ORDER if mode not in rows_by_mode]
    if missing:
        raise ValueError(f"Missing modes in {SUMMARY_BY_MODE_CSV}: {', '.join(missing)}")
    return [rows_by_mode[mode] for mode in MODE_ORDER]


def render_markdown_table(rows: list[dict[str, str]]) -> str:
    if not rows:
        raise ValueError("No rows available for markdown table rendering")

    headers = list(rows[0].keys())
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        values = [row.get(header, "") for header in headers]
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines)


def read_csv_preview(path: Path, max_lines: int = 10) -> str:
    if not path.exists():
        raise FileNotFoundError(f"Missing input file: {path}")
    lines = path.read_text(encoding="utf-8").splitlines()
    preview = lines[:max_lines]
    return "\n".join(preview)


def build_appendix() -> str:
    summary_rows = read_summary_by_mode_rows()
    summary_table = render_markdown_table(summary_rows)
    summary_md = read_text(SUMMARY_MD).rstrip()
    thesis_section_md = read_text(THESIS_SECTION_MD).rstrip()

    lines = [
        "# Приложение: артефакты эксперимента",
        "",
        "## Агрегированный CSV по режимам",
        "",
        f"Источник: `{SUMMARY_BY_MODE_CSV}`",
        "",
        summary_table,
        "",
        "## Полный сводный отчёт",
        "",
        summary_md,
        "",
        "## Подраздел для диплома",
        "",
        thesis_section_md,
    ]

    for metrics_path in METRICS_FILES:
        preview = read_csv_preview(metrics_path, max_lines=10)
        lines.extend(
            [
                "",
                f"## Превью `{metrics_path.name}`",
                "",
                f"Полный файл: `{metrics_path}`",
                "",
                "```csv",
                preview,
                "```",
            ]
        )

    return "\n".join(lines) + "\n"


def main() -> int:
    content = build_appendix()
    OUTPUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_MD.write_text(content, encoding="utf-8-sig")
    print(f"Wrote {OUTPUT_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
