from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape
import pandas as pd
from securelog.parser import ParseError

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"


def generate_report(
    scored_df: pd.DataFrame,
    parse_errors: list[ParseError],
    total_events: int,
    out_dir: str | Path = "report",
) -> tuple[Path, Path]:
    """Write ranked alerts.csv and autoescaped report.html to out_dir."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    alerts_df = scored_df[scored_df["rule_flag"] == 1].copy()
    if not alerts_df.empty:
        alerts_df["status"] = "needs_review"
        alerts_df["evidence"] = alerts_df["rule_reason"]
        alerts_df = alerts_df.sort_values(
            ["failures", "distinct_countries", "window_start"],
            ascending=[False, False, True],
        )

    csv_path = out_path / "alerts.csv"
    alerts_df.to_csv(csv_path, index=False)

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html")
    html_content = template.render(
        total_events=total_events,
        total_windows=len(scored_df),
        alert_count=len(alerts_df),
        parse_error_count=len(parse_errors),
        alerts=alerts_df.to_dict(orient="records"),
        parse_errors=parse_errors,
    )

    html_path = out_path / "report.html"
    html_path.write_text(html_content, encoding="utf-8")
    return html_path, csv_path