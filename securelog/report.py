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
    """Write ranked alerts.csv and autoescaped report.html combining rule and model flags."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    df = scored_df.copy()
    if "model_flag" not in df.columns:
        df["model_flag"] = 0
        df["model_score"] = 0.0
        df["model_reason"] = ""

    flagged = df[(df["rule_flag"] == 1) | (df["model_flag"] == 1)].copy()
    if not flagged.empty:
        flagged["status"] = "needs_review"

        def _combine_detector(row) -> str:
            if row["rule_flag"] == 1 and row["model_flag"] == 1:
                return "Rule + Model"
            return "Rule" if row["rule_flag"] == 1 else "Model"

        def _combine_evidence(row) -> str:
            parts = [p for p in [row["rule_reason"], row["model_reason"]] if p]
            return " | ".join(dict.fromkeys(parts))

        flagged["detector"] = flagged.apply(_combine_detector, axis=1)
        flagged["evidence"] = flagged.apply(_combine_evidence, axis=1)
        flagged = flagged.sort_values(
            ["rule_flag", "model_score", "failures"],
            ascending=[False, True, False],
        )

    csv_path = out_path / "alerts.csv"
    flagged.to_csv(csv_path, index=False)

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html")
    html_content = template.render(
        total_events=total_events,
        total_windows=len(df),
        alert_count=len(flagged),
        parse_error_count=len(parse_errors),
        alerts=flagged.to_dict(orient="records"),
        parse_errors=parse_errors,
    )

    html_path = out_path / "report.html"
    html_path.write_text(html_content, encoding="utf-8")
    return html_path, csv_path