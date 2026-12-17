import argparse
from securelog.parser import parse_log_file
from securelog.features import build_window_features
from securelog.rules import apply_rule_baseline
from securelog.model import score_with_model
from securelog.report import generate_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="securelog", description="SecureLog AI authentication log analyzer")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_p = subparsers.add_parser("analyze", help="Analyze an authentication log CSV")
    analyze_p.add_argument("--input", required=True, help="Path to input events CSV")
    analyze_p.add_argument("--out", default="report", help="Output directory for HTML and CSV reports")

    args = parser.parse_args(argv)

    if args.command == "analyze":
        df, errors = parse_log_file(args.input)
        features = build_window_features(df)
        scored = apply_rule_baseline(features)
        scored = score_with_model(scored)
        html_path, csv_path = generate_report(scored, errors, len(df), args.out)
        print(f"Analyzed {len(df)} events ({len(errors)} parse errors).")
        print(f"Report written to: {html_path}")
        print(f"Alerts CSV written to: {csv_path}")
        return 0

    return 1