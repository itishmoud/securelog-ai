from pathlib import Path
from securelog.parser import parse_log_file
from securelog.features import build_window_features
from securelog.rules import apply_rule_baseline
from securelog.model import score_with_model
from securelog.report import generate_report


def test_hand_checked_20_events_and_window_boundaries(tmp_path: Path):
    """Hand-checked 20 events across 2 accounts and 2 exact 10-minute windows."""
    rows = ["event_id,timestamp_utc,account,source_ip,country,outcome"]
    # 10 failures for alice inside 10:00:00 - 10:09:59 (triggers rule >= 10)
    for i in range(10):
        rows.append(f"e{i+1},2026-11-01T10:0{i}:00Z,alice,192.0.2.10,JO,failure")
    # 1 event for alice at exact boundary 10:10:00 (new window, should not merge)
    rows.append("e11,2026-11-01T10:10:00Z,alice,192.0.2.10,JO,success")
    # 5 failures + 1 success for bob in 11:00 window (triggers success-after-failures rule)
    for i in range(5):
        rows.append(f"e{12+i},2026-11-01T11:0{i}:00Z,bob,198.51.100.5,US,failure")
    rows.append("e17,2026-11-01T11:06:00Z,bob,198.51.100.5,US,success")
    # 3 normal successes for charlie in 12:00 window (no alert)
    for i in range(3):
        rows.append(f"e{18+i},2026-11-01T12:0{i}:00Z,charlie,203.0.113.8,DE,success")

    csv_file = tmp_path / "twenty.csv"
    csv_file.write_text("\n".join(rows) + "\n", encoding="utf-8")

    df, errors = parse_log_file(csv_file)
    assert len(df) == 20
    assert len(errors) == 0

    feats = build_window_features(df)
    assert len(feats) == 4  # alice 10:00, alice 10:10, bob 11:00, charlie 12:00

    scored = apply_rule_baseline(feats)
    flagged_accounts = set(scored[scored["rule_flag"] == 1]["account"])
    assert flagged_accounts == {"alice", "bob"}


def test_xss_script_tag_escaped_in_html_report(tmp_path: Path):
    """Account name containing <script> must appear as escaped plain text, never raw HTML."""
    rows = ["event_id,timestamp_utc,account,source_ip,country,outcome"]
    for i in range(10):
        rows.append(f"x{i},2026-11-01T02:0{i}:00Z,<script>alert(1)</script>,192.0.2.9,RU,failure")

    csv_file = tmp_path / "xss.csv"
    csv_file.write_text("\n".join(rows) + "\n", encoding="utf-8")

    df, errors = parse_log_file(csv_file)
    scored = apply_rule_baseline(build_window_features(df))
    html_path, _ = generate_report(scored, errors, len(df), out_dir=tmp_path / "out")

    html_text = html_path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


def test_model_smoke_scoring():
    """Saved Isolation Forest artifact loads and scores features without crashing."""
    df, _ = parse_log_file("data/events.csv")
    feats = build_window_features(df.head(50))
    scored = score_with_model(feats)
    assert "model_flag" in scored.columns
    assert "model_score" in scored.columns
    assert len(scored) == len(feats)