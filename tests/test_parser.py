from pathlib import Path
from securelog.parser import parse_log_file


def test_parse_valid_and_malformed_rows(tmp_path: Path):
    csv_file = tmp_path / "sample.csv"
    csv_file.write_text(
        "event_id,timestamp_utc,account,source_ip,country,outcome\n"
        "e1,2026-11-01T10:00:00Z,alice,192.0.2.1,JO,success\n"
        "e2,not-a-timestamp,bob,192.0.2.2,US,failure\n"
        "e1,2026-11-01T10:05:00Z,alice,192.0.2.1,JO,success\n"
        "e3,2026-11-01T09:50:00Z,charlie,192.0.2.3,DE,unknown_status\n"
        "e4,2026-11-01T09:55:00Z,dave,192.0.2.4,GB,failure\n",
        encoding="utf-8",
    )

    df, errors = parse_log_file(csv_file)

    assert len(df) == 2
    assert list(df["event_id"]) == ["e4", "e1"]  
    assert len(errors) == 3
    assert [e.line_number for e in errors] == [3, 4, 5]


def test_parse_empty_file(tmp_path: Path):
    empty_file = tmp_path / "empty.csv"
    empty_file.write_text("", encoding="utf-8")

    df, errors = parse_log_file(empty_file)
    assert df.empty
    assert len(errors) == 1