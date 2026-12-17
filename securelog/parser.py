import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import pandas as pd

REQUIRED_COLUMNS = ["event_id", "timestamp_utc", "account", "source_ip", "country", "outcome"]
ALLOWED_OUTCOMES = {"success", "failure"}
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  


@dataclass
class ParseError:
    line_number: int
    reason: str


def parse_log_file(file_path: str | Path, max_bytes: int = MAX_FILE_SIZE_BYTES) -> tuple[pd.DataFrame, list[ParseError]]:
    """Strictly parse an auth log CSV, collecting malformed rows with line numbers without crashing."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    if path.stat().st_size > max_bytes:
        raise ValueError(f"File exceeds size limit of {max_bytes} bytes")

    valid_rows = []
    errors: list[ParseError] = []
    seen_ids: set[str] = set()

    with path.open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            return pd.DataFrame(columns=REQUIRED_COLUMNS), [ParseError(1, "Empty file or missing header")]

        missing_cols = [col for col in REQUIRED_COLUMNS if col not in reader.fieldnames]
        if missing_cols:
            raise ValueError(f"Missing required columns: {missing_cols}")

        for line_num, row in enumerate(reader, start=2):
            
            if any(row.get(col) is None or str(row.get(col)).strip() == "" for col in REQUIRED_COLUMNS):
                errors.append(ParseError(line_num, "Missing or empty required field"))
                continue

            event_id = row["event_id"].strip()
            if event_id in seen_ids:
                errors.append(ParseError(line_num, f"Duplicate event_id: {event_id}"))
                continue

            
            ts_raw = row["timestamp_utc"].strip()
            try:
                ts_parsed = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            except ValueError:
                errors.append(ParseError(line_num, f"Invalid ISO 8601 timestamp: {ts_raw}"))
                continue

            # Validate outcome
            outcome = row["outcome"].strip().lower()
            if outcome not in ALLOWED_OUTCOMES:
                errors.append(ParseError(line_num, f"Invalid outcome: {outcome}"))
                continue

            seen_ids.add(event_id)
            valid_rows.append({
                "event_id": event_id,
                "timestamp_utc": ts_parsed,
                "account": row["account"].strip(),
                "source_ip": row["source_ip"].strip(),
                "country": row["country"].strip().upper(),
                "outcome": outcome,
            })

    if not valid_rows:
        return pd.DataFrame(columns=REQUIRED_COLUMNS), errors

    df = pd.DataFrame(valid_rows)
    df["timestamp_utc"] = pd.to_datetime(df["timestamp_utc"], utc=True)
    df = df.sort_values("timestamp_utc").reset_index(drop=True)
    return df, errors