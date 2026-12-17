import pandas as pd

FEATURE_COLUMNS = [
    "failures",
    "successes",
    "distinct_sources",
    "distinct_countries",
    "off_hours",
]


def build_window_features(df: pd.DataFrame, window: str = "10min") -> pd.DataFrame:
    """Group events per account into fixed time windows and compute behavioral features."""
    if df.empty:
        return pd.DataFrame(columns=["account", "window_start", *FEATURE_COLUMNS])

    work = df.copy()
    work["window_start"] = work["timestamp_utc"].dt.floor(window)
    work["is_failure"] = (work["outcome"] == "failure").astype(int)
    work["is_success"] = (work["outcome"] == "success").astype(int)

    grouped = (
        work.groupby(["account", "window_start"], sort=True)
        .agg(
            failures=("is_failure", "sum"),
            successes=("is_success", "sum"),
            distinct_sources=("source_ip", "nunique"),
            distinct_countries=("country", "nunique"),
        )
        .reset_index()
    )

    
    hours = grouped["window_start"].dt.hour
    grouped["off_hours"] = ((hours < 6) | (hours >= 20)).astype(int)

    return grouped.sort_values(["window_start", "account"]).reset_index(drop=True)