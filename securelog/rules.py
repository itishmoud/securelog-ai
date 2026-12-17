import pandas as pd


def apply_rule_baseline(features_df: pd.DataFrame) -> pd.DataFrame:
    """Flag windows matching threshold rules and attach plain-language evidence."""
    df = features_df.copy()
    if df.empty:
        df["rule_flag"] = pd.Series(dtype=int)
        df["rule_reason"] = pd.Series(dtype=str)
        return df

    
    medians = df.groupby("account")[["failures", "distinct_countries", "distinct_sources"]].median()

    flags = []
    reasons = []
    for row in df.itertuples(index=False):
        triggered = []
        acc_med = medians.loc[row.account]

        if row.failures >= 10:
            triggered.append(
                f"{row.failures} failures in 10m (usual median {acc_med['failures']:.0f})"
            )
        if row.failures >= 5 and row.successes >= 1:
            triggered.append(
                f"success after {row.failures} failures in 10m (usual median {acc_med['failures']:.0f})"
            )

        if triggered:
            flags.append(1)
            reasons.append("; ".join(triggered))
        else:
            flags.append(0)
            reasons.append("")

    df["rule_flag"] = flags
    df["rule_reason"] = reasons
    return df