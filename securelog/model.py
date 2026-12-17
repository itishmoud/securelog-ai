import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from securelog.features import FEATURE_COLUMNS, build_window_features
from securelog.parser import parse_log_file
from securelog.rules import apply_rule_baseline

MODEL_PATH = Path("models/isolation_forest.joblib")
METRICS_PATH = Path("models/evaluation_metrics.json")


def _attach_window_labels(events_df: pd.DataFrame, truth_path: str | Path, window: str = "10min") -> pd.DataFrame:
    """Map event-level ground truth to (account, window_start) without leaking into features."""
    truth_df = pd.read_csv(truth_path)
    merged = events_df[["event_id", "account", "timestamp_utc"]].merge(truth_df, on="event_id", how="left")
    merged["window_start"] = merged["timestamp_utc"].dt.floor(window)
    merged["is_attack"] = merged["is_attack"].fillna(0).astype(int)

    win_labels = (
        merged.groupby(["account", "window_start"], sort=True)["is_attack"]
        .max()
        .reset_index()
    )
    return win_labels


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": {"tn": int(cm[0, 0]), "fp": int(cm[0, 1]), "fn": int(cm[1, 0]), "tp": int(cm[1, 1])},
    }


def train_and_evaluate(
    events_path: str | Path = "data/events.csv",
    truth_path: str | Path = "data/ground_truth.csv",
    model_path: str | Path = MODEL_PATH,
    metrics_path: str | Path = METRICS_PATH,
    random_state: int = 42,
) -> dict:
    """Train Isolation Forest on Days 1-7, tune threshold on Days 8-10, test on Days 11-14."""
    events_df, _ = parse_log_file(events_path)
    features_df = build_window_features(events_df)
    scored_df = apply_rule_baseline(features_df)
    labels_df = _attach_window_labels(events_df, truth_path)

    full_df = scored_df.merge(labels_df, on=["account", "window_start"], how="left")
    full_df["is_attack"] = full_df["is_attack"].fillna(0).astype(int)

    start_ts = full_df["window_start"].min().normalize()
    val_start = start_ts + pd.Timedelta(days=7)   # Day 8
    test_start = start_ts + pd.Timedelta(days=10) # Day 11

    train_df = full_df[full_df["window_start"] < val_start]
    val_df = full_df[(full_df["window_start"] >= val_start) & (full_df["window_start"] < test_start)]
    test_df = full_df[full_df["window_start"] >= test_start]

   
    clf = IsolationForest(n_estimators=200, contamination="auto", random_state=random_state)
    clf.fit(train_df[FEATURE_COLUMNS])

    
    val_scores = clf.score_samples(val_df[FEATURE_COLUMNS])
    val_y = val_df["is_attack"].to_numpy()

    best_thresh = float(np.percentile(val_scores, 5))
    best_f1 = -1.0
    for q in np.linspace(0.5, 15.0, 60):
        thresh = float(np.percentile(val_scores, q))
        preds = (val_scores <= thresh).astype(int)
        score = f1_score(val_y, preds, zero_division=0)
        if score > best_f1:
            best_f1 = score
            best_thresh = thresh

    
    test_scores = clf.score_samples(test_df[FEATURE_COLUMNS])
    test_y = test_df["is_attack"].to_numpy()
    model_preds = (test_scores <= best_thresh).astype(int)
    rule_preds = test_df["rule_flag"].to_numpy()

    artifact = {
        "model": clf,
        "feature_columns": FEATURE_COLUMNS,
        "threshold": best_thresh,
        "random_state": random_state,
        "versions": {
            "scikit_learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
        },
    }
    Path(model_path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, model_path)

    metrics = {
        "splits": {
            "train_windows": len(train_df),
            "val_windows": len(val_df),
            "test_windows": len(test_df),
            "train_range": f"{train_df['window_start'].min()} to {train_df['window_start'].max()}",
            "val_range": f"{val_df['window_start'].min()} to {val_df['window_start'].max()}",
            "test_range": f"{test_df['window_start'].min()} to {test_df['window_start'].max()}",
        },
        "threshold": round(best_thresh, 6),
        "test_rule_baseline": _compute_metrics(test_y, rule_preds),
        "test_isolation_forest": _compute_metrics(test_y, model_preds),
    }
    Path(metrics_path).write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


def score_with_model(features_df: pd.DataFrame, model_path: str | Path = MODEL_PATH) -> pd.DataFrame:
    """Apply saved Isolation Forest artifact to window features and explain flagged windows."""
    df = features_df.copy()
    if df.empty or not Path(model_path).exists():
        df["model_score"] = 0.0
        df["model_flag"] = 0
        df["model_reason"] = ""
        return df

    artifact = joblib.load(model_path)
    clf = artifact["model"]
    cols = artifact["feature_columns"]
    threshold = artifact["threshold"]

    scores = clf.score_samples(df[cols])
    df["model_score"] = np.round(scores, 4)
    df["model_flag"] = (scores <= threshold).astype(int)

    medians = df.groupby("account")[cols].median()
    reasons = []
    for row in df.itertuples(index=False):
        if row.model_flag == 0:
            reasons.append("")
            continue
        acc_med = medians.loc[row.account]
        diffs = []
        if row.failures > acc_med["failures"]:
            diffs.append(f"{row.failures} failures (usual median {acc_med['failures']:.0f})")
        if row.distinct_countries > acc_med["distinct_countries"]:
            diffs.append(f"{row.distinct_countries} countries (usual median {acc_med['distinct_countries']:.0f})")
        if row.distinct_sources > acc_med["distinct_sources"]:
            diffs.append(f"{row.distinct_sources} sources (usual median {acc_med['distinct_sources']:.0f})")
        if row.off_hours == 1 and acc_med["off_hours"] == 0:
            diffs.append("off-hours activity")
        reasons.append("; ".join(diffs) if diffs else f"anomalous pattern (score {row.model_score})")

    df["model_reason"] = reasons
    return df


if __name__ == "__main__":
    results = train_and_evaluate()
    print(json.dumps(results, indent=2))