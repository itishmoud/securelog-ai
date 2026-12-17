# 02 - Architecture

## Pipeline Diagram
```mermaid
flowchart TD
    G[generator.py] -->|events.csv| P[parser.py]
    G -->|ground_truth.csv| M[model.py: Train & Eval]
    P -->|Validated DataFrame| F[features.py: 10-min Windows]
    F --> R[rules.py: Threshold Baseline]
    F --> S[model.py: Isolation Forest Scoring]
    R --> REP[report.py: Jinja2 HTML + CSV]
    S --> REP
```

## Complexity Analysis
- **Sorting + Grouping (`features.py`):** Sorting n events by timestamp takes O(n log n), and flooring/grouping by `(account, window_start)` via hash aggregation takes O(n), for O(n log n) overall.
- **Naive Pairwise Scan:** Comparing every event against all others for a 10-minute window would take O(n^2), which degrades rapidly at 100,000+ events.

## Key Trade-Offs
1. **Fixed 10-minute tumbling windows vs. sliding windows:** Tumbling windows (`dt.floor("10min")`) are fast, deterministic, and easy for analysts to audit, though an attack split across a boundary (e.g., 10:09-10:11) is divided between two windows.
2. **Unsupervised Isolation Forest vs. supervised classifier:** Chosen because real-world auth logs rarely have complete attack labels; see [ADR 0001](adr/0001-choose-isolation-forest.md).
