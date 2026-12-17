# ADR 0001: Use Isolation Forest for Anomaly Detection

- **Status:** Accepted (2026-12-18)
- **Context:** Authentication logs in production rarely have complete ground-truth labels for novel attack patterns, so a purely supervised classifier would fail on unseen attack types.
- **Decision:** Train an unsupervised `scikit-learn` `IsolationForest` on mostly-normal windows (Days 1-7), tune the anomaly score threshold on a separate validation window (Days 8-10), and evaluate against a rule baseline on Days 11-14.
- **Consequences:** Achieves 100% recall on the test period (87/87 attack windows caught vs. 7/87 for the rule baseline), at the trade-off of higher false positives (89 FP) that require analyst review.
