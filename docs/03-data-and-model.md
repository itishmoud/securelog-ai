# 03 - Data and Model Card

## Dataset Card
- **Source:** Synthetic data generated locally by `securelog/generator.py` (seed `42`).
- **License:** Educational / synthetic (no real user data; IPs restricted to RFC 5737 ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- **Schema (`data/events.csv`):** `event_id`, `timestamp_utc` (ISO 8601), `account`, `source_ip`, `country`, `outcome` (`success` | `failure`).
- **Ground Truth (`data/ground_truth.csv`):** `event_id`, `scenario`, `is_attack` (kept strictly separate from features to prevent data leakage).
- **Total Events:** 4,115 events (362 attack events across 50 accounts over 14 days).

## Time-Based Splits (No Random Splitting)
| Split | Date Range (UTC) | Window Count | Purpose |
| :--- | :--- | :---: | :--- |
| Train (Days 1-7) | `2026-11-01 06:00` to `2026-11-07 19:10` | 1,822 | Fit Isolation Forest (normal traffic) |
| Validation (Days 8-10) | `2026-11-08 02:00` to `2026-11-10 22:40` | 856 | Tune anomaly score threshold |
| Test (Days 11-14) | `2026-11-11 02:00` to `2026-11-14 23:10` | 1,104 | Final untouched evaluation |

## Model Card
- **Model:** `scikit-learn` `IsolationForest(n_estimators=200, contamination="auto", random_state=42)`.
- **Features:** `failures`, `successes`, `distinct_sources`, `distinct_countries`, `off_hours`.
- **Selected Threshold:** `-0.564934` (lower `score_samples` = more abnormal), chosen on validation set to maximize F1.
- **Baseline:** Rule flagging `failures >= 10` OR (`failures >= 5` and `successes >= 1`).

## Test Set Results (1,104 Windows)
| Detector | Precision | Recall | F1 | TN | FP | FN | TP |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Rule Baseline | 1.0000 | 0.0805 | 0.1489 | 1,017 | 0 | 80 | 7 |
| Isolation Forest | 0.4943 | 1.0000 | 0.6616 | 928 | 89 | 0 | 87 |

## Error Analysis (5 Explained Mistakes)
1. **Rule FN (Password Spraying):** Spraying produces only 1 failure per account, so per-account `failures >= 10` misses it completely.
2. **Rule FN (Impossible Travel):** 2 successes from 2 distant countries has 0-1 failures, bypassing failure-count rules.
3. **Model FP (Legitimate Off-Hours Failure):** Normal users who occasionally mistype a password near 06:00 or 20:00 UTC look similar to low-volume off-hours attacks.
4. **Model FP (Dual-Country Normal Users):** Accounts with 2 usual countries that log in from both within 10 minutes trigger `distinct_countries = 2`.
5. **Model FP (Random Failure Spikes):** Rare coincidental clusters of 2-3 normal failures in one 10-minute window fall below the `-0.564934` threshold.

## Limitations
- High recall (1.00) comes at the cost of 89 false positives over 4 days (~22/day), which requires analyst triage—hence alerts are labeled `Needs review`, never `Attack`.
