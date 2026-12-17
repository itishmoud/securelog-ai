# 01 - Requirements

## Analyst Story
As a security analyst, I want ranked authentication alerts with plain-language evidence so that I can review the riskiest accounts first without manually scanning thousands of raw log rows.

## Functional Requirements
- **FR-01:** Generate 14 days of reproducible synthetic sign-in logs for 50 accounts with 4 injected attack scenarios (`brute_force`, `password_spraying`, `impossible_travel`, `success_after_failures`) and a separate ground-truth file.
- **FR-02:** Parse CSV logs strictly, validating columns, ISO 8601 timestamps, allowed outcomes, and duplicate `event_id`s, reporting bad rows with line numbers without crashing.
- **FR-03:** Aggregate events per account into 10-minute UTC windows computing `failures`, `successes`, `distinct_sources`, `distinct_countries`, and `off_hours`.
- **FR-04:** Score windows with both a threshold rule baseline and an Isolation Forest model trained on Days 1-7, tuned on Days 8-10, and evaluated on Days 11-14.
- **FR-05:** Export an autoescaped HTML report (`report.html`) and ranked CSV (`alerts.csv`) labeling flagged windows as `Needs review` with feature-vs-median evidence.

## Non-Functional Requirements
- **NFR-01 (Performance):** Analyze 100,000 events in under 10 seconds on a standard laptop using O(n log n) sorting/grouping.
- **NFR-02 (Security):** Escape all untrusted log values in HTML output (Jinja2 autoescape) and enforce a 50 MB input file size limit.
- **NFR-03 (Reproducibility):** Fixed random seed (`42`) reproduces identical datasets, model artifacts, and test metrics on a fresh install.
