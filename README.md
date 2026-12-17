# SecureLog AI

Command-line authentication log analyzer that detects suspicious sign-in activity using a rule baseline and an Isolation Forest model, outputting ranked alerts with plain-language evidence.

## Features
- Reproducible 14-day synthetic log generator (50 accounts, RFC 5737 documentation IPs, 4 injected attack scenarios).
- Strict CSV parser that validates schema, ISO 8601 timestamps, and duplicate IDs without crashing.
- 10-minute per-account window feature builder (`failures`, `successes`, `distinct_sources`, `distinct_countries`, `off_hours`).
- Dual detection: transparent threshold rule baseline + unsupervised Isolation Forest model.
- Autoescaped HTML report (`report.html`) and ranked CSV (`alerts.csv`) with per-account median comparisons.

## Quick Start
```bash
python -m venv .venv
.venv\Scripts\activate        # Windows (source .venv/bin/activate on macOS/Linux)
pip install -r requirements.txt

# Generate synthetic data, train/evaluate model, and run analysis
python -m securelog.generator
python -m securelog.model
python -m securelog analyze --input data/events.csv --out report/
```

## Running Tests
```bash
pytest -q
```
All unit, pipeline, XSS-escaping, and model smoke tests run automatically in GitHub Actions on every push.

## Results (Untouched Test Period: Days 11-14, 1,104 Windows)
| Detector | Precision | Recall | F1 Score | TP | FP | FN | TN |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Rule Baseline | 1.0000 | 0.0805 | 0.1489 | 7 | 0 | 80 | 1,017 |
| Isolation Forest | 0.4943 | 1.0000 | 0.6616 | 87 | 89 | 0 | 928 |

See `docs/03-data-and-model.md` for full split dates, threshold selection, and error analysis.

## Architecture
```mermaid
flowchart LR
    A[Raw CSV Logs] --> B[parser.py]
    B --> C[features.py: 10m Windows]
    C --> D[rules.py: Baseline]
    C --> E[model.py: Isolation Forest]
    D --> F[report.py: HTML & CSV]
    E --> F
```
Full diagrams and trade-offs: `docs/02-architecture.md`.

## Limitations
- Trained and evaluated on synthetic data; real enterprise logs have higher variance and seasonal shifts.
- Per-account windowing catches brute force, impossible travel, and success-after-failures well, but low-and-slow password spraying across accounts benefits from a dedicated per-source IP view.

## Documentation
- [Requirements](docs/01-requirements.md)
- [Architecture](docs/02-architecture.md)
- [Data & Model Card](docs/03-data-and-model.md)
- [Security](docs/04-security.md)
- [Testing](docs/05-testing.md)
- [CLI Reference](docs/06-cli.md)
- [Operations](docs/07-operations.md)
- [User Guide](docs/08-user-guide.md)
- [AI Usage](docs/ai-usage.md)
- [ADR 0001: Isolation Forest](docs/adr/0001-choose-isolation-forest.md)
