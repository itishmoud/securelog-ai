# 06 - CLI Reference

## Analyze Command
```bash
python -m securelog analyze --input data/events.csv --out report/
```
- `--input` (required): Path to the authentication log CSV file.
- `--out` (optional, default `report`): Output directory where `report.html` and `alerts.csv` are written.

## Data Generation & Model Training
```bash
python -m securelog.generator   # Writes data/events.csv and data/ground_truth.csv
python -m securelog.model       # Trains model -> models/isolation_forest.joblib & evaluation_metrics.json
```
