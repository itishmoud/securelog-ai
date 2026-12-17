# 08 - User Guide

1. **Generate or supply a log CSV** matching the schema (`event_id,timestamp_utc,account,source_ip,country,outcome`).
2. **Run the analyzer:**
   ```bash
   python -m securelog analyze --input data/events.csv --out report/
   ```
3. **Review the output:**
   - Open `report/report.html` in any browser to inspect summary counts, ranked alerts (`Needs review`), and parser errors.
   - Open `report/alerts.csv` in Excel or pandas for downstream triage.
