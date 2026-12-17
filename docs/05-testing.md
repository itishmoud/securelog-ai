# 05 - Testing

## Test Strategy
Automated tests run with `pytest -q` locally and in GitHub Actions (`.github/workflows/ci.yml`) on every push and pull request.

## Traceability Matrix
| Requirement | Implemented In | Test | Status |
| :--- | :--- | :--- | :--- |
| FR-02 Strict parsing & line numbers | `securelog/parser.py` | `tests/test_parser.py::test_parse_valid_and_malformed_rows` | Pass |
| FR-02 Empty file handling | `securelog/parser.py` | `tests/test_parser.py::test_parse_empty_file` | Pass |
| FR-03 & FR-04 Hand-checked 20 events & boundaries | `securelog/features.py`, `rules.py` | `tests/test_pipeline.py::test_hand_checked_20_events_and_window_boundaries` | Pass |
| NFR-02 XSS `<script>` escaping | `securelog/report.py`, `templates/report.html` | `tests/test_pipeline.py::test_xss_script_tag_escaped_in_html_report` | Pass |
| FR-04 Model artifact smoke test | `securelog/model.py` | `tests/test_pipeline.py::test_model_smoke_scoring` | Pass |
