# 04 - Security & Threat Model

## Assets & Trust Boundaries
- **Assets:** Analyst browser viewing `report.html`, local workstation running the CLI, raw log integrity.
- **Trust Boundary:** Untrusted external log input (`events.csv`) crossing into the parser and HTML report renderer.

## STRIDE Threat Model
| Threat | Abuse Case | Implemented Control | Evidence |
| :--- | :--- | :--- | :--- |
| **Tampering** | Raw log file modified during analysis. | Parser opens input read-only and never writes to the source file. | `securelog/parser.py` |
| **Elevation / XSS** | Attacker puts `<script>alert(1)</script>` in an account name to execute JS in analyst's browser. | Jinja2 `select_autoescape(["html", "xml"])` escapes all log fields. | `tests/test_pipeline.py::test_xss_script_tag_escaped_in_html_report` |
| **Denial of Service** | Oversized or malformed CSV crashes the analyzer or exhausts memory. | 50 MB file size cap; bad rows collected with line numbers and skipped. | `tests/test_parser.py` |
| **Information Disclosure** | Real user PII or live IPs committed to Git. | Synthetic data only using RFC 5737 documentation IPs; `.gitignore` excludes local logs/reports. | `securelog/generator.py`, `.gitignore` |
