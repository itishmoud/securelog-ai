# AI Usage Disclosure

- **Tool Used:** Gemini (AI coding assistant).
- **How It Was Used:** Assisting with project scaffolding, writing modular Python code for the generator/parser/features/model pipeline, drafting pytest test cases, and structuring documentation templates.
- **Verification:** Every module was run locally in a Python 3.12 virtual environment, verified with `pytest -q` (6 passing tests) and GitHub Actions CI, and all reported metrics were generated directly from executing `python -m securelog.model` on the local dataset.
