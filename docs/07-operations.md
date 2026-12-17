# 07 - Operations

## Clean Installation & Reproduction
```bash
git clone https://github.com/itishmoud/securelog-ai.git
cd securelog-ai
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pytest -q
python -m securelog analyze --input data/events.csv --out report/
```

## Reset & Regenerate
Delete `data/`, `models/`, and `report/`, then re-run `python -m securelog.generator` followed by `python -m securelog.model` to regenerate identical artifacts from seed `42`.
