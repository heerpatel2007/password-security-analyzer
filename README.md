# Password Security Analyzer
Flask app: strength analysis, attack-time estimates, batch testing, reuse audit, breach check, generators (random, passphrase, pronounceable, PIN), policy checker and hash lab. Running `python app.py` opens your browser automatically.

## Run
```bash
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py        # opens your browser automatically
```

## Structure
- `analyzer.py` – entropy, pattern detection, crack-time, reuse and near-duplicate analysis, generators
- `app.py` – Flask routes (`/api/analyze|breach|generate|improve|dataset`)
- `templates/`, `static/` – UI (HTML, CSS, JS)
- `sample_dataset.csv` – demo data (fake passwords only)

## Ideas to extend
User login with hashed storage (bcrypt), pytest suite, Docker, rate limiting, PDF reports, zxcvbn comparison.
