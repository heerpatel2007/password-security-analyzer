# 🛡 Password Security Analyzer

A Flask web app that analyzes password strength, finds weak and reused passwords, and generates strong ones.

## Features
- Strength score, entropy and crack-time estimates for four attacker types
- Pattern detection: common words, leetspeak, keyboard runs, years, repeats
- Breach check using Have I Been Pwned (k-anonymity: the full password never leaves your machine)
- Reuse audit on a CSV dataset (SHA-256 grouping, near-duplicate detection, risk index)
- Batch tester, policy checker and hash lab (MD5, SHA-1, SHA-256, salted)
- Generators: random, passphrase, pronounceable, PIN
- Dark and light themes, responsive layout

## Tech stack
Python, Flask, HTML, CSS, JavaScript

## Run locally
    git clone https://github.com/YOUR-USERNAME/password-security-analyzer.git
    cd password-security-analyzer
    pip install -r requirements.txt
    python app.py

Your browser opens automatically.

## Project structure
    app.py          Flask routes and API
    analyzer.py     Scoring, patterns, reuse detection, generators
    templates/      HTML
    static/         CSS and JavaScript
    sample_dataset.csv   Demo data (fake passwords only)

## Security notes
Passwords are processed in memory and never stored. The sample data contains fake passwords only.
