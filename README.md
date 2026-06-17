# Phishing Email Analyzer

A Python-based application that analyzes email content for common phishing indicators and generates a risk score with clear explanations.

## Features

- Paste email content manually.
- Upload `.txt` and `.eml` sample email files.
- Detect urgent language, password/OTP requests, fake verification messages, banking scams, and prize scams.
- Extract and inspect URLs.
- Flag IP-based URLs, shortened URLs, suspicious TLDs, brand impersonation, and displayed/actual link mismatches.
- Check sender domains for misspellings, suspicious wording, and free-email impersonation.
- Generate risk scores:
  - `0-30`: Low Risk
  - `31-70`: Medium Risk
  - `71-100`: High Risk
- Export reports as CSV and PDF.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run the Web App

```powershell
streamlit run app.py
```

Then open the local Streamlit URL shown in the terminal.

## Run from the Command Line

```powershell
python cli.py samples\sample_phishing.eml --csv report.csv --pdf report.pdf
```

## Project Structure

- `app.py`: Streamlit user interface.
- `cli.py`: Command-line report generator.
- `phishing_analyzer.py`: Core parsing, analysis, scoring, and export logic.
- `samples/sample_phishing.eml`: Example phishing email for testing.
- `requirements.txt`: Python dependencies.

## Notes

This is a transparent, rule-based analyzer designed for cybersecurity learning and awareness. It does not replace enterprise email security tools, sandboxing, or professional incident response.
