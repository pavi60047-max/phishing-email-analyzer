from __future__ import annotations

import argparse
from pathlib import Path

from phishing_analyzer import analyze_email, export_csv, export_pdf


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze an email for phishing indicators.")
    parser.add_argument("email_file", help="Path to a .txt or .eml file")
    parser.add_argument("--csv", help="Write a CSV report to this path")
    parser.add_argument("--pdf", help="Write a PDF report to this path")
    args = parser.parse_args()

    email_path = Path(args.email_file)
    content = email_path.read_bytes()
    result = analyze_email(content, email_path.name)

    print(f"Risk Score: {result.risk_score}/100 ({result.risk_level})")
    print(f"Sender: {result.sender}")
    print(f"Subject: {result.subject}")
    print("\nDetected Indicators:")
    if result.indicators:
        for indicator in result.indicators:
            print(f"- [{indicator.points}] {indicator.category}: {indicator.detail}")
    else:
        print("- None")

    if args.csv:
        Path(args.csv).write_text(export_csv(result), encoding="utf-8")
    if args.pdf:
        Path(args.pdf).write_bytes(export_pdf(result))


if __name__ == "__main__":
    main()
