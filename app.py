from __future__ import annotations

from pathlib import Path

import streamlit as st

from phishing_analyzer import analyze_email, export_csv, export_pdf


st.set_page_config(page_title="Phishing Email Analyzer", page_icon="shield", layout="wide")


def risk_color(score: int) -> str:
    if score <= 30:
        return "#15803d"
    if score <= 70:
        return "#b45309"
    return "#b91c1c"


st.title("Phishing Email Analyzer")
st.caption("Rule-based email threat analysis with risk scoring and clear explanations.")

sample_email = """From: Security Team <support@amaz0n-support.com>
Subject: Your account will be suspended

Urgent: Your account will be suspended within 24 hours.
Verify immediately by clicking <a href="https://malicious-site.xyz/login">https://www.amazon.com</a>.
Please confirm your password and OTP to avoid account closure.
"""

if "email_content" not in st.session_state:
    st.session_state.email_content = ""
if "analysis_result" not in st.session_state:
    st.session_state.analysis_result = None
if "report_files" not in st.session_state:
    st.session_state.report_files = {}


def load_sample_email() -> None:
    st.session_state.email_content = sample_email


left, right = st.columns([1, 1])
with left:
    st.text_area(
        "Paste email content",
        key="email_content",
        height=320,
        placeholder="Paste the full email text, headers, or HTML content here...",
    )
with right:
    uploaded_file = st.file_uploader("Upload .txt or .eml email file", type=["txt", "eml"])
    st.info("Checks suspicious language, URLs, sender domains, and displayed/actual link mismatches.")

st.button("Load sample phishing email", on_click=load_sample_email)

content = st.session_state.email_content
filename = ""
if uploaded_file is not None:
    content = uploaded_file.getvalue()
    filename = uploaded_file.name

analyze_clicked = st.button("Analyze email", type="primary", use_container_width=True)

if analyze_clicked:
    if not content:
        st.warning("Paste an email or upload a .txt/.eml file first.")
        st.stop()

    st.session_state.analysis_result = analyze_email(content, filename)
    st.session_state.report_files = {}

result = st.session_state.analysis_result

if result:
    color = risk_color(result.risk_score)

    score_col, meta_col = st.columns([1, 2])
    with score_col:
        st.markdown(
            f"""
            <div style="border:1px solid #d4d4d8;border-radius:8px;padding:20px">
                <div style="font-size:14px;color:#52525b">Risk Score</div>
                <div style="font-size:44px;font-weight:700;color:{color}">{result.risk_score}/100</div>
                <div style="font-size:20px;font-weight:600;color:{color}">{result.risk_level}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with meta_col:
        st.subheader("Email Summary")
        st.write(result.summary)
        st.write(f"**Sender:** {result.sender}")
        st.write(f"**Subject:** {result.subject}")
        st.write(f"**Analysis Date:** {result.analysis_date}")

    st.subheader("Detected Threat Indicators")
    if result.indicators:
        st.table(
            [
                {"Category": item.category, "Detail": item.detail, "Points": item.points}
                for item in result.indicators
            ]
        )
    else:
        st.success("No suspicious indicators were detected by the configured rules.")

    st.subheader("URL Analysis")
    link_col, count_col = st.columns([3, 1])
    with link_col:
        if result.urls:
            for url in result.urls:
                st.code(url, language=None)
        else:
            st.write("No URLs detected.")
    with count_col:
        st.metric("Links found", len(result.urls))

    st.subheader("Recommendations")
    for recommendation in result.recommendations:
        st.write(f"- {recommendation}")

    csv_data = export_csv(result).encode("utf-8")
    report_dir = Path("reports")
    report_dir.mkdir(exist_ok=True)
    timestamp = result.analysis_date.replace(":", "").replace("-", "").replace(" ", "_")
    csv_path = report_dir / f"phishing_analysis_{timestamp}.csv"
    pdf_path = report_dir / f"phishing_analysis_{timestamp}.pdf"

    if not csv_path.exists():
        csv_path.write_bytes(csv_data)

    download_col1, download_col2 = st.columns(2)
    with download_col1:
        st.download_button(
            "Download CSV report",
            data=csv_data,
            file_name="phishing_analysis_report.csv",
            mime="text/csv",
            use_container_width=True,
        )
        st.caption(f"Saved to `{csv_path}`")
    with download_col2:
        try:
            pdf_data = export_pdf(result)
            if not pdf_path.exists():
                pdf_path.write_bytes(pdf_data)
            st.download_button(
                "Download PDF report",
                data=pdf_data,
                file_name="phishing_analysis_report.pdf",
                mime="application/pdf",
                use_container_width=True,
            )
            st.caption(f"Saved to `{pdf_path}`")
        except RuntimeError:
            st.warning("PDF export requires reportlab. Install dependencies with `pip install -r requirements.txt`.")
