import sys
import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.engine import run_engine
from engine.explanation import explain_how_text, explain_why_text
from kb.loader import load_rule_directory
from parsers.detect import parse_file
from report.generator import generate_html, generate_markdown, findings_to_json
from ui.data import (
    filter_findings,
    findings_table,
    mitre_breakdown,
    severity_counts,
    timeline_data,
    top_attackers,
)


st.set_page_config(page_title="Log-Based Security Analyst", layout="wide")
st.title("Log-Based Security Analyst")
st.caption(
    "Findings are indicators, not proof of compromise. "
    "Validate findings against additional evidence."
)


def analyze_paths(paths, format_name):
    events = []
    malformed = 0
    progress = st.progress(0.0, text="Parsing log files")
    for index, path in enumerate(paths, start=1):
        _, parsed, count = parse_file(path, format=format_name)
        events.extend(list(parsed))
        malformed += count
        progress.progress(index / len(paths), text=f"Parsed {path.name}")
    progress.progress(1.0, text="Running inference engine")
    rules = load_rule_directory(ROOT / "kb")
    findings = run_engine(rules, events)
    progress.empty()
    return findings, malformed, len(events)


source = st.radio(
    "Log source",
    ("Bundled samples", "Upload files"),
    horizontal=True,
)
format_name = st.selectbox(
    "Log format",
    ("Auto-detect", "sshd", "web", "windows"),
)
override = None if format_name == "Auto-detect" else format_name

uploaded_paths = []
if source == "Upload files":
    uploads = st.file_uploader(
        "Choose one or more log files",
        type=["log", "txt", "csv"],
        accept_multiple_files=True,
    )
    if uploads:
        if "upload_dir" not in st.session_state:
            st.session_state["upload_dir"] = tempfile.mkdtemp(prefix="kbs_upload_")
        temp_root = Path(st.session_state["upload_dir"])
        for upload in uploads:
            target = temp_root / upload.name
            target.write_bytes(upload.getvalue())
            uploaded_paths.append(target)
else:
    uploaded_paths = [
        ROOT / "data" / "auth.log",
        ROOT / "data" / "access.log",
        ROOT / "data" / "windows_security.csv",
    ]

run = st.button("Run Analysis", type="primary")
if "findings" not in st.session_state:
    st.session_state["findings"] = []
if run and uploaded_paths:
    try:
        findings, malformed, event_count = analyze_paths(uploaded_paths, override)
        st.session_state["findings"] = findings
        st.session_state["malformed"] = malformed
        st.session_state["event_count"] = event_count
    except Exception as exc:
        st.error(f"Unable to analyze the selected logs: {exc}")
elif run:
    st.error("Select at least one log file.")

findings = st.session_state["findings"]
if findings:
    all_severities = sorted({item.severity for item in findings})
    all_techniques = sorted({
        item.mitre.get("technique_id", "") for item in findings
        if item.mitre.get("technique_id")
    })
    all_ips = sorted({
        str(item.metadata["src_ip"])
        for item in findings
        if item.metadata.get("src_ip") not in (None, "unknown")
    })
    all_users = sorted({
        str(item.metadata["user"])
        for item in findings
        if item.metadata.get("user") not in (None, "unknown")
    })

    st.subheader("Filters")
    filter_col1, filter_col2, filter_col3, filter_col4 = st.columns(4)
    with filter_col1:
        selected_severities = st.multiselect("Severity", all_severities)
    with filter_col2:
        selected_techniques = st.multiselect("MITRE technique", all_techniques)
    with filter_col3:
        selected_ips = st.multiselect("Source IP", all_ips)
    with filter_col4:
        selected_users = st.multiselect("User", all_users)

    filtered = filter_findings(
        findings,
        severities=selected_severities,
        techniques=selected_techniques,
        source_ips=selected_ips,
        users=selected_users,
    )

    counts = severity_counts(filtered)
    metric_columns = st.columns(4)
    for column, severity in zip(metric_columns, ("critical", "high", "medium", "low")):
        column.metric(severity.title(), counts[severity])

    st.subheader("Findings")
    table_rows = findings_table(filtered)
    if table_rows:
        st.dataframe(pd.DataFrame(table_rows), width="stretch")
    else:
        st.info("No findings match the selected filters.")

    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        st.subheader("Timeline")
        timeline = timeline_data(filtered)
        if timeline:
            timeline_df = pd.DataFrame(timeline)
            timeline_df["timestamp"] = pd.to_datetime(timeline_df["timestamp"])
            st.bar_chart(
                timeline_df.groupby(
                    [pd.Grouper(key="timestamp", freq="15min"), "severity"]
                ).size().unstack(fill_value=0)
            )
    with chart_col2:
        st.subheader("MITRE Technique Breakdown")
        breakdown = mitre_breakdown(filtered)
        if breakdown:
            st.dataframe(pd.DataFrame(breakdown), width="stretch")

    st.subheader("Top Attackers")
    attackers = top_attackers(filtered)
    if attackers:
        st.dataframe(pd.DataFrame(attackers), width="stretch")
    else:
        st.info("No source-IP attribution is available.")

    st.subheader("Finding Detail")
    if filtered:
        selected_id = st.selectbox(
            "Finding",
            [item.id for item in filtered],
            format_func=lambda value: next(
                (item.rule_name for item in filtered if item.id == value),
                value,
            ),
        )
        selected = next(item for item in filtered if item.id == selected_id)
        why_tab, how_tab, evidence_tab = st.tabs(["Why?", "How?", "Evidence"])
        with why_tab:
            st.text(explain_why_text(selected))
        with how_tab:
            st.text(explain_how_text(selected, filtered))
        with evidence_tab:
            for ref in selected.evidence.event_refs:
                st.text(f'Line {ref.get("line_no")}: {ref.get("raw_line")}')

    st.subheader("Download Reports")
    markdown = generate_markdown(filtered)
    html = generate_html(filtered)
    json_text = __import__("json").dumps(
        findings_to_json(filtered),
        indent=2,
    )
    download_col1, download_col2, download_col3 = st.columns(3)
    download_col1.download_button(
        "Download Markdown",
        markdown,
        file_name="report.md",
        mime="text/markdown",
    )
    download_col2.download_button(
        "Download HTML",
        html,
        file_name="report.html",
        mime="text/html",
    )
    download_col3.download_button(
        "Download JSON",
        json_text,
        file_name="report.json",
        mime="application/json",
    )
else:
    st.info("Run the analysis to view findings.")
