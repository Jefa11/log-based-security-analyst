# Streamlit Dashboard Manual Checklist

1. Start the dashboard:
   `.\.venv\Scripts\python.exe -m streamlit run ui/app.py`
2. Confirm the page displays the indicator-disclaimer banner.
3. Keep “Bundled samples” selected and choose “Auto-detect”.
4. Click “Run Analysis”.
5. Confirm severity metrics, findings table, timeline, MITRE breakdown, and
   top-attackers sections appear.
6. Apply a severity filter and confirm the table and charts update.
7. Apply an IP or user filter and confirm the table narrows.
8. Select a finding and open “Why?”, “How?”, and “Evidence”.
9. Confirm the evidence panel shows exact source log lines.
10. Download Markdown, HTML, and JSON reports and open each file.
11. Repeat with “Upload files” using a sample log and an explicit format.
12. Confirm malformed or incompatible files produce a clear error rather than
    an application exception.
