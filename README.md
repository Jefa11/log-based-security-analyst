# Log-Based Security Analyst

This project is a defensive Knowledge-Based System (KBS) that ingests Linux
authentication logs, combined web access logs, and Windows Security CSV exports.
It normalizes events, evaluates an explicit YAML rule base, maps findings to
MITRE ATT&CK, and produces explainable incident reports.

> Findings are indicators, not proof of compromise.

## Architecture

```text
raw logs -> parsers -> normalized Event objects
                           |
                           v
YAML rule base -> rule loader -> forward-chaining engine -> Finding objects
                                                           |
                                                           v
                                      Markdown / HTML / JSON reports
                                      Streamlit dashboard / CLI
```

The project keeps responsibilities separate:

- `parsers/`: raw lines to normalized `Event` objects.
- `kb/`: YAML rule knowledge and MITRE mappings.
- `engine/`: rule evaluation, chaining, trace, and deduplication.
- `report/`: Markdown, HTML, and JSON report generation.
- `ui/`: Streamlit dashboard.
- `cli.py`: command-line entry point.
- `tests/` and `data/`: tests and synthetic sample data.

## How this maps to a Knowledge-Based System

- **Facts:** normalized log events and derived findings.
- **Knowledge base:** YAML rules in `kb/`.
- **Inference:** forward chaining applies rules repeatedly until no new findings
  are produced.
- **Explanation:** each finding retains rule IDs, evidence lines, computed
  values, and parent findings.
- **Uncertainty:** findings are indicators and require analyst review.

## Setup on Windows

From the project directory:

```powershell
cd "log-based-security-analyst"
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pytest -v
```

If PowerShell script execution is disabled, activate with:

```powershell
.venv\Scripts\activate
```

## Push to GitHub

Create an empty repository on GitHub, then run:

```powershell
git remote add origin https://github.com/<username>/<repository>.git
git branch -M main
git push -u origin main
```

## Synthetic-data use

Only synthetic or explicitly authorized sample logs should be used. The tool is
for defensive analysis and is not intended to generate or execute attacks.

## Usage

```powershell
python cli.py analyze data\auth.log data\access.log data\windows_security.csv --out reports
python cli.py list-rules
python cli.py validate-rules
python cli.py explain <finding-id> --files data\auth.log
python tools\evaluate.py
.\.venv\Scripts\python.exe -m streamlit run ui/app.py
```

## Evaluation snapshot

On the bundled seed 2026 data:

| Metric | Value |
|---|---:|
| Events | 100 |
| Findings | 22 |
| Expected rule IDs | 12 |
| Precision | 0.706 |
| Recall | 1.000 |

The five extra rule IDs in the evaluation are documented false-positive-style
indicators from overlapping authentication and chained rules, not ground-truth
attacks.

## Dashboard screenshots

Capture the dashboard with the bundled samples after clicking “Run Analysis”
and save optional images under `docs/images/`. The manual checklist is in
[docs/manual-checklist.md](docs/manual-checklist.md).

## Limitations

- Synthetic and authorized sample logs only.
- Findings are indicators, not proof of compromise.
- MITRE mappings marked `TODO-VERIFY` require manual review.
- Parser and rule quality depends on source log completeness.

