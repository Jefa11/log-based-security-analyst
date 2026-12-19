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
cd "E:\school\4.1\Knowledge Based Systems\2"
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
pytest -v
```

If PowerShell script execution is disabled, activate with:

```powershell
.venv\Scripts\activate
```

## Synthetic-data use

Only synthetic or explicitly authorized sample logs should be used. The tool is
for defensive analysis and is not intended to generate or execute attacks.

