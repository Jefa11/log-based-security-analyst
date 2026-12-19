import json
import subprocess
import sys
from pathlib import Path

from report.generator import (
    generate_html,
    generate_markdown,
    write_reports,
)
from models import Evidence, Finding
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parent.parent
PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"


def sample_finding():
    return Finding(
        id="SSH_BRUTE_FORCE:test",
        rule_id="SSH_BRUTE_FORCE",
        rule_name="SSH brute force",
        severity="high",
        title="SSH brute force",
        description="Repeated SSH failures",
        mitre={
            "tactic": "Credential Access",
            "technique_id": "T1110.001",
            "technique_name": "Password Guessing",
        },
        recommendation="Review the source.",
        evidence=Evidence(
            rule_id="SSH_BRUTE_FORCE",
            event_refs=[{
                "line_no": 8,
                "raw_line": "May 18 08:10:00 host sshd[42]: Failed password",
                "timestamp": "2026-05-18T08:10:00+00:00",
            }],
            computed_values={
                "failure_count": 12,
                "window_minutes": 5,
                "condition": "12 failures in 5 minutes",
            },
        ),
        timestamp=datetime(2026, 5, 18, 8, 10, tzinfo=timezone.utc),
        metadata={"src_ip": "203.0.113.41"},
    )


def run_cli(*args):
    return subprocess.run(
        [str(PYTHON), str(ROOT / "cli.py"), *map(str, args)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_analyze_creates_all_reports(tmp_path):
    result = run_cli(
        "analyze",
        ROOT / "data" / "auth.log",
        "--format", "sshd",
        "--out", tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert "Analyzed" in result.stdout
    assert (tmp_path / "report.md").is_file()
    assert (tmp_path / "report.html").is_file()
    assert (tmp_path / "report.json").is_file()
    json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))


def test_analyze_json_output(capsys):
    # Direct report JSON test covers machine output; subprocess test verifies flag behavior.
    result = run_cli(
        "analyze",
        ROOT / "data" / "auth.log",
        "--format", "sshd",
        "--json",
        "--out", "temp_cli_report",
    )
    assert result.returncode == 0, result.stderr
    assert '"finding_count"' in result.stdout
    assert "indicator" in result.stdout.lower()


def test_markdown_report_content():
    markdown = generate_markdown([sample_finding()])
    assert "Executive Summary" in markdown
    assert "MITRE" in markdown
    assert "Line 8" in markdown
    assert "not proof of compromise" in markdown


def test_html_report_is_self_contained():
    html = generate_html([sample_finding()])
    assert "<details>" in html
    assert "Exact evidence lines" in html
    assert "not proof of compromise" in html
    assert "http://" not in html
    assert "https://" not in html


def test_write_reports(tmp_path):
    paths = write_reports(tmp_path, [sample_finding()])
    assert all(path.is_file() for path in paths.values())
    assert "T1110.001" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_list_rules_cli():
    result = run_cli("list-rules")
    assert result.returncode == 0, result.stderr
    assert "SSH_BRUTE_FORCE" in result.stdout


def test_validate_rules_cli():
    result = run_cli("validate-rules")
    assert result.returncode == 0, result.stderr
    assert "Validated" in result.stdout


def test_missing_input_exit_code():
    result = run_cli(
        "analyze",
        ROOT / "data" / "does-not-exist.log",
        "--out", "temp_cli_report",
    )
    assert result.returncode == 2
    assert "does not exist" in result.stderr
