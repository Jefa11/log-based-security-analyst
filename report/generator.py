import html
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Iterable, Sequence

from engine.explanation import explain_how_text, explain_why
from models import Finding


DISCLAIMER = (
    "Findings are indicators, not proof of compromise. "
    "Validate each finding against authorized activity and additional evidence."
)


def _severity_counts(findings: Sequence[Finding]):
    counts = Counter(finding.severity for finding in findings)
    return {severity: counts.get(severity, 0)
            for severity in ("critical", "high", "medium", "low")}


def findings_to_json(findings: Sequence[Finding]) -> dict:
    return {
        "generated_at": datetime.now().astimezone().isoformat(),
        "disclaimer": DISCLAIMER,
        "severity_counts": _severity_counts(findings),
        "finding_count": len(findings),
        "findings": [finding.to_dict() for finding in findings],
    }


def generate_markdown(
    findings: Sequence[Finding],
    title: str = "Security Incident Report",
) -> str:
    counts = _severity_counts(findings)
    lines = [
        f"# {title}",
        "",
        "## Executive Summary",
        "",
        DISCLAIMER,
        "",
        f"Total findings: **{len(findings)}**",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    for severity in ("critical", "high", "medium", "low"):
        lines.append(f"| {severity.title()} | {counts[severity]} |")

    lines.extend(["", "## Timeline"])
    for finding in sorted(findings, key=lambda item: item.timestamp):
        lines.append(
            f"- `{finding.timestamp.isoformat()}` "
            f"**{finding.severity.upper()}** {finding.rule_id}: {finding.title}"
        )

    lines.extend(["", "## Finding Details"])
    for finding in findings:
        why = explain_why(finding)
        mitre = finding.mitre
        lines.extend([
            f"### {finding.id}",
            "",
            f"- **Rule:** {finding.rule_id} - {finding.rule_name}",
            f"- **Severity:** {finding.severity}",
            f"- **MITRE:** {mitre.get('tactic')} / "
            f"{mitre.get('technique_id')} / {mitre.get('technique_name')}",
            f"- **Recommendation:** {finding.recommendation}",
            f"- **Why:** {why['condition']}",
            "",
            "**Evidence:**",
            "",
        ])
        for ref in finding.evidence.event_refs:
            lines.append(
                f"- Line {ref.get('line_no')}: `{str(ref.get('raw_line', '')).replace(chr(96), chr(39))}`"
            )
        lines.append("")

    lines.extend([
        "## Disclaimer",
        "",
        DISCLAIMER,
        "",
    ])
    return "\n".join(lines)


def generate_html(
    findings: Sequence[Finding],
    title: str = "Security Incident Report",
) -> str:
    counts = _severity_counts(findings)
    cards = "".join(
        f'<div class="metric"><strong>{counts[severity]}</strong>'
        f'<span>{severity.title()}</span></div>'
        for severity in ("critical", "high", "medium", "low")
    )
    timeline = "".join(
        f"<li><time>{html.escape(finding.timestamp.isoformat())}</time>"
        f'<span class="severity {html.escape(finding.severity)}">'
        f"{html.escape(finding.severity.upper())}</span> "
        f"<strong>{html.escape(finding.rule_id)}</strong>: "
        f"{html.escape(finding.title)}</li>"
        for finding in sorted(findings, key=lambda item: item.timestamp)
    )
    details = []
    for finding in findings:
        why = explain_why(finding)
        evidence = "".join(
            "<li>Line "
            f"{html.escape(str(ref.get('line_no')))}: "
            f"<code>{html.escape(str(ref.get('raw_line', '')))}</code></li>"
            for ref in finding.evidence.event_refs
        )
        computed = "".join(
            f"<li><b>{html.escape(str(key))}</b>: "
            f"{html.escape(str(value))}</li>"
            for key, value in finding.evidence.computed_values.items()
        )
        mitre = finding.mitre
        details.append(
            f'<section class="finding">'
            f'<h3>{html.escape(finding.rule_name)}</h3>'
            f'<p><b>Finding ID:</b> <code>{html.escape(finding.id)}</code></p>'
            f'<p><b>Rule:</b> {html.escape(finding.rule_id)}</p>'
            f'<p><b>Severity:</b> '
            f'<span class="severity {html.escape(finding.severity)}">'
            f"{html.escape(finding.severity.upper())}</span></p>"
            f'<p><b>MITRE:</b> {html.escape(str(mitre.get("tactic")))} / '
            f'{html.escape(str(mitre.get("technique_id")))} / '
            f'{html.escape(str(mitre.get("technique_name")))}</p>'
            f'<p><b>Why:</b> {html.escape(str(why["condition"]))}</p>'
            f'<p><b>Recommendation:</b> '
            f"{html.escape(finding.recommendation)}</p>"
            f"<details><summary>Computed values</summary><ul>{computed}</ul></details>"
            f"<details><summary>Exact evidence lines</summary><ol>{evidence}</ol></details>"
            f"</section>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;max-width:1100px;margin:auto;padding:24px;color:#1f2937;background:#fff}}
.banner{{border:1px solid #d97706;background:#fffbeb;padding:12px;border-radius:8px}}
.metrics{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}}
.metric{{border:1px solid #d1d5db;border-radius:8px;padding:12px 20px;display:grid;text-align:center}}
.metric strong{{font-size:1.6rem}}.finding{{border-top:1px solid #d1d5db;padding:12px 0}}
.severity{{font-weight:bold;padding:2px 6px;border-radius:4px}}
.critical{{color:#7f1d1d;background:#fee2e2}}.high{{color:#9a3412;background:#ffedd5}}
.medium{{color:#854d0e;background:#fef3c7}}.low{{color:#166534;background:#dcfce7}}
code{{white-space:pre-wrap}}details{{margin:8px 0}}summary{{cursor:pointer;font-weight:bold}}
</style>
</head>
<body>
<h1>{html.escape(title)}</h1>
<div class="banner"><strong>Indicator disclaimer:</strong> {html.escape(DISCLAIMER)}</div>
<p><strong>Total findings:</strong> {len(findings)}</p>
<div class="metrics">{cards}</div>
<h2>Timeline</h2><ol>{timeline}</ol>
<h2>Finding Details</h2>{''.join(details)}
</body>
</html>"""


def write_reports(
    output_dir: Path,
    findings: Sequence[Finding],
) -> dict:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = output_dir / "report.md"
    html_path = output_dir / "report.html"
    json_path = output_dir / "report.json"
    markdown_path.write_text(
        generate_markdown(findings),
        encoding="utf-8",
    )
    html_path.write_text(
        generate_html(findings),
        encoding="utf-8",
    )
    json_path.write_text(
        json.dumps(findings_to_json(findings), indent=2),
        encoding="utf-8",
    )
    return {
        "markdown": markdown_path,
        "html": html_path,
        "json": json_path,
    }
