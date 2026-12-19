#!/usr/bin/env python3
import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional, Sequence

from engine.engine import run_engine
from engine.explanation import explain_how_text, explain_why_text
from kb.loader import RuleValidationError, load_rule_directory
from parsers.detect import parse_file
from report.generator import write_reports


ROOT = Path(__file__).resolve().parent
KB_DIR = ROOT / "kb"
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def parse_datetime(value: Optional[str]) -> Optional[datetime]:
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        from datetime import timezone
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def load_events(paths: Iterable[Path], format_name: Optional[str],
                since: Optional[datetime], until: Optional[datetime]):
    events = []
    malformed = 0
    for path in paths:
        if not Path(path).is_file():
            raise ValueError(f"Log file does not exist: {path}")
        _, parsed, count = parse_file(Path(path), format=format_name)
        malformed += count
        events.extend(list(parsed))
    events = [
        event for event in events
        if (since is None or event.timestamp >= since)
        and (until is None or event.timestamp <= until)
    ]
    return events, malformed


def filter_severity(findings, minimum):
    rank = SEVERITY_RANK[minimum]
    return [finding for finding in findings
            if SEVERITY_RANK[finding.severity.lower()] >= rank]


def add_analyze(subparsers):
    parser = subparsers.add_parser("analyze", help="Analyze one or more log files.")
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--format", choices=("sshd", "web", "windows"),
                        help="Override format detection.")
    parser.add_argument("--since", help="ISO 8601 start timestamp.")
    parser.add_argument("--until", help="ISO 8601 end timestamp.")
    parser.add_argument("--min-severity", choices=("low", "medium", "high", "critical"),
                        default="low")
    parser.add_argument("--out", type=Path, default=ROOT / "reports",
                        help="Output directory.")
    parser.add_argument("--json", action="store_true",
                        help="Print machine-readable JSON to stdout.")


def add_explain(subparsers):
    parser = subparsers.add_parser("explain", help="Explain a finding ID.")
    parser.add_argument("finding_id")
    parser.add_argument("--files", nargs="+", type=Path,
                        help="Logs to re-analyze (defaults to bundled data files).")
    parser.add_argument("--format", choices=("sshd", "web", "windows"))


def build_parser():
    parser = argparse.ArgumentParser(
        description="Log-Based Security Analyst",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    add_analyze(subparsers)

    subparsers.add_parser("list-rules", help="List validated rules.")
    subparsers.add_parser("validate-rules", help="Validate the YAML knowledge base.")

    add_explain(subparsers)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "validate-rules":
            rules = load_rule_directory(KB_DIR)
            print(f"Validated {len(rules)} rules.")
            return 0

        if args.command == "list-rules":
            rules = load_rule_directory(KB_DIR)
            for rule in rules:
                print(
                    f"{rule.id}\t{rule.severity}\t{rule.type}\t"
                    f"{rule.mitre['technique_id']}\t{rule.name}"
                )
            return 0

        if args.command == "analyze":
            since = parse_datetime(args.since)
            until = parse_datetime(args.until)
            events, malformed = load_events(
                args.files, args.format, since, until
            )
            rules = load_rule_directory(KB_DIR)
            findings = run_engine(rules, events)
            findings = filter_severity(findings, args.min_severity)
            paths = write_reports(args.out, findings)
            print(f"Analyzed {len(events)} events; malformed lines: {malformed}")
            print(f"Produced {len(findings)} findings.")
            print(f"Markdown: {paths['markdown']}")
            print(f"HTML: {paths['html']}")
            print(f"JSON: {paths['json']}")
            if args.json:
                from report.generator import findings_to_json
                print(json.dumps(findings_to_json(findings), indent=2))
            return 0

        if args.command == "explain":
            files = args.files
            if files is None:
                files = [
                    ROOT / "data" / "auth.log",
                    ROOT / "data" / "access.log",
                    ROOT / "data" / "windows_security.csv",
                ]
            events, _ = load_events(files, args.format, None, None)
            rules = load_rule_directory(KB_DIR)
            findings = run_engine(rules, events)
            finding = next(
                (item for item in findings if item.id == args.finding_id),
                None,
            )
            if finding is None:
                print(
                    f"No finding found with ID: {args.finding_id}",
                    file=sys.stderr,
                )
                return 1
            print(explain_why_text(finding))
            print()
            print("How:")
            print(explain_how_text(finding, findings))
            return 0

        return 2
    except (RuleValidationError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Analysis failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
