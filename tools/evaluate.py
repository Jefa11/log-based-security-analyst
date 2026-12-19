#!/usr/bin/env python3
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.engine import run_engine
from kb.loader import load_rule_directory
from parsers.detect import parse_file


def evaluate(seed=None, tuning=None):
    data_dir = ROOT / "data"
    truth_path = data_dir / "ground_truth.json"
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    expected = {attack["expected_rule_id"] for attack in truth["attacks"]}

    events = []
    for name in ("auth.log", "access.log", "windows_security.csv"):
        _, parsed, malformed = parse_file(data_dir / name)
        if malformed:
            raise RuntimeError(f"{name} contains {malformed} malformed lines")
        events.extend(parsed)

    rules = load_rule_directory(ROOT / "kb")
    findings = run_engine(rules, events, tuning=tuning)
    detected = {finding.rule_id for finding in findings}

    true_positives = expected & detected
    false_positives = detected - expected
    missed = expected - detected
    recall = len(true_positives) / len(expected) if expected else 1.0
    precision = len(true_positives) / len(detected) if detected else 0.0
    return {
        "events": len(events),
        "findings": len(findings),
        "detected": detected,
        "expected": expected,
        "true_positives": true_positives,
        "false_positives": false_positives,
        "missed": missed,
        "precision": precision,
        "recall": recall,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate sample findings against ground truth."
    )
    parser.add_argument("--config", type=Path,
                        help="Optional tuning YAML configuration.")
    args = parser.parse_args()
    result = evaluate(tuning=args.config)
    print("| Metric | Count / Value |")
    print("|---|---:|")
    print(f"| Events | {result['events']} |")
    print(f"| Findings | {result['findings']} |")
    print(f"| Expected rule IDs | {len(result['expected'])} |")
    print(f"| Detected rule IDs | {len(result['detected'])} |")
    print(f"| Precision | {result['precision']:.3f} |")
    print(f"| Recall | {result['recall']:.3f} |")
    print(f"| False-positive rule IDs | {', '.join(sorted(result['false_positives'])) or 'none'} |")
    print(f"| Missed rule IDs | {', '.join(sorted(result['missed'])) or 'none'} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
