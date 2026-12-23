"""CLI.

    echo "Call Sam at 512-555-0142" | python -m pii_guard
    python -m pii_guard --json < note.txt
    python -m pii_guard --bench corpus/sample.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys

from .bench import run_bench
from .redact import Guard


def main() -> int:
    p = argparse.ArgumentParser(prog="pii_guard", description="Redact personal data before it leaves the machine.")
    p.add_argument("--name", action="append", default=[], help="a known name to redact (repeatable)")
    p.add_argument("--json", action="store_true", help="print findings as JSON instead of redacted text")
    p.add_argument("--bench", metavar="JSONL", help="score the detectors on a labelled corpus")
    a = p.parse_args()

    if a.bench:
        report = run_bench(a.bench)
        print(json.dumps(report, indent=2))
        return 0 if report["leaked_sentences"] == 0 else 1

    text = sys.stdin.read()
    guard = Guard(names=a.name)
    if a.json:
        print(json.dumps([f.__dict__ for f in guard.findings(text)], indent=2))
    else:
        sys.stdout.write(guard.redact(text))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
