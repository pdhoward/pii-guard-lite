"""Score the guard on a labelled corpus (JSONL: {"text": ..., "pii": ["value", ...], "names": [...]}).

Two numbers matter:
  leaked:        sentences where any labelled value survived redaction (target: 0)
  over-redacted: clean sentences (no labels) that were changed anyway (keep it low)
"""

from __future__ import annotations

import json
from pathlib import Path

from .redact import Guard


def run_bench(path: str) -> dict:
    rows = [json.loads(line) for line in Path(path).read_text(encoding="utf8").splitlines() if line.strip()]
    leaked, over, labelled, clean = [], [], 0, 0
    for row in rows:
        guard = Guard(names=row.get("names", []))
        out = guard.redact(row["text"])
        pii = row.get("pii", [])
        if pii:
            labelled += 1
            missed = [v for v in pii if v.lower() in out.lower()]
            if missed:
                leaked.append({"text": row["text"], "missed": missed})
        else:
            clean += 1
            if out != row["text"]:
                over.append({"text": row["text"], "redacted": out})
    return {
        "sentences": len(rows),
        "labelled": labelled,
        "clean": clean,
        "leaked_sentences": len(leaked),
        "leak_rate": round(len(leaked) / labelled, 4) if labelled else 0.0,
        "over_redacted": len(over),
        "over_redaction_rate": round(len(over) / clean, 4) if clean else 0.0,
        "leaks": leaked,
        "over_redactions": over,
    }
