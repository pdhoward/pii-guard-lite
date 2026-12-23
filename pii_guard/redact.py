"""Redact before text leaves the building; restore when the answer comes back.

    guard = Guard(names=["Maria Lopez"])
    safe = guard.redact("Maria Lopez, card 4111 1111 1111 1111, asked ...")
    # → "[NAME_1], card [CARD_1], asked ..."   (send `safe` to any cloud model)
    answer = guard.restore(cloud_reply)        # placeholders back to real values, locally

The mapping never leaves the process. The same value always gets the same placeholder,
so a model can still reason about "[EMAIL_1]" across a conversation.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from .detectors import Finding, find_all


@dataclass
class Guard:
    names: Iterable[str] = ()
    _forward: dict[tuple[str, str], str] = field(default_factory=dict)
    _reverse: dict[str, str] = field(default_factory=dict)
    _counts: Counter[str] = field(default_factory=Counter)

    def _placeholder(self, f: Finding) -> str:
        key = (f.kind, f.text.lower())
        if key not in self._forward:
            self._counts[f.kind] += 1
            tag = f"[{f.kind}_{self._counts[f.kind]}]"
            self._forward[key] = tag
            self._reverse[tag] = f.text
        return self._forward[key]

    def findings(self, text: str) -> list[Finding]:
        return find_all(text, names=list(self.names))

    def redact(self, text: str) -> str:
        out, last = [], 0
        for f in self.findings(text):
            out.append(text[last : f.start])
            out.append(self._placeholder(f))
            last = f.end
        out.append(text[last:])
        return "".join(out)

    def restore(self, text: str) -> str:
        for tag, value in self._reverse.items():
            text = text.replace(tag, value)
        return text

    @property
    def mapping(self) -> dict[str, str]:
        """Placeholder → original. Keep it local; never log it."""
        return dict(self._reverse)
