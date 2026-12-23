"""Detectors for personal and confidential data.

Each detector is a regex that finds candidates plus, where the format allows it, a validator
(Luhn for cards, mod-97 for IBANs, SSA rules for SSNs) so that random digits are not redacted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    text: str


def luhn_ok(digits: str) -> bool:
    nums = [int(d) for d in digits if d.isdigit()]
    if not 13 <= len(nums) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def iban_ok(raw: str) -> bool:
    s = re.sub(r"\s+", "", raw).upper()
    if not 15 <= len(s) <= 34 or not s[:2].isalpha():
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


def ssn_ok(raw: str) -> bool:
    area, group, serial = raw[0:3], raw[4:6], raw[7:11]
    if area in ("000", "666") or area.startswith("9"):
        return False
    return group != "00" and serial != "0000"


def ipv4_ok(raw: str) -> bool:
    return all(0 <= int(p) <= 255 for p in raw.split("."))


Validator = Callable[[str], bool]


@dataclass(frozen=True)
class Detector:
    kind: str
    pattern: re.Pattern[str]
    validate: Validator | None = None
    group: int = 0  # which regex group is the sensitive part


DETECTORS: list[Detector] = [
    Detector("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    Detector("CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), luhn_ok),
    Detector("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b"), iban_ok),
    Detector("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), ssn_ok),
    Detector(
        "PHONE",
        re.compile(r"(?<![\w+])(?:\+?1[ .-]?)?\(?[2-9]\d{2}\)?[ .-]?[2-9]\d{2}[ .-]?\d{4}\b|\+(?:[2-9]\d{0,2})[ .-]?\d{2,4}(?:[ .-]?\d{2,4}){2,3}\b"),
    ),
    Detector("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), ipv4_ok),
    Detector(
        "DOB",
        re.compile(
            r"\b(?:born(?: on)?|DOB|date of birth|birthday)[:\s]+"
            r"(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2}|[A-Z][a-z]+ \d{1,2},? \d{4})",
            re.IGNORECASE,
        ),
        group=1,
    ),
    Detector(
        "ADDRESS",
        re.compile(
            r"\b\d{1,6} (?:[A-Z][a-z]+ ){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way)\b\.?"
        ),
    ),
    Detector("MRN", re.compile(r"\b(?:MRN|medical record(?: number)?)[:#\s]+([A-Z0-9-]{5,})\b", re.IGNORECASE), group=1),
]


def find_all(text: str, names: Iterable[str] = (), detectors: list[Detector] = DETECTORS) -> list[Finding]:
    """All findings, overlaps resolved: earlier detectors win, then longer spans."""
    found: list[Finding] = []
    for d in detectors:
        for m in d.pattern.finditer(text):
            start, end = m.span(d.group)
            raw = m.group(d.group)
            if d.validate and not d.validate(raw):
                continue
            found.append(Finding(d.kind, start, end, raw))
    for name in names:  # known names (e.g. the customer on file) are redacted wherever they appear
        if not name.strip():
            continue
        for m in re.finditer(rf"\b{re.escape(name)}\b", text, re.IGNORECASE):
            found.append(Finding("NAME", m.start(), m.end(), m.group(0)))
    found.sort(key=lambda f: (f.start, -(f.end - f.start)))
    result: list[Finding] = []
    for f in found:
        if result and f.start < result[-1].end:
            continue
        result.append(f)
    return result
