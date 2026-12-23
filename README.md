# pii-guard-lite

**Remove personal data locally before text is sent to an outside AI service, then put it back in the answer. Python standard library only.**

```python
from pii_guard import Guard

guard = Guard(names=["Maria Lopez"])
safe = guard.redact("Maria Lopez (maria@example.com) paid with 4111 1111 1111 1111.")
# '[NAME_1] ([EMAIL_1]) paid with [CARD_1].'      ← send this to any cloud model

reply = call_cloud_model(safe)                     # "...I've emailed [EMAIL_1] a receipt."
print(guard.restore(reply))                        # "...I've emailed maria@example.com a receipt."
```

The mapping from placeholder to value stays in your process. The same value always gets the same placeholder, so the model can still reason about "[EMAIL_1]" across a conversation.

## What it catches

| Kind | How | Validated |
|---|---|---|
| Email | pattern | |
| Card number | pattern | **Luhn checksum** (random 16-digit numbers are left alone) |
| IBAN | pattern | **mod-97 checksum** |
| US SSN | pattern | SSA rules (no 000, 666 or 9xx areas) |
| Phone | North American and international formats | |
| IPv4 | pattern | octets 0-255 |
| Date of birth | only with context ("born", "DOB", "date of birth") | |
| Street address | number + street + suffix | |
| Medical record number | only with context ("MRN") | |
| Known names | names you pass in (the customer on file) | |

Overlaps are resolved so each span is redacted once.

## What it doesn't

It does not find arbitrary names in free text: that needs a model. In production we pair rules like these with a small local model on the same machine. This "lite" version is the deterministic half: fast, auditable, and enough to stop the most expensive leaks (cards, accounts, government ids).

## Measure it

```bash
python -m pii_guard --bench corpus/sample.jsonl
```

Reports **leak rate** (labelled sentences where a value survived) and **over-redaction rate** (clean sentences that were changed). Add your own lines to the corpus; a leak fails the command with exit code 1, so it drops straight into CI.

## CLI

```bash
echo "Call Sam at 512-555-0142" | python -m pii_guard          # Call Sam at [PHONE_1]
python -m pii_guard --json --name "Sam Ortiz" < note.txt         # findings as JSON
```

## Tests

```bash
python -m unittest -v
```

From [Strategic Machines](https://strategicmachines.ai), where machines are private by design: patient and customer records stay on the machine. MIT licensed. All sample data is fictional.
