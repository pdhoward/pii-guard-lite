import unittest
from pathlib import Path

from pii_guard import Guard, find_all
from pii_guard.bench import run_bench
from pii_guard.detectors import iban_ok, luhn_ok, ssn_ok

CORPUS = Path(__file__).resolve().parent.parent / "corpus" / "sample.jsonl"


class Validators(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(luhn_ok("4111 1111 1111 1111"))
        self.assertFalse(luhn_ok("4111 1111 1111 1112"))

    def test_iban(self):
        self.assertTrue(iban_ok("GB82 WEST 1234 5698 7654 32"))
        self.assertFalse(iban_ok("GB00 WEST 1234 5698 7654 32"))

    def test_ssn(self):
        self.assertTrue(ssn_ok("123-45-6789"))
        self.assertFalse(ssn_ok("000-12-3456"))
        self.assertFalse(ssn_ok("900-12-3456"))


class Redaction(unittest.TestCase):
    def test_round_trip(self):
        g = Guard(names=["Maria Lopez"])
        text = "Maria Lopez (maria@example.com) paid with 4111 1111 1111 1111. Email maria@example.com again."
        safe = g.redact(text)
        self.assertNotIn("maria@example.com", safe)
        self.assertNotIn("4111", safe)
        self.assertEqual(safe.count("[EMAIL_1]"), 2)  # same value, same placeholder
        self.assertIn("[NAME_1]", safe)
        self.assertEqual(g.restore(safe), text)

    def test_random_digits_are_left_alone(self):
        self.assertEqual(find_all("Order 4111 shipped in 3 boxes of 1111 grams."), [])
        self.assertEqual(find_all("Version 10.2.3.4000 is out."), [])

    def test_overlaps_resolved(self):
        kinds = [f.kind for f in find_all("Card 4111-1111-1111-1111 on file")]
        self.assertEqual(kinds, ["CARD"])


class Bench(unittest.TestCase):
    def test_sample_corpus_has_no_leaks(self):
        r = run_bench(str(CORPUS))
        self.assertEqual(r["leaked_sentences"], 0, r["leaks"])
        self.assertEqual(r["over_redacted"], 0, r["over_redactions"])


if __name__ == "__main__":
    unittest.main()
