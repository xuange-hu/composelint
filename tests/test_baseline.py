"""A baseline is what turns "we know" into "we gate"."""

import json
import tempfile
import unittest
from pathlib import Path

from composelint import baseline
from composelint.model import load
from composelint.rules import Finding, scan

FIXTURES = Path(__file__).parent / "fixtures"


def finding(rule="CMP001", line=5, message="privileged", service="api"):
    return Finding(rule, "error", line, service, message, "fix")


class Fingerprint(unittest.TestCase):
    def test_line_number_is_not_part_of_the_identity(self):
        self.assertEqual(baseline.fingerprint(finding(line=5), "a.yml"),
                         baseline.fingerprint(finding(line=95), "a.yml"))

    def test_file_rule_and_message_are(self):
        base = baseline.fingerprint(finding(), "a.yml")
        self.assertNotEqual(base, baseline.fingerprint(finding(), "b.yml"))
        self.assertNotEqual(base, baseline.fingerprint(finding(rule="CMP002"), "a.yml"))
        self.assertNotEqual(base, baseline.fingerprint(finding(message="other"), "a.yml"))

    def test_whitespace_and_case_do_not_matter(self):
        self.assertEqual(baseline.fingerprint(finding(message="Host  Root  Mounted"), "a"),
                         baseline.fingerprint(finding(message="host root mounted"), "a"))


class RoundTrip(unittest.TestCase):
    def test_write_then_apply_suppresses_everything(self):
        findings = scan(load(FIXTURES / "docker-compose.yml"))
        pairs = [("tests/fixtures/docker-compose.yml", item) for item in findings]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "nested" / "baseline.json"
            count = baseline.write(path, [(label, item, "") for label, item in pairs],
                                   label_of=lambda label: label)
            self.assertEqual(count, len(findings))
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(payload["version"], baseline.FORMAT)
            self.assertTrue(all(entry["line"] for entry in payload["entries"]))
            fresh, old = baseline.apply(pairs, baseline.load(path))
            self.assertEqual(fresh, [])
            self.assertEqual(len(old), len(findings))

    def test_a_new_finding_survives_the_baseline(self):
        accepted = {baseline.fingerprint(finding(rule="CMP001"), "a.yml")}
        pairs = [("a.yml", finding(rule="CMP001")), ("a.yml", finding(rule="CMP009", message="secret"))]
        fresh, old = baseline.apply(pairs, accepted)
        self.assertEqual([item.rule for _, item in fresh], ["CMP009"])
        self.assertEqual(len(old), 1)

    def test_missing_baseline_file_accepts_nothing(self):
        self.assertEqual(baseline.load(Path("/nonexistent/baseline.json")), set())


if __name__ == "__main__":
    unittest.main()
