"""Rules: each test names the mistake and asserts the line, not just the count."""

import unittest
from pathlib import Path

from composelint.model import load
from composelint.rules import ERROR, NOTE, RULES, WARNING, scan

FIXTURES = Path(__file__).parent / "fixtures"


def rules_for(name):
    return {item.rule for item in scan(load(FIXTURES / name))}


def findings_for(name, rule):
    return [item for item in scan(load(FIXTURES / name)) if item.rule == rule]


class BadCompose(unittest.TestCase):
    def test_every_rule_fires_on_the_bad_fixture(self):
        fired = rules_for("docker-compose.yml")
        expected = {rule_id for rule_id in RULES if rule_id != "CMP016"}
        self.assertTrue(expected.issubset(fired), expected - fired)

    def test_privileged_points_at_its_own_line(self):
        found = findings_for("docker-compose.yml", "CMP001")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 5)
        self.assertEqual(found[0].service, "api")

    def test_socket_mount_is_reported_once(self):
        found = findings_for("docker-compose.yml", "CMP002")
        self.assertEqual([item.line for item in found], [14])

    def test_secret_finding_carries_the_key_name(self):
        found = findings_for("docker-compose.yml", "CMP009")
        self.assertEqual(len(found), 1)
        self.assertIn("DB_PASSWORD", found[0].message)
        self.assertEqual(found[0].level, ERROR)

    def test_capabilities_report_individual_lines(self):
        found = findings_for("docker-compose.yml", "CMP006")
        lines = sorted(item.line for item in found)
        self.assertEqual(lines, [9, 10])

    def test_database_port_on_all_interfaces(self):
        found = findings_for("docker-compose.yml", "CMP010")
        self.assertEqual([item.line for item in found], [22])

    def test_loopback_port_is_not_reported(self):
        messages = " ".join(item.message for item in findings_for("docker-compose.yml", "CMP010"))
        self.assertNotIn("8080", messages)


class HardenedCompose(unittest.TestCase):
    def test_nothing_fires(self):
        self.assertEqual(scan(load(FIXTURES / "docker-compose.hardened.yml")), [])

    def test_notes_that_are_absent_because_of_real_settings(self):
        findings = scan(load(FIXTURES / "docker-compose.hardened.yml"))
        self.assertFalse(any(item.rule == "CMP014" for item in findings))  # read_only set
        self.assertFalse(any(item.rule == "CMP007" for item in findings))  # no-new-privileges set


class Filtering(unittest.TestCase):
    def test_only_restricts_to_named_rules(self):
        findings = scan(load(FIXTURES / "docker-compose.yml"), only=["cmp001"])
        self.assertEqual({item.rule for item in findings}, {"CMP001"})

    def test_pinned_image_with_digest_is_clean(self):
        findings = findings_for("docker-compose.hardened.yml", "CMP008")
        self.assertEqual(findings, [])


class FalsePositiveGuards(unittest.TestCase):
    """A finding that is wrong teaches people to turn the scanner off."""

    def test_the_example_stack_is_clean(self):
        self.assertEqual(scan(load(Path(__file__).parent.parent / "examples" / "stack"
                                   / "docker-compose.yml")), [])

    def test_file_convention_is_not_a_secret(self):
        doc = Path(__file__).parent / "fixtures" / "docker-compose.secrets.yml"
        findings = [item for item in scan(load(doc)) if item.rule == "CMP009"]
        self.assertEqual(findings, [])


class Inheritance(unittest.TestCase):
    """A service that inherits a setting has that setting."""

    def test_anchor_merge_is_expanded(self):
        findings = scan(load(FIXTURES / "docker-compose.extends.yml"))
        rules = {item.rule for item in findings}
        self.assertNotIn("CMP007", rules, "no-new-privileges came from the anchor")
        self.assertNotIn("CMP014", rules, "read_only came from the anchor")
        self.assertNotIn("CMP012", rules, "user came from the anchor")

    def test_extends_inherits_dangerous_settings(self):
        findings = scan(load(FIXTURES / "docker-compose.extends-child.yml"))
        rules = {item.rule for item in findings}
        self.assertIn("CMP001", rules, "privileged came from the parent file")
        self.assertIn("CMP004", rules, "network_mode came from the parent file")

    def test_extends_in_the_same_file(self):
        doc = FIXTURES / "docker-compose.extends.yml"
        findings = scan(load(doc))
        worker = [item for item in findings if item.service == "worker"]
        self.assertTrue(all(item.rule != "CMP001" for item in worker))


class StandarDMounts(unittest.TestCase):
    """`/etc/localtime` is not a hint that someone is careless."""

    def test_clock_and_resolver_mounts_are_not_findings(self):
        doc = Path(__file__).parent / "fixtures" / "docker-compose.standard-mounts.yml"
        rules = {item.rule for item in scan(load(doc))}
        self.assertNotIn("CMP011", rules)
        self.assertIn("CMP002", rules, "a socket is still a socket")


class Placeholders(unittest.TestCase):
    def test_substituted_and_placeholder_values_are_not_findings(self):
        findings = findings_for("docker-compose.yml", "CMP009")
        self.assertEqual(len(findings), 1, "API_TOKEN uses ${...} and must not be flagged")

    def test_levels_are_attached_to_the_finding(self):
        findings = scan(load(FIXTURES / "docker-compose.yml"))
        self.assertEqual({item.level for item in findings}, {ERROR, WARNING, NOTE})
        self.assertTrue(all(item.level == RULES[item.rule].level for item in findings
                            if item.rule not in ("CMP006", "CMP012")))


if __name__ == "__main__":
    unittest.main()