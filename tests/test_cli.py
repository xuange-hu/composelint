"""The CLI is the product; test it the way a person uses it."""

import json
import os
import subprocess
import tempfile
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"


def run(*args, cwd=None):
    # Copy the environment: a hand-built dict without SystemRoot makes python.exe
    # fail to start on Windows, and the failure looks like an empty stdout.
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "composelint", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=cwd or ROOT,
        env=env,
        timeout=120,
    )


class Scan(unittest.TestCase):
    def test_text_output_names_file_and_lines(self):
        result = run("scan", str(FIXTURES / "docker-compose.yml"), "--fail-on", "none")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CMP001", result.stdout)
        self.assertIn("privileged", result.stdout)
        self.assertIn("21 findings", result.stdout)

    def test_fail_on_error_exits_one_on_the_bad_fixture(self):
        result = run("scan", str(FIXTURES / "docker-compose.yml"))
        self.assertEqual(result.returncode, 1)

    def test_hardened_fixture_passes_the_gate(self):
        result = run("scan", str(FIXTURES / "docker-compose.hardened.yml"), "--fail-on", "note")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("clean", result.stdout)

    def test_json_is_machine_readable(self):
        result = run("scan", str(FIXTURES / "docker-compose.yml"), "--format", "json")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["tool"], "composelint")
        self.assertEqual(payload["summary"]["error"], 6)
        self.assertEqual(payload["findings"][0]["ruleId"], "CMP008")
        self.assertIn("fix", payload["findings"][0])

    def test_sarif_is_valid_shaped(self):
        result = run("scan", str(FIXTURES), "--format", "sarif", "--fail-on", "none")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["version"], "2.1.0")
        run_doc = payload["runs"][0]
        self.assertEqual(run_doc["tool"]["driver"]["name"], "composelint")
        rule_ids = {rule["id"] for rule in run_doc["tool"]["driver"]["rules"]}
        self.assertIn("CMP001", rule_ids)
        first = run_doc["results"][0]
        self.assertIn("startLine", first["locations"][0]["physicalLocation"]["region"])

    def test_directory_target_finds_every_fixture(self):
        result = run("scan", str(FIXTURES), "--format", "json", "--fail-on", "none")
        payload = json.loads(result.stdout)
        names = {item["file"] for item in payload["files"]}
        self.assertTrue(any(name.endswith("hardened.yml") for name in names))
        self.assertTrue(any(name.endswith("docker-compose.yml") for name in names))
        self.assertGreaterEqual(len(names), 4)

    def test_only_filter(self):
        result = run("scan", str(FIXTURES / "docker-compose.yml"), "--only", "CMP001",
                     "--format", "json", "--fail-on", "none")
        payload = json.loads(result.stdout)
        self.assertEqual({item["ruleId"] for item in payload["findings"]}, {"CMP001"})

    def test_missing_target_is_a_usage_error(self):
        result = run("scan", "/nonexistent/path")
        self.assertEqual(result.returncode, 2)
        self.assertIn("no compose files", result.stderr)


class Baseline(unittest.TestCase):
    def test_write_then_gate(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Path(folder) / "baseline.json"
            written = run("scan", str(FIXTURES / "docker-compose.yml"),
                          "--write-baseline", str(store))
            self.assertEqual(written.returncode, 0, written.stderr)
            self.assertIn("recorded 21 findings", written.stdout)

            gated = run("scan", str(FIXTURES / "docker-compose.yml"),
                        "--baseline", str(store), "--fail-on", "error")
            self.assertEqual(gated.returncode, 0, gated.stdout)
            self.assertIn("21 suppressed by baseline", gated.stdout)

    def test_a_new_finding_still_fails_the_gate(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Path(folder) / "baseline.json"
            run("scan", str(FIXTURES / "docker-compose.hardened.yml"), "--write-baseline", str(store))
            gated = run("scan", str(FIXTURES / "docker-compose.yml"),
                        "--baseline", str(store), "--fail-on", "error")
            self.assertEqual(gated.returncode, 1)


class Rules(unittest.TestCase):
    def test_rules_subcommand_lists_every_rule(self):
        result = run("rules", "--format", "json")
        payload = json.loads(result.stdout)
        self.assertEqual(len(payload), 15)
        self.assertTrue(all(item["fix"] for item in payload))

    def test_version(self):
        from composelint import __version__

        result = run("--version")
        self.assertIn(f"composelint {__version__}", result.stdout)


if __name__ == "__main__":
    unittest.main()
