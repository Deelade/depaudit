"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALL_RULE_IDS = [f"DEP-{i:03d}" for i in range(1, 17)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "depaudit", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "depaudit 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_unknown_command_is_usage_error(self):
        proc = run_cli("scan")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_audit_without_path_is_usage_error(self):
        proc = run_cli("audit")
        self.assertEqual(proc.returncode, 2)


class ExampleExitCodeTests(unittest.TestCase):
    def test_messy_requirements_exit_one(self):
        proc = run_cli("audit", "examples/messy-requirements.txt")
        self.assertEqual(proc.returncode, 1)
        expected = (
            "depaudit 1.0.0: audited examples/messy-requirements.txt "
            "(requirements, 11 components), 10 findings "
            "(critical 0, high 1, medium 6, low 3)"
        )
        self.assertIn(expected, proc.stdout)
        self.assertIn("[HIGH] DEP-005 Insecure HTTP dependency URL", proc.stdout)

    def test_package_json_exit_one(self):
        proc = run_cli("audit", "examples/package.json")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("(npm, 11 components), 14 findings (critical 0, high 3, medium 10, low 1)", proc.stdout)
        self.assertIn("[HIGH] DEP-002 Wildcard or latest version", proc.stdout)

    def test_go_mod_exit_one(self):
        proc = run_cli("audit", "examples/go.mod")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("(gomod, 7 components), 5 findings (critical 0, high 0, medium 4, low 1)", proc.stdout)
        self.assertIn("[MEDIUM] DEP-014 Module replace directive", proc.stdout)

    def test_cyclonedx_exit_one(self):
        proc = run_cli("audit", "examples/cyclonedx.json")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("(cyclonedx, 8 components), 6 findings (critical 0, high 0, medium 4, low 2)", proc.stdout)
        self.assertIn("[MEDIUM] DEP-009 Copyleft license in dependency", proc.stdout)

    def test_clean_requirements_exit_zero(self):
        proc = run_cli("audit", "examples/clean-requirements.txt")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("(requirements, 2 components), 0 findings", proc.stdout)
        self.assertIn("No findings.", proc.stdout)


class ThresholdTests(unittest.TestCase):
    def test_messy_critical_threshold_passes(self):
        proc = run_cli("audit", "examples/messy-requirements.txt", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("10 findings", proc.stdout)

    def test_messy_high_threshold_fails(self):
        proc = run_cli("audit", "examples/messy-requirements.txt", "--min-severity", "high")
        self.assertEqual(proc.returncode, 1)

    def test_package_critical_threshold_passes(self):
        proc = run_cli("audit", "examples/package.json", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("14 findings", proc.stdout)

    def test_cyclonedx_high_threshold_passes(self):
        proc = run_cli("audit", "examples/cyclonedx.json", "--min-severity", "high")
        self.assertEqual(proc.returncode, 0)

    def test_cyclonedx_medium_threshold_fails(self):
        proc = run_cli("audit", "examples/cyclonedx.json", "--min-severity", "medium")
        self.assertEqual(proc.returncode, 1)

    def test_clean_requirements_low_threshold_passes(self):
        proc = run_cli("audit", "examples/clean-requirements.txt", "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)

    def test_low_only_file_default_and_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requirements.txt"
            path.write_text("-e ./local-utils\n", encoding="utf-8")
            default_proc = run_cli("audit", str(path))
            medium_proc = run_cli("audit", str(path), "--min-severity", "medium")
        self.assertEqual(default_proc.returncode, 1)
        self.assertIn("DEP-006", default_proc.stdout)
        self.assertEqual(medium_proc.returncode, 0)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        proc = run_cli("audit", "examples/messy-requirements.txt", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "depaudit")
        self.assertEqual(report["format"], "requirements")
        self.assertEqual(report["summary"]["total"], 10)
        self.assertEqual(len(report["findings"]), 10)
        self.assertEqual(len(report["components"]), 11)

    def test_json_format_clean_file(self):
        proc = run_cli("audit", "examples/clean-requirements.txt", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(report["findings"], [])

    def test_json_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli("audit", "examples/package.json", "--format", "json", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 14)
        self.assertEqual(report["format"], "npm")

    def test_text_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.txt"
            proc = run_cli("audit", "examples/go.mod", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            text = out.read_text(encoding="utf-8")
        self.assertIn("depaudit 1.0.0: audited examples/go.mod", text)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("audit", "examples/clean-requirements.txt", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("audit", "examples/clean-requirements.txt", "--format", "xml")
        self.assertEqual(proc.returncode, 2)

    def test_unknown_min_severity_is_usage_error(self):
        proc = run_cli("audit", "examples/clean-requirements.txt", "--min-severity", "info")
        self.assertEqual(proc.returncode, 2)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_path_exits_two(self):
        proc = run_cli("audit", "examples/does-not-exist.txt")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("depaudit: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_directory_exits_two(self):
        proc = run_cli("audit", "examples")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("is a directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_invalid_json_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "package.json"
            bad.write_text("{ not json", encoding="utf-8")
            proc = run_cli("audit", str(bad))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid JSON", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unsupported_json_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.json"
            path.write_text('{"hello": "world"}', encoding="utf-8")
            proc = run_cli("audit", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("depaudit: error:", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_extension_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "deps.csv"
            path.write_text("requests==2.31.0\n", encoding="utf-8")
            proc = run_cli("audit", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot detect dependency format", proc.stderr)

    def test_invalid_requirement_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requirements.txt"
            path.write_text("requests^^1.0\n", encoding="utf-8")
            proc = run_cli("audit", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("depaudit: error:", proc.stderr)
        self.assertIn("line 1", proc.stderr)

    def test_non_utf8_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requirements.txt"
            path.write_bytes(b"\xff\xfe\x00bad")
            proc = run_cli("audit", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not valid UTF-8", proc.stderr)


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("Fix:", proc.stdout)
        self.assertIn("Pre-release version pinned", proc.stdout)

    def test_rules_command_has_no_stderr(self):
        proc = run_cli("rules")
        self.assertEqual(proc.stderr, "")


if __name__ == "__main__":
    unittest.main()
