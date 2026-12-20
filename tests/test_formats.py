"""Tests for text and JSON report rendering."""

import json
import unittest

from depaudit import __version__
from depaudit.formats import (
    FORMATS,
    build_report,
    format_json,
    format_rules_text,
    format_text,
    render,
)
from depaudit.models import AuditResult, Finding, Manifest, Rule
from depaudit.rules import RULES
from support import audit_text


class TextFormatTests(unittest.TestCase):
    def test_clean_report(self):
        result = audit_text("requests==2.31.0\nflask==3.0.3\n")
        text = format_text(result)
        self.assertTrue(
            text.startswith(
                f"depaudit {__version__}: audited requirements.txt "
                "(requirements, 2 components), 0 findings "
                "(critical 0, high 0, medium 0, low 0)"
            )
        )
        self.assertIn("No findings.", text)
        self.assertTrue(text.endswith("\n"))

    def test_single_component_wording(self):
        result = audit_text("requests==2.31.0\n")
        self.assertIn("(requirements, 1 component), 0 findings", format_text(result))

    def test_single_finding_wording(self):
        result = audit_text("flask\n")
        first_line = format_text(result).splitlines()[0]
        self.assertIn("1 finding (critical 0, high 0, medium 1, low 0)", first_line)

    def test_finding_block(self):
        result = audit_text("requests>=2.31.0\n")
        text = format_text(result)
        self.assertIn(
            "[MEDIUM] DEP-001 Unpinned dependency - requirements.txt line 1 (requests)",
            text,
        )
        self.assertIn("  Evidence: name=requests; constraint=>=2.31.0", text)
        self.assertIn("  Fix: Pin the exact version", text)

    def test_high_findings_come_before_medium(self):
        result = audit_text("requests>=2.31.0\nhttp://example.com/pkg.tar.gz\n")
        text = format_text(result)
        self.assertLess(text.index("[HIGH]"), text.index("[MEDIUM]"))

    def test_npm_finding_has_no_line_number(self):
        result = audit_text('{"dependencies": {"left-pad": "latest"}}', "package.json")
        text = format_text(result)
        self.assertIn("- package.json (left-pad)", text)
        self.assertNotIn("line 0", text)

    def test_file_level_finding_has_no_component_suffix(self):
        result = audit_text(
            '{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}',
            "sbom.json",
        )
        text = format_text(result)
        self.assertIn("[LOW] DEP-012 SBOM has no components - sbom.json\n", text)
        self.assertNotIn("()", text)

    def test_evidence_formatting_edge_types(self):
        manifest = Manifest(file="m.txt", format="requirements", components=())
        finding = Finding(
            rule_id="DEP-001", severity="low", file="m.txt", line=0, component="",
            title="T", detail="D", remediation="R",
            evidence={"count": 3, "flag": True, "nothing": None, "items": ["a", "b"], "text": "hi"},
        )
        result = AuditResult(manifest=manifest, findings=(finding,))
        text = format_text(result)
        self.assertIn(
            'Evidence: count=3; flag=True; nothing=none; items=["a", "b"]; text=hi',
            text,
        )

    def test_multiple_blocks_are_separated_by_blank_lines(self):
        result = audit_text("flask\nnumpy==1.0.0\nnumpy==1.0.0\n")
        text = format_text(result)
        self.assertEqual(text.count("\n\n["), len(result.findings))


class JsonFormatTests(unittest.TestCase):
    def test_report_top_level_keys(self):
        report = build_report(audit_text("flask\n"))
        self.assertEqual(
            set(report.keys()),
            {"tool", "version", "file", "format", "components", "summary", "findings"},
        )

    def test_report_header_values(self):
        report = build_report(audit_text("requests==2.31.0\n"))
        self.assertEqual(report["tool"], "depaudit")
        self.assertEqual(report["version"], __version__)
        self.assertEqual(report["file"], "requirements.txt")
        self.assertEqual(report["format"], "requirements")

    def test_component_fields(self):
        report = build_report(audit_text("requests==2.31.0\n"))
        comp = report["components"][0]
        self.assertEqual(
            set(comp.keys()),
            {"name", "version", "constraint", "ecosystem", "scope", "line", "raw", "url", "license", "license_status"},
        )
        self.assertEqual(comp["name"], "requests")
        self.assertEqual(comp["version"], "2.31.0")

    def test_summary_counts(self):
        report = build_report(audit_text("requests>=2.31.0\nhttp://example.com/pkg.tar.gz\n"))
        self.assertEqual(report["summary"], {"total": 3, "critical": 0, "high": 1, "medium": 2, "low": 0})

    def test_clean_summary_is_zeroed(self):
        report = build_report(audit_text("requests==2.31.0\n"))
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(report["findings"], [])

    def test_finding_fields(self):
        report = build_report(audit_text("requests>=2.31.0\n"))
        finding = report["findings"][0]
        self.assertEqual(
            set(finding.keys()),
            {"rule_id", "severity", "file", "line", "component", "title", "detail", "remediation", "evidence"},
        )
        self.assertEqual(finding["rule_id"], "DEP-001")
        self.assertEqual(finding["line"], 1)

    def test_json_round_trip(self):
        text = format_json(audit_text("flask\n"))
        self.assertTrue(text.endswith("\n"))
        parsed = json.loads(text)
        self.assertEqual(parsed["summary"]["total"], 1)

    def test_json_clean_report_parses(self):
        parsed = json.loads(format_json(audit_text("requests==2.31.0\n")))
        self.assertEqual(parsed["findings"], [])


class RenderDispatchTests(unittest.TestCase):
    def test_formats_constant(self):
        self.assertEqual(FORMATS, ("text", "json"))

    def test_render_text(self):
        result = audit_text("flask\n")
        self.assertEqual(render(result, "text"), format_text(result))

    def test_render_json(self):
        result = audit_text("flask\n")
        self.assertEqual(render(result, "json"), format_json(result))

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(audit_text("flask\n"), "xml")


class RulesTextTests(unittest.TestCase):
    def test_every_rule_appears_once(self):
        text = format_rules_text()
        for rule in RULES:
            self.assertEqual(text.count(rule.id), 1, rule.id)

    def test_rules_text_line_count(self):
        lines = format_rules_text().splitlines()
        self.assertEqual(len(lines), len(RULES) * 3)

    def test_rules_text_contains_description_and_fix(self):
        text = format_rules_text()
        self.assertIn("DEP-016  low       Pre-release version pinned", text)
        self.assertIn("    Fix: Move to a stable release when one is available.", text)

    def test_custom_rule_subset(self):
        custom = (Rule("X-1", "Example rule", "high", "Example description.", "Example fix.", ("tag",)),)
        text = format_rules_text(custom)
        self.assertEqual(
            text,
            "X-1  high      Example rule\n    Example description.\n    Fix: Example fix.\n",
        )


if __name__ == "__main__":
    unittest.main()
