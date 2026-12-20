"""Tests for CycloneDX SBOM parsing and JSON auto-detection."""

import json
import unittest

from depaudit.models import DependencyError
from depaudit.parsers import parse_cyclonedx, parse_text


def parse(data):
    return parse_cyclonedx(data, "sbom.json")


def sbom(*components, **extra):
    data = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": list(components)}
    data.update(extra)
    return data


class CycloneDxComponentTests(unittest.TestCase):
    def test_basic_component(self):
        manifest = parse(sbom({"type": "library", "name": "fastapi", "version": "0.110.0"}))
        self.assertEqual(manifest.format, "cyclonedx")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "fastapi")
        self.assertEqual(comp.version, "0.110.0")
        self.assertEqual(comp.constraint, "0.110.0")
        self.assertEqual(comp.ecosystem, "sbom")
        self.assertEqual(comp.scope, "sbom")
        self.assertEqual(comp.line, 0)
        self.assertEqual(comp.raw, "fastapi@0.110.0")

    def test_group_prefix(self):
        manifest = parse(sbom({"name": "auth", "group": "acme", "version": "1.0.0"}))
        self.assertEqual(manifest.components[0].name, "acme/auth")

    def test_empty_group_is_ignored(self):
        manifest = parse(sbom({"name": "auth", "group": "  ", "version": "1.0.0"}))
        self.assertEqual(manifest.components[0].name, "auth")

    def test_missing_version(self):
        manifest = parse(sbom({"name": "parser"}))
        comp = manifest.components[0]
        self.assertIsNone(comp.version)
        self.assertEqual(comp.raw, "parser")

    def test_empty_and_whitespace_version(self):
        manifest = parse(sbom({"name": "a", "version": ""}, {"name": "b", "version": "   "}))
        self.assertIsNone(manifest.components[0].version)
        self.assertIsNone(manifest.components[1].version)

    def test_numeric_version_is_converted(self):
        manifest = parse(sbom({"name": "a", "version": 2}, {"name": "b", "version": 1.5}))
        self.assertEqual(manifest.components[0].version, "2")
        self.assertEqual(manifest.components[1].version, "1.5")

    def test_missing_components_key_gives_empty_manifest(self):
        manifest = parse({"bomFormat": "CycloneDX", "specVersion": "1.5"})
        self.assertEqual(manifest.components, ())

    def test_empty_components_list(self):
        manifest = parse(sbom())
        self.assertEqual(manifest.components, ())


class LicenseParsingTests(unittest.TestCase):
    def test_license_id(self):
        manifest = parse(sbom({"name": "a", "version": "1.0", "licenses": [{"license": {"id": "MIT"}}]}))
        comp = manifest.components[0]
        self.assertEqual(comp.license, "MIT")
        self.assertEqual(comp.license_status, "ok")

    def test_license_name(self):
        manifest = parse(sbom({"name": "a", "version": "1.0", "licenses": [{"license": {"name": "Acme Proprietary"}}]}))
        comp = manifest.components[0]
        self.assertEqual(comp.license, "Acme Proprietary")
        self.assertEqual(comp.license_status, "ok")

    def test_license_expression(self):
        manifest = parse(sbom({"name": "a", "version": "1.0", "licenses": [{"expression": "Apache-2.0 OR BSD-3-Clause"}]}))
        comp = manifest.components[0]
        self.assertEqual(comp.license, "Apache-2.0 OR BSD-3-Clause")
        self.assertEqual(comp.license_status, "ok")

    def test_multiple_licenses_are_joined_and_deduped(self):
        licenses = [
            {"license": {"id": "MIT"}},
            {"license": {"id": "Apache-2.0"}},
            {"expression": "MIT"},
        ]
        manifest = parse(sbom({"name": "a", "version": "1.0", "licenses": licenses}))
        comp = manifest.components[0]
        self.assertEqual(comp.license, "MIT, Apache-2.0")
        self.assertEqual(comp.license_status, "ok")

    def test_missing_licenses_field(self):
        manifest = parse(sbom({"name": "a", "version": "1.0"}))
        comp = manifest.components[0]
        self.assertIsNone(comp.license)
        self.assertEqual(comp.license_status, "missing")

    def test_empty_license_list_is_missing(self):
        manifest = parse(sbom({"name": "a", "version": "1.0", "licenses": []}))
        self.assertEqual(manifest.components[0].license_status, "missing")

    def test_non_list_licenses_is_missing(self):
        manifest = parse(sbom({"name": "a", "version": "1.0", "licenses": {"license": {"id": "MIT"}}}))
        self.assertEqual(manifest.components[0].license_status, "missing")

    def test_placeholder_licenses_are_unknown(self):
        for token in ("NOASSERTION", "NONE", "UNKNOWN", "n/a", "other"):
            with self.subTest(token=token):
                manifest = parse(sbom({"name": "a", "version": "1.0", "licenses": [{"license": {"id": token}}]}))
                comp = manifest.components[0]
                self.assertEqual(comp.license_status, "unknown")
                self.assertEqual(comp.license, token)

    def test_placeholder_mixed_with_real_license_is_ok(self):
        licenses = [{"license": {"id": "NOASSERTION"}}, {"license": {"id": "MIT"}}]
        manifest = parse(sbom({"name": "a", "version": "1.0", "licenses": licenses}))
        self.assertEqual(manifest.components[0].license_status, "ok")


class CycloneDxErrorTests(unittest.TestCase):
    def test_components_not_a_list(self):
        with self.assertRaises(DependencyError):
            parse({"bomFormat": "CycloneDX", "components": {"name": "a"}})

    def test_component_not_an_object(self):
        with self.assertRaises(DependencyError):
            parse({"bomFormat": "CycloneDX", "components": ["fastapi"]})

    def test_component_without_name(self):
        with self.assertRaises(DependencyError) as ctx:
            parse({"bomFormat": "CycloneDX", "components": [{"version": "1.0"}]})
        self.assertIn("no name", str(ctx.exception))

    def test_component_with_empty_name(self):
        with self.assertRaises(DependencyError):
            parse({"bomFormat": "CycloneDX", "components": [{"name": "  "}]})

    def test_component_bad_version_type(self):
        with self.assertRaises(DependencyError) as ctx:
            parse({"bomFormat": "CycloneDX", "components": [{"name": "a", "version": ["1.0"]}]})
        self.assertIn("version", str(ctx.exception))


class FormatDetectionTests(unittest.TestCase):
    def test_bom_format_detection(self):
        manifest = parse_text("sbom.json", json.dumps({"bomFormat": "CycloneDX", "components": []}))
        self.assertEqual(manifest.format, "cyclonedx")

    def test_lowercase_bom_format_detection(self):
        manifest = parse_text("sbom.json", json.dumps({"bomFormat": "cyclonedx", "components": []}))
        self.assertEqual(manifest.format, "cyclonedx")

    def test_spec_version_and_components_detection(self):
        manifest = parse_text("bom.json", json.dumps({"specVersion": "1.5", "components": []}))
        self.assertEqual(manifest.format, "cyclonedx")

    def test_unknown_json_document_is_error(self):
        with self.assertRaises(DependencyError) as ctx:
            parse_text("data.json", json.dumps({"foo": "bar"}))
        self.assertIn("unsupported JSON document", str(ctx.exception))

    def test_components_only_json_is_error(self):
        with self.assertRaises(DependencyError):
            parse_text("sbom.json", json.dumps({"components": []}))

    def test_json_list_root_is_error(self):
        with self.assertRaises(DependencyError) as ctx:
            parse_text("sbom.json", "[1, 2, 3]")
        self.assertIn("root must be an object", str(ctx.exception))

    def test_invalid_json_reports_position(self):
        with self.assertRaises(DependencyError) as ctx:
            parse_text("package.json", "{ not json")
        message = str(ctx.exception)
        self.assertIn("invalid JSON", message)
        self.assertIn("line 1", message)

    def test_package_json_without_dependencies_is_npm(self):
        manifest = parse_text("package.json", json.dumps({"name": "app", "version": "1.0.0"}))
        self.assertEqual(manifest.format, "npm")
        self.assertEqual(manifest.components, ())

    def test_package_json_by_content_detection(self):
        manifest = parse_text("deps.json", json.dumps({"dependencies": {"express": "1.2.3"}}))
        self.assertEqual(manifest.format, "npm")


if __name__ == "__main__":
    unittest.main()
