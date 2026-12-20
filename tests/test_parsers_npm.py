"""Tests for package.json parsing."""

import json
import unittest

from depaudit.models import DependencyError
from depaudit.parsers import parse_package_json, parse_text


def parse(data):
    return parse_package_json(data, "package.json")


class PackageJsonTests(unittest.TestCase):
    def test_dependencies_and_dev_dependencies(self):
        manifest = parse({
            "name": "app",
            "dependencies": {"express": "1.2.3"},
            "devDependencies": {"jest": "29.7.0"},
        })
        self.assertEqual(manifest.format, "npm")
        components = {c.name: c for c in manifest.components}
        self.assertEqual(components["express"].version, "1.2.3")
        self.assertEqual(components["express"].scope, "direct")
        self.assertEqual(components["express"].ecosystem, "npm")
        self.assertEqual(components["jest"].version, "29.7.0")
        self.assertEqual(components["jest"].scope, "dev")

    def test_optional_dependencies_are_direct(self):
        manifest = parse({"optionalDependencies": {"fsevents": "2.3.3"}})
        comp = manifest.components[0]
        self.assertEqual(comp.scope, "direct")
        self.assertEqual(comp.version, "2.3.3")

    def test_exact_full_semver(self):
        for value in ("1.2.3", "0.0.1", "1.2.3-beta.1", "1.2.3+build.5", "v2.0.0"):
            with self.subTest(value=value):
                manifest = parse({"dependencies": {"pkg": value}})
                self.assertEqual(manifest.components[0].version, value)

    def test_ranges_are_not_exact(self):
        for value in ("^1.2.3", "~1.2.3", ">=1.2.3", "<2.0.0", "1.2", "1.2.x", "1.x", ">=1.0.0 <2.0.0"):
            with self.subTest(value=value):
                manifest = parse({"dependencies": {"pkg": value}})
                comp = manifest.components[0]
                self.assertIsNone(comp.version)
                self.assertEqual(comp.constraint, value)

    def test_wildcard_values(self):
        for value in ("*", "latest", "x", "X", "1.x", "1.2.*", ">=0"):
            with self.subTest(value=value):
                manifest = parse({"dependencies": {"pkg": value}})
                comp = manifest.components[0]
                self.assertIsNone(comp.version)
                self.assertEqual(comp.constraint, value)

    def test_empty_version(self):
        manifest = parse({"dependencies": {"pkg": ""}})
        comp = manifest.components[0]
        self.assertIsNone(comp.version)
        self.assertEqual(comp.constraint, "")

    def test_word_whitespace_empty_version(self):
        manifest = parse({"dependencies": {"pkg": "   "}})
        self.assertEqual(manifest.components[0].constraint, "")

    def test_local_path_values(self):
        for value in ("file:../internal-ui", "link:../shared"):
            with self.subTest(value=value):
                manifest = parse({"dependencies": {"pkg": value}})
                comp = manifest.components[0]
                self.assertIsNone(comp.version)
                self.assertIsNone(comp.url)
                self.assertEqual(comp.constraint, value)

    def test_git_url_values(self):
        for value in (
            "git+https://github.com/acme/sdk.git",
            "git://github.com/acme/sdk.git",
            "github:acme/sdk",
            "gitlab:acme/sdk",
            "bitbucket:acme/sdk",
        ):
            with self.subTest(value=value):
                manifest = parse({"dependencies": {"pkg": value}})
                comp = manifest.components[0]
                self.assertEqual(comp.url, value)
                self.assertIsNone(comp.version)

    def test_http_and_https_url_values(self):
        manifest = parse({"dependencies": {
            "a": "http://registry.example/a.tgz",
            "b": "https://registry.example/b.tgz",
        }})
        components = {c.name: c for c in manifest.components}
        self.assertEqual(components["a"].url, "http://registry.example/a.tgz")
        self.assertEqual(components["b"].url, "https://registry.example/b.tgz")

    def test_raw_field_format(self):
        manifest = parse({"dependencies": {"express": "^4.18.2"}})
        self.assertEqual(manifest.components[0].raw, "express: ^4.18.2")

    def test_valid_package_without_dependencies(self):
        manifest = parse({"name": "empty-app", "version": "1.0.0"})
        self.assertEqual(manifest.components, ())

    def test_parse_text_detects_package_json(self):
        text = json.dumps({"dependencies": {"express": "4.18.2"}})
        manifest = parse_text("package.json", text)
        self.assertEqual(manifest.format, "npm")
        self.assertEqual(manifest.components[0].version, "4.18.2")

    def test_parse_text_detects_by_content_without_name(self):
        text = json.dumps({"devDependencies": {"jest": "29.7.0"}})
        manifest = parse_text("deps.json", text)
        self.assertEqual(manifest.format, "npm")

    def test_empty_name_is_error(self):
        with self.assertRaises(DependencyError):
            parse({"dependencies": {"": "1.0.0"}})

    def test_non_string_version_is_error(self):
        with self.assertRaises(DependencyError):
            parse({"dependencies": {"pkg": 1}})

    def test_non_object_dependency_block_is_error(self):
        with self.assertRaises(DependencyError):
            parse({"dependencies": ["express"]})

    def test_non_object_root_is_error(self):
        with self.assertRaises(DependencyError):
            parse(["express"])

    def test_error_mentions_dependency(self):
        with self.assertRaises(DependencyError) as ctx:
            parse({"dependencies": {"express": None}})
        self.assertIn("express", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
