"""Tests for format detection, file loading and example files."""

import tempfile
import unittest
from pathlib import Path

from depaudit.models import DependencyError
from depaudit.parsers import load_manifest, parse_text

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


class ParseTextDetectionTests(unittest.TestCase):
    def test_txt_extension_is_requirements(self):
        manifest = parse_text("requirements.txt", "requests==2.31.0\n")
        self.assertEqual(manifest.format, "requirements")

    def test_in_and_pip_extensions(self):
        self.assertEqual(parse_text("requirements.in", "requests==2.0.0\n").format, "requirements")
        self.assertEqual(parse_text("deps.pip", "requests==2.0.0\n").format, "requirements")

    def test_requirements_prefix_without_extension(self):
        manifest = parse_text("requirements-prod", "requests==2.0.0\n")
        self.assertEqual(manifest.format, "requirements")

    def test_empty_requirements_file(self):
        manifest = parse_text("requirements.txt", "")
        self.assertEqual(manifest.format, "requirements")
        self.assertEqual(manifest.components, ())

    def test_unknown_extension_is_error(self):
        with self.assertRaises(DependencyError) as ctx:
            parse_text("deps.csv", "requests==2.0.0\n")
        self.assertIn("cannot detect dependency format", str(ctx.exception))

    def test_go_mod_name_with_empty_content(self):
        manifest = parse_text("go.mod", "")
        self.assertEqual(manifest.format, "gomod")
        self.assertEqual(manifest.components, ())

    def test_input_name_is_kept_in_label(self):
        manifest = parse_text("path/to/requirements.txt", "requests==2.0.0\n")
        self.assertEqual(manifest.file, "path/to/requirements.txt")


class LoadManifestTests(unittest.TestCase):
    def test_load_requirements_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requirements.txt"
            path.write_text("requests==2.31.0\n", encoding="utf-8")
            manifest = load_manifest(path)
        self.assertEqual(manifest.format, "requirements")
        self.assertEqual(manifest.components[0].version, "2.31.0")

    def test_missing_file_error(self):
        with self.assertRaises(DependencyError) as ctx:
            load_manifest("/nonexistent/requirements.txt")
        self.assertIn("no such file or directory", str(ctx.exception))

    def test_directory_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(DependencyError) as ctx:
                load_manifest(tmp)
        self.assertIn("is a directory", str(ctx.exception))

    def test_non_utf8_file_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requirements.txt"
            path.write_bytes(b"\xff\xfe\x00bad")
            with self.assertRaises(DependencyError) as ctx:
                load_manifest(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))

    def test_label_uses_posix_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "package.json"
            path.write_text('{"dependencies": {"express": "1.2.3"}}', encoding="utf-8")
            manifest = load_manifest(path)
        self.assertEqual(manifest.file, path.as_posix())
        self.assertEqual(manifest.format, "npm")


class ExampleFileTests(unittest.TestCase):
    def test_messy_requirements_example(self):
        manifest = load_manifest(EXAMPLES / "messy-requirements.txt")
        self.assertEqual(manifest.format, "requirements")
        self.assertEqual(len(manifest.components), 11)
        self.assertEqual(len(manifest.includes), 1)

    def test_package_json_example(self):
        manifest = load_manifest(EXAMPLES / "package.json")
        self.assertEqual(manifest.format, "npm")
        self.assertEqual(len(manifest.components), 11)

    def test_go_mod_example(self):
        manifest = load_manifest(EXAMPLES / "go.mod")
        self.assertEqual(manifest.format, "gomod")
        self.assertEqual(len(manifest.components), 7)
        self.assertEqual(len(manifest.replaces), 3)

    def test_cyclonedx_example(self):
        manifest = load_manifest(EXAMPLES / "cyclonedx.json")
        self.assertEqual(manifest.format, "cyclonedx")
        self.assertEqual(len(manifest.components), 8)

    def test_clean_requirements_example(self):
        manifest = load_manifest(EXAMPLES / "clean-requirements.txt")
        self.assertEqual(len(manifest.components), 2)


if __name__ == "__main__":
    unittest.main()
