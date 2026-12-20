"""Tests for go.mod parsing."""

import unittest

from depaudit.models import DependencyError
from depaudit.parsers import parse_gomod, parse_text


def parse(text):
    return parse_gomod(text, "go.mod")


class GoModRequireTests(unittest.TestCase):
    def test_header_lines_are_ignored(self):
        manifest = parse("module github.com/acme/agent\n\ngo 1.22\n\ntoolchain go1.22.3\n")
        self.assertEqual(manifest.format, "gomod")
        self.assertEqual(manifest.components, ())
        self.assertEqual(manifest.replaces, ())

    def test_single_require(self):
        manifest = parse("module x\n\nrequire github.com/gin-gonic/gin v1.9.1\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "github.com/gin-gonic/gin")
        self.assertEqual(comp.version, "v1.9.1")
        self.assertEqual(comp.constraint, "v1.9.1")
        self.assertEqual(comp.ecosystem, "go")
        self.assertEqual(comp.scope, "direct")
        self.assertEqual(comp.line, 3)

    def test_require_block(self):
        text = (
            "module x\n\nrequire (\n"
            "\tgithub.com/gin-gonic/gin v1.9.1\n"
            "\tgolang.org/x/crypto v0.21.0\n"
            ")\n"
        )
        manifest = parse(text)
        self.assertEqual(
            [(c.name, c.version, c.line) for c in manifest.components],
            [("github.com/gin-gonic/gin", "v1.9.1", 4), ("golang.org/x/crypto", "v0.21.0", 5)],
        )

    def test_indirect_comment_scope(self):
        manifest = parse("require (\n\tgithub.com/old/logrus v1.9.3 // indirect\n\tgithub.com/a/b v1.0.0\n)\n")
        components = {c.name: c for c in manifest.components}
        self.assertEqual(components["github.com/old/logrus"].scope, "indirect")
        self.assertEqual(components["github.com/a/b"].scope, "direct")

    def test_comment_without_indirect(self):
        manifest = parse("require github.com/a/b v1.0.0 // used for parsing\n")
        self.assertEqual(manifest.components[0].scope, "direct")
        self.assertEqual(manifest.components[0].version, "v1.0.0")

    def test_quoted_module_path(self):
        manifest = parse('require "example.com/x" v1.0.0\n')
        self.assertEqual(manifest.components[0].name, "example.com/x")
        self.assertEqual(manifest.components[0].version, "v1.0.0")

    def test_require_missing_version(self):
        manifest = parse("require github.com/a/b\n")
        comp = manifest.components[0]
        self.assertIsNone(comp.version)
        self.assertEqual(comp.constraint, "")

    def test_duplicate_requires_are_kept(self):
        manifest = parse(
            "require (\n\tgithub.com/a/b v1.0.0\n\tgithub.com/a/b v1.0.0\n)\n"
        )
        self.assertEqual(len(manifest.components), 2)

    def test_prerelease_version_is_captured(self):
        manifest = parse("require github.com/example/feature v0.3.0-rc.1\n")
        self.assertEqual(manifest.components[0].version, "v0.3.0-rc.1")

    def test_exclude_and_retract_are_ignored(self):
        text = (
            "module x\n\n"
            "exclude github.com/a/b v1.0.0\n"
            "exclude (\n\tgithub.com/c/d v1.0.0\n)\n"
            "retract v0.1.0\n"
            "retract (\n\t[v0.2.0, v0.2.5]\n)\n"
            "require github.com/a/b v1.1.0\n"
        )
        manifest = parse(text)
        self.assertEqual([c.name for c in manifest.components], ["github.com/a/b"])
        self.assertEqual(manifest.components[0].line, 11)

    def test_blank_and_comment_lines(self):
        manifest = parse("// top comment\nmodule x\n\n// require github.com/a/b v1.0.0\nrequire github.com/c/d v1.0.0\n")
        self.assertEqual([c.name for c in manifest.components], ["github.com/c/d"])


class GoModReplaceTests(unittest.TestCase):
    def test_single_remote_replace(self):
        manifest = parse("replace github.com/old/logrus => github.com/acme/logrus-fork v1.9.4\n")
        rep = manifest.replaces[0]
        self.assertEqual(rep.old, "github.com/old/logrus")
        self.assertIsNone(rep.old_version)
        self.assertEqual(rep.new, "github.com/acme/logrus-fork")
        self.assertEqual(rep.new_version, "v1.9.4")
        self.assertFalse(rep.local)
        self.assertEqual(rep.line, 1)

    def test_replace_with_old_version(self):
        manifest = parse("replace github.com/old/logrus v1.9.3 => github.com/acme/logrus-fork v1.9.4\n")
        rep = manifest.replaces[0]
        self.assertEqual(rep.old_version, "v1.9.3")
        self.assertEqual(rep.new_version, "v1.9.4")

    def test_replace_block(self):
        text = (
            "replace (\n"
            "\tgithub.com/a/b => github.com/fork/b v1.1.0\n"
            "\tgithub.com/c/d => ../local-d\n"
            ")\n"
        )
        manifest = parse(text)
        self.assertEqual(len(manifest.replaces), 2)
        self.assertFalse(manifest.replaces[0].local)
        self.assertTrue(manifest.replaces[1].local)
        self.assertEqual([r.line for r in manifest.replaces], [2, 3])

    def test_local_replace_prefixes(self):
        for target in ("./vendor/net", "../local-fork", "/abs/path"):
            with self.subTest(target=target):
                manifest = parse(f"replace example.com/x => {target}\n")
                rep = manifest.replaces[0]
                self.assertTrue(rep.local)
                self.assertEqual(rep.new, target)
                self.assertIsNone(rep.new_version)

    def test_replace_to_version_without_old_version(self):
        manifest = parse("replace github.com/a/b => github.com/fork/b\n")
        rep = manifest.replaces[0]
        self.assertFalse(rep.local)
        self.assertIsNone(rep.new_version)

    def test_replace_and_require_together(self):
        text = (
            "module x\n\nrequire github.com/a/b v1.0.0\n\n"
            "replace (\n\tgithub.com/a/b => ./b\n)\n"
        )
        manifest = parse(text)
        self.assertEqual(len(manifest.components), 1)
        self.assertEqual(len(manifest.replaces), 1)


class GoModErrorTests(unittest.TestCase):
    def test_unrecognized_directive(self):
        with self.assertRaises(DependencyError) as ctx:
            parse("module x\nfoo bar\n")
        self.assertIn("line 2", str(ctx.exception))
        self.assertIn("unrecognized", str(ctx.exception))

    def test_replace_without_arrow(self):
        with self.assertRaises(DependencyError) as ctx:
            parse("replace github.com/a/b ./local\n")
        self.assertIn("=>", str(ctx.exception))

    def test_require_with_three_tokens(self):
        with self.assertRaises(DependencyError):
            parse("require github.com/a/b v1.0.0 extra\n")

    def test_unterminated_require_block(self):
        with self.assertRaises(DependencyError) as ctx:
            parse("require (\n\tgithub.com/a/b v1.0.0\n")
        self.assertIn("unterminated", str(ctx.exception))

    def test_unterminated_replace_block(self):
        with self.assertRaises(DependencyError):
            parse("replace (\n\tgithub.com/a/b => ./b\n")

    def test_replace_with_too_many_left_tokens(self):
        with self.assertRaises(DependencyError):
            parse("replace a b c => d e\n")

    def test_invalid_require_in_block_reports_line(self):
        with self.assertRaises(DependencyError) as ctx:
            parse("require (\n\tgithub.com/a/b v1.0.0 extra\n)\n")
        self.assertIn("line 2", str(ctx.exception))

    def test_parse_text_detects_gomod_by_filename(self):
        manifest = parse_text("go.mod", "module x\nrequire github.com/a/b v1.0.0\n")
        self.assertEqual(manifest.format, "gomod")

    def test_parse_text_detects_gomod_by_content(self):
        manifest = parse_text("deps.txt", "module x\nrequire github.com/a/b v1.0.0\n")
        self.assertEqual(manifest.format, "gomod")

    def test_empty_gomod_is_valid(self):
        manifest = parse_text("go.mod", "")
        self.assertEqual(manifest.components, ())


if __name__ == "__main__":
    unittest.main()
