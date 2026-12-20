"""Tests for requirements.txt parsing."""

import unittest

from depaudit.models import DependencyError
from depaudit.parsers import parse_requirements


def parse(text):
    return parse_requirements(text, "requirements.txt")


class PinnedRequirementTests(unittest.TestCase):
    def test_exact_pin(self):
        manifest = parse("requests==2.31.0\n")
        self.assertEqual(manifest.format, "requirements")
        self.assertEqual(len(manifest.components), 1)
        comp = manifest.components[0]
        self.assertEqual(comp.name, "requests")
        self.assertEqual(comp.version, "2.31.0")
        self.assertEqual(comp.constraint, "==2.31.0")
        self.assertEqual(comp.ecosystem, "pypi")
        self.assertEqual(comp.scope, "direct")
        self.assertEqual(comp.line, 1)
        self.assertEqual(comp.raw, "requests==2.31.0")
        self.assertIsNone(comp.url)
        self.assertIsNone(comp.license)
        self.assertEqual(comp.license_status, "n/a")

    def test_spaces_around_operator(self):
        manifest = parse("requests == 2.31.0\n")
        self.assertEqual(manifest.components[0].version, "2.31.0")

    def test_extras_are_accepted(self):
        manifest = parse("requests[security,socks]==2.31.0\n")
        self.assertEqual(manifest.components[0].name, "requests")
        self.assertEqual(manifest.components[0].version, "2.31.0")

    def test_environment_marker_is_ignored(self):
        manifest = parse('tomli==2.0.1; python_version < "3.11"\n')
        comp = manifest.components[0]
        self.assertEqual(comp.name, "tomli")
        self.assertEqual(comp.version, "2.0.1")
        self.assertEqual(comp.constraint, "==2.0.1")

    def test_arbitrary_equality_pin(self):
        manifest = parse("legacy==1.2.3\n")
        self.assertEqual(manifest.components[0].version, "1.2.3")

    def test_parentheses_round_spec(self):
        manifest = parse("requests (==2.31.0)\n")
        self.assertEqual(manifest.components[0].version, "2.31.0")

    def test_dotted_and_dashed_names(self):
        manifest = parse("zope.interface==6.1\nruamel.yaml==0.18.6\nmy-package==1.0\n")
        self.assertEqual([c.name for c in manifest.components], ["zope.interface", "ruamel.yaml", "my-package"])

    def test_line_numbers_and_order(self):
        manifest = parse("# header\nrequests==2.31.0\n\nflask==3.0.3\n")
        self.assertEqual([(c.name, c.line) for c in manifest.components], [("requests", 2), ("flask", 4)])


class RangeAndUnpinnedTests(unittest.TestCase):
    def test_range_specs_have_no_exact_version(self):
        for spec in (">=2.0", "<=2.0", "~=2.0", "!=2.0", ">2.0", "<2.0", ">=1.0,<2.0"):
            with self.subTest(spec=spec):
                manifest = parse(f"requests{spec}\n")
                comp = manifest.components[0]
                self.assertIsNone(comp.version)
                self.assertEqual(comp.constraint, spec)

    def test_wildcard_equality_has_no_exact_version(self):
        manifest = parse("requests==1.2.*\n")
        comp = manifest.components[0]
        self.assertIsNone(comp.version)
        self.assertEqual(comp.constraint, "==1.2.*")

    def test_bare_name_has_empty_constraint(self):
        manifest = parse("flask\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "flask")
        self.assertIsNone(comp.version)
        self.assertEqual(comp.constraint, "")
        self.assertEqual(comp.raw, "flask")

    def test_bare_name_with_extras(self):
        manifest = parse("uvicorn[standard]\n")
        self.assertEqual(manifest.components[0].name, "uvicorn")
        self.assertEqual(manifest.components[0].constraint, "")


class HashAndContinuationTests(unittest.TestCase):
    def test_continuation_with_hashes(self):
        text = (
            "requests==2.31.0 \\\n"
            "    --hash=sha256:aaaa \\\n"
            "    --hash=sha256:bbbb\n"
        )
        manifest = parse(text)
        self.assertEqual(len(manifest.components), 1)
        comp = manifest.components[0]
        self.assertEqual(comp.version, "2.31.0")
        self.assertEqual(comp.line, 1)

    def test_inline_hash_option(self):
        manifest = parse("requests==2.31.0 --hash=sha256:cccc\n")
        self.assertEqual(manifest.components[0].version, "2.31.0")

    def test_two_requirements_after_continuation(self):
        text = "requests==2.31.0 \\\n --hash=sha256:a\nflask==3.0.3\n"
        manifest = parse(text)
        self.assertEqual([(c.name, c.line) for c in manifest.components], [("requests", 1), ("flask", 3)])

    def test_dangling_continuation_still_parses(self):
        manifest = parse("requests==2.31.0 \\\n")
        self.assertEqual(manifest.components[0].version, "2.31.0")


class EditableAndLocalTests(unittest.TestCase):
    def test_editable_dot(self):
        manifest = parse("-e .\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, ".")
        self.assertEqual(comp.constraint, ".")
        self.assertIsNone(comp.url)

    def test_editable_relative_path(self):
        manifest = parse("-e ./local-utils\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "local-utils")
        self.assertEqual(comp.constraint, "./local-utils")

    def test_long_editable_flag(self):
        manifest = parse("--editable ../libs/foo\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "foo")
        self.assertEqual(comp.constraint, "../libs/foo")

    def test_editable_equals_flag(self):
        manifest = parse("--editable=./vendor/bar/\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "bar")

    def test_editable_file_url(self):
        manifest = parse("--editable=file:///tmp/bar\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "bar")
        self.assertIsNone(comp.url)

    def test_bare_local_paths(self):
        for line, name in (("./vendor/pkg", "pkg"), ("/opt/libs/widget", "widget"), ("~/dev/tool", "tool")):
            with self.subTest(line=line):
                manifest = parse(line + "\n")
                comp = manifest.components[0]
                self.assertEqual(comp.name, name)
                self.assertEqual(comp.constraint, line)
                self.assertIsNone(comp.url)

    def test_file_url_is_local(self):
        manifest = parse("file:///tmp/libs/helper\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "helper")
        self.assertIsNone(comp.url)

    def test_direct_reference_to_file(self):
        manifest = parse("helper @ file:///tmp/helper\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "helper")
        self.assertEqual(comp.constraint, "file:///tmp/helper")
        self.assertIsNone(comp.url)

    def test_editable_with_empty_target_is_error(self):
        with self.assertRaises(DependencyError):
            parse('-e ""\n')

    def test_editable_equals_with_empty_target_is_error(self):
        with self.assertRaises(DependencyError):
            parse("--editable=\n")


class UrlDependencyTests(unittest.TestCase):
    def test_git_url_with_egg(self):
        manifest = parse("git+https://github.com/psf/requests.git@main#egg=requests-git\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "requests-git")
        self.assertIsNone(comp.version)
        self.assertTrue(comp.url.startswith("git+https://"))
        self.assertEqual(comp.constraint, comp.url)

    def test_git_url_without_egg_uses_repo_name(self):
        manifest = parse("git+https://github.com/acme/widgets.git\n")
        self.assertEqual(manifest.components[0].name, "widgets")

    def test_wheel_url(self):
        manifest = parse("https://example.com/pkg-1.0.0-py3-none-any.whl\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "pkg-1.0.0-py3-none-any.whl")
        self.assertEqual(comp.url, "https://example.com/pkg-1.0.0-py3-none-any.whl")

    def test_http_url(self):
        manifest = parse("http://example.com/pkg.tar.gz\n")
        self.assertEqual(manifest.components[0].url, "http://example.com/pkg.tar.gz")

    def test_direct_reference_with_name(self):
        manifest = parse("tool @ https://example.com/tool-2.0-py3-none-any.whl\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "tool")
        self.assertEqual(comp.url, "https://example.com/tool-2.0-py3-none-any.whl")

    def test_direct_reference_with_marker(self):
        manifest = parse('tool @ https://example.com/tool.whl ; python_version > "3.9"\n')
        comp = manifest.components[0]
        self.assertEqual(comp.name, "tool")
        self.assertEqual(comp.url, "https://example.com/tool.whl")

    def test_editable_git_url(self):
        manifest = parse("-e git+https://github.com/acme/lib.git@v1#egg=lib\n")
        comp = manifest.components[0]
        self.assertEqual(comp.name, "lib")
        self.assertTrue(comp.url.startswith("git+https://"))

    def test_url_with_comment(self):
        manifest = parse("git+https://github.com/acme/lib.git#egg=lib  # pinned commit\n")
        comp = manifest.components[0]
        self.assertEqual(comp.url, "git+https://github.com/acme/lib.git#egg=lib")
        self.assertEqual(comp.name, "lib")


class IncludeTests(unittest.TestCase):
    def test_short_requirement_include(self):
        manifest = parse("-r base-requirements.txt\n")
        self.assertEqual(len(manifest.components), 0)
        self.assertEqual(len(manifest.includes), 1)
        self.assertEqual(manifest.includes[0].text, "-r base-requirements.txt")
        self.assertEqual(manifest.includes[0].line, 1)

    def test_long_and_equals_include_forms(self):
        text = "--requirement base.txt\n--requirement=extra.txt\n-c constraints.txt\n--constraint=cons2.txt\n"
        manifest = parse(text)
        self.assertEqual([i.text for i in manifest.includes], [
            "--requirement base.txt", "--requirement=extra.txt",
            "-c constraints.txt", "--constraint=cons2.txt",
        ])
        self.assertEqual([i.line for i in manifest.includes], [1, 2, 3, 4])

    def test_include_mixed_with_requirements(self):
        manifest = parse("requests==2.31.0\n-r base.txt\nflask==3.0.3\n")
        self.assertEqual([c.name for c in manifest.components], ["requests", "flask"])
        self.assertEqual([i.line for i in manifest.includes], [2])


class OptionsAndCommentsTests(unittest.TestCase):
    def test_options_are_ignored(self):
        text = "--index-url https://pypi.org/simple\n--pre\n--no-binary :all:\n"
        manifest = parse(text)
        self.assertEqual(manifest.components, ())
        self.assertEqual(manifest.includes, ())

    def test_comment_only_lines(self):
        manifest = parse("# a comment\n   # indented comment\n\n")
        self.assertEqual(manifest.components, ())

    def test_inline_comment(self):
        manifest = parse("requests==2.31.0  # pin for the API client\n")
        comp = manifest.components[0]
        self.assertEqual(comp.raw, "requests==2.31.0")
        self.assertEqual(comp.version, "2.31.0")

    def test_crlf_lines(self):
        manifest = parse("requests==2.31.0\r\nflask==3.0.3\r\n")
        self.assertEqual([c.name for c in manifest.components], ["requests", "flask"])


class InvalidRequirementTests(unittest.TestCase):
    def assert_error(self, text, needle="line 1"):
        with self.assertRaises(DependencyError) as ctx:
            parse(text)
        self.assertIn(needle, str(ctx.exception))

    def test_garbage_line(self):
        self.assert_error("!!!bad line\n")

    def test_bad_specifier_operator(self):
        self.assert_error("requests^^1.0\n")

    def test_empty_pinned_version(self):
        self.assert_error("requests==\n")

    def test_word_with_space_is_invalid(self):
        self.assert_error("requests two words\n")

    def test_error_reports_line_number(self):
        self.assert_error("requests==2.31.0\nbroken line here\n", "line 2")


if __name__ == "__main__":
    unittest.main()
