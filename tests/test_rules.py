"""Tests for every depaudit detection rule (DEP-001 to DEP-016)."""

import json
import unittest

from depaudit.rules import RULES, RULES_BY_ID, is_prerelease, is_wildcard
from support import audit_text, ids, npm_audit, npm_ids, rule_ids


def sbom(*components):
    return json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": list(components),
    })


def sbom_ids(*components):
    return rule_ids(sbom(*components), "sbom.json")


class RuleCatalogTests(unittest.TestCase):
    def test_all_rule_ids_present_in_order(self):
        self.assertEqual([rule.id for rule in RULES], [f"DEP-{i:03d}" for i in range(1, 17)])

    def test_rule_ids_are_unique(self):
        self.assertEqual(len({rule.id for rule in RULES}), len(RULES))

    def test_expected_severities(self):
        expected = {
            "DEP-001": "medium", "DEP-002": "high", "DEP-003": "medium",
            "DEP-004": "medium", "DEP-005": "high", "DEP-006": "low",
            "DEP-007": "medium", "DEP-008": "medium", "DEP-009": "medium",
            "DEP-010": "low", "DEP-011": "medium", "DEP-012": "low",
            "DEP-013": "low", "DEP-014": "medium", "DEP-015": "low",
            "DEP-016": "low",
        }
        for rule_id, severity in expected.items():
            self.assertEqual(RULES_BY_ID[rule_id].severity, severity, rule_id)

    def test_rules_have_title_description_fix_and_tags(self):
        for rule in RULES:
            self.assertTrue(rule.title, rule.id)
            self.assertTrue(rule.description, rule.id)
            self.assertTrue(rule.remediation, rule.id)
            self.assertTrue(rule.tags, rule.id)


class Dep001UnpinnedTests(unittest.TestCase):
    def test_requirements_range(self):
        self.assertEqual(rule_ids("requests>=2.31.0\n"), ["DEP-001"])

    def test_requirements_bare_name(self):
        result = audit_text("flask\n")
        self.assertEqual(ids(result.findings), ["DEP-001"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertIn("no version pin", finding.detail)
        self.assertEqual(finding.evidence["constraint"], "(none)")
        self.assertEqual(finding.line, 1)
        self.assertEqual(finding.component, "flask")

    def test_requirements_range_detail(self):
        result = audit_text("requests>=2.31.0\n")
        self.assertIn("version range", result.findings[0].detail)

    def test_npm_caret_range(self):
        self.assertEqual(npm_ids({"dependencies": {"express": "^4.18.2"}}), ["DEP-001"])

    def test_npm_tilde_range(self):
        self.assertEqual(npm_ids({"dependencies": {"express": "~4.18.2"}}), ["DEP-001"])

    def test_exact_pin_is_clean(self):
        self.assertNotIn("DEP-001", rule_ids("requests==2.31.0\n"))

    def test_npm_exact_pin_is_clean(self):
        self.assertNotIn("DEP-001", npm_ids({"dependencies": {"express": "4.18.2"}}))

    def test_wildcard_is_not_double_reported_as_unpinned(self):
        self.assertEqual(npm_ids({"dependencies": {"pkg": "*"}}), ["DEP-002"])
        self.assertEqual(rule_ids("pkg==1.2.*\n"), ["DEP-002"])


class Dep002WildcardTests(unittest.TestCase):
    def test_requirements_wildcard_pin(self):
        result = audit_text("pkg==1.2.*\n")
        self.assertEqual(ids(result.findings), ["DEP-002"])
        self.assertEqual(result.findings[0].severity, "high")

    def test_npm_wildcard_values(self):
        for value in ("*", "latest", "x", "X", "1.x", "1.2.*", ">=0"):
            with self.subTest(value=value):
                result = npm_audit({"dependencies": {"pkg": value}})
                self.assertEqual(ids(result.findings), ["DEP-002"])
                self.assertEqual(result.findings[0].severity, "high")

    def test_npm_ranges_are_not_wildcards(self):
        for value in ("^1.2.3", "~1.2.3", "4.18.2"):
            with self.subTest(value=value):
                self.assertNotIn("DEP-002", npm_ids({"dependencies": {"pkg": value}}))

    def test_is_wildcard_helper(self):
        for value in ("*", "latest", "X", "x", "1.x", "1.2.*", ">=0", ">=0.0", ">=0.0.0", ">0", "any"):
            with self.subTest(value=value):
                self.assertTrue(is_wildcard(value))
        for value in ("", "^1.2.3", "~1.2.3", "==1.2.3", ">=1.0,<2.0", "1.2.3", "2.31.0"):
            with self.subTest(value=value):
                self.assertFalse(is_wildcard(value))


class Dep003MissingVersionTests(unittest.TestCase):
    def test_npm_empty_version(self):
        result = npm_audit({"dependencies": {"webpack": ""}})
        self.assertEqual(ids(result.findings), ["DEP-003"])
        self.assertEqual(result.findings[0].severity, "medium")
        self.assertIn("empty version", result.findings[0].detail)

    def test_go_require_without_version(self):
        result = audit_text("require github.com/a/b\n", "go.mod")
        self.assertEqual(ids(result.findings), ["DEP-003"])
        self.assertIn("has no version", result.findings[0].detail)

    def test_cyclonedx_component_without_version(self):
        comp = {"name": "parser", "licenses": [{"license": {"id": "MIT"}}]}
        self.assertEqual(sbom_ids(comp), ["DEP-003"])

    def test_pypi_bare_name_is_unpinned_not_missing(self):
        self.assertEqual(rule_ids("flask\n"), ["DEP-001"])

    def test_pinned_versions_are_clean(self):
        self.assertNotIn("DEP-003", npm_ids({"dependencies": {"webpack": "5.90.0"}}))
        self.assertNotIn("DEP-003", sbom_ids({"name": "parser", "version": "1.0.0"}))
        self.assertNotIn("DEP-003", rule_ids("require github.com/a/b v1.0.0\n", "go.mod"))


class Dep004UrlDependencyTests(unittest.TestCase):
    def test_requirements_git_url(self):
        result = audit_text("git+https://github.com/acme/lib.git@v1#egg=lib\n")
        self.assertEqual(ids(result.findings), ["DEP-004"])
        self.assertEqual(result.findings[0].evidence["url"], "git+https://github.com/acme/lib.git@v1#egg=lib")

    def test_requirements_direct_reference(self):
        self.assertEqual(rule_ids("tool @ https://example.com/tool.whl\n"), ["DEP-004"])

    def test_npm_git_url(self):
        result = npm_audit({"dependencies": {"sdk": "git+https://github.com/acme/sdk.git"}})
        self.assertEqual(ids(result.findings), ["DEP-004"])

    def test_npm_github_shorthand(self):
        self.assertEqual(npm_ids({"dependencies": {"sdk": "github:acme/sdk"}}), ["DEP-004"])

    def test_http_url_is_also_url_dependency(self):
        self.assertEqual(
            ids(npm_audit({"dependencies": {"pkg": "http://example.com/pkg.tgz"}}).findings),
            ["DEP-005", "DEP-004"],
        )

    def test_npm_local_file_is_not_url_dependency(self):
        self.assertEqual(npm_ids({"dependencies": {"pkg": "file:../pkg"}}), ["DEP-007"])

    def test_pinned_dependencies_are_clean(self):
        self.assertNotIn("DEP-004", rule_ids("requests==2.31.0\n"))
        self.assertNotIn("DEP-004", npm_ids({"dependencies": {"pkg": "1.2.3"}}))


class Dep005InsecureHttpTests(unittest.TestCase):
    def test_requirements_http_url(self):
        result = audit_text("http://example.com/pkg.tar.gz\n")
        self.assertIn("DEP-005", ids(result.findings))
        finding = [f for f in result.findings if f.rule_id == "DEP-005"][0]
        self.assertEqual(finding.severity, "high")

    def test_requirements_direct_http_reference(self):
        self.assertIn("DEP-005", rule_ids("tool @ http://example.com/tool.whl\n"))

    def test_npm_http_url(self):
        result = npm_audit({"dependencies": {"pkg": "http://registry.example/pkg.tgz"}})
        self.assertIn("DEP-005", ids(result.findings))

    def test_https_url_is_not_flagged(self):
        self.assertNotIn("DEP-005", rule_ids("https://example.com/pkg.tar.gz\n"))
        self.assertNotIn("DEP-005", npm_ids({"dependencies": {"pkg": "https://registry.example/pkg.tgz"}}))

    def test_pinned_package_is_not_flagged(self):
        self.assertNotIn("DEP-005", rule_ids("requests==2.31.0\n"))


class Dep006LocalRequirementTests(unittest.TestCase):
    def test_editable_relative_path(self):
        result = audit_text("-e ./local-utils\n")
        self.assertEqual(ids(result.findings), ["DEP-006"])
        self.assertEqual(result.findings[0].severity, "low")
        self.assertEqual(result.findings[0].evidence["path"], "./local-utils")

    def test_editable_dot(self):
        self.assertEqual(rule_ids("-e .\n"), ["DEP-006"])

    def test_editable_file_url(self):
        self.assertEqual(rule_ids("--editable=file:///tmp/bar\n"), ["DEP-006"])

    def test_bare_local_path(self):
        self.assertEqual(rule_ids("./vendor/pkg\n"), ["DEP-006"])

    def test_direct_reference_to_file(self):
        self.assertEqual(rule_ids("helper @ file:///tmp/helper\n"), ["DEP-006"])

    def test_git_url_is_not_local(self):
        self.assertNotIn("DEP-006", rule_ids("-e git+https://github.com/acme/lib.git#egg=lib\n"))

    def test_npm_local_path_uses_dep007(self):
        self.assertNotIn("DEP-006", npm_ids({"dependencies": {"pkg": "file:../pkg"}}))


class Dep007LocalManifestTests(unittest.TestCase):
    def test_npm_file_path(self):
        result = npm_audit({"dependencies": {"internal-ui": "file:../internal-ui"}})
        self.assertEqual(ids(result.findings), ["DEP-007"])
        self.assertEqual(result.findings[0].severity, "medium")
        self.assertEqual(result.findings[0].evidence["path"], "file:../internal-ui")

    def test_npm_link_path(self):
        self.assertEqual(npm_ids({"dependencies": {"shared": "link:../shared"}}), ["DEP-007"])

    def test_go_local_replace(self):
        result = audit_text("replace github.com/acme/local-fork => ../local-fork\n", "go.mod")
        self.assertEqual(ids(result.findings), ["DEP-007"])
        self.assertEqual(result.findings[0].evidence["new"], "../local-fork")

    def test_go_local_replace_block(self):
        text = "replace (\n\tgithub.com/a/b => ./vendor/b\n\tgithub.com/c/d => /abs/d\n)\n"
        result = audit_text(text, "go.mod")
        self.assertEqual(ids(result.findings), ["DEP-007", "DEP-007"])
        self.assertEqual([f.line for f in result.findings], [2, 3])

    def test_go_remote_replace_uses_dep014(self):
        self.assertNotIn("DEP-007", rule_ids("replace github.com/a/b => github.com/fork/b v1.0.0\n", "go.mod"))

    def test_pypi_local_uses_dep006(self):
        self.assertNotIn("DEP-007", rule_ids("-e ./local-utils\n"))


class Dep008DuplicateTests(unittest.TestCase):
    def test_requirements_duplicate(self):
        text = "numpy==1.26.4\nnumpy==1.26.4\n"
        result = audit_text(text)
        self.assertEqual(ids(result.findings), ["DEP-008"])
        finding = result.findings[0]
        self.assertEqual(finding.line, 2)
        self.assertEqual(finding.evidence["first_line"], 1)
        self.assertEqual(finding.evidence["duplicate_line"], 2)

    def test_requirements_name_normalization(self):
        for second in ("My-Pkg==1.0", "my_pkg==1.0", "MY.PKG==1.0"):
            with self.subTest(second=second):
                result = audit_text(f"my_pkg==1.0\n{second}\n")
                self.assertEqual(ids(result.findings), ["DEP-008"])

    def test_go_duplicate_require(self):
        text = "require (\n\tgithub.com/a/b v1.0.0\n\tgithub.com/a/b v1.0.0\n)\n"
        result = audit_text(text, "go.mod")
        self.assertEqual(ids(result.findings), ["DEP-008"])
        self.assertEqual(result.findings[0].line, 3)

    def test_cyclonedx_duplicate_component(self):
        components = [
            {"name": "fastapi", "version": "0.110.0", "licenses": [{"license": {"id": "MIT"}}]},
            {"name": "fastapi", "version": "0.111.0", "licenses": [{"license": {"id": "MIT"}}]},
        ]
        result = audit_text(sbom(*components), "sbom.json")
        self.assertEqual(ids(result.findings), ["DEP-008"])
        self.assertEqual(result.findings[0].evidence["duplicate_version"], "0.111.0")

    def test_unique_dependencies_are_clean(self):
        self.assertNotIn("DEP-008", rule_ids("requests==2.31.0\nflask==3.0.3\n"))

    def test_only_second_occurrence_is_flagged(self):
        result = audit_text("a==1.0\na==1.0\na==1.0\n")
        self.assertEqual(ids(result.findings), ["DEP-008", "DEP-008"])
        self.assertEqual([f.line for f in result.findings], [2, 3])


class Dep009CopyleftTests(unittest.TestCase):
    def test_copyleft_licenses(self):
        for license_id in (
            "GPL-2.0-only", "GPL-3.0-or-later", "AGPL-3.0-only", "LGPL-2.1-only",
            "EUPL-1.2", "SSPL-1.0", "EPL-2.0", "CDDL-1.1",
        ):
            with self.subTest(license_id=license_id):
                components = [{"name": "pkg", "version": "1.0.0", "licenses": [{"license": {"id": license_id}}]}]
                result = audit_text(sbom(*components), "sbom.json")
                self.assertEqual(ids(result.findings), ["DEP-009"])
                self.assertEqual(result.findings[0].severity, "medium")

    def test_copyleft_expression(self):
        components = [{"name": "pkg", "version": "1.0.0", "licenses": [{"expression": "AGPL-3.0-or-later AND MIT"}]}]
        self.assertEqual(ids(audit_text(sbom(*components), "sbom.json").findings), ["DEP-009"])

    def test_copyleft_full_name(self):
        components = [{"name": "pkg", "version": "1.0.0", "licenses": [{"license": {"name": "GNU General Public License v3.0"}}]}]
        self.assertEqual(ids(audit_text(sbom(*components), "sbom.json").findings), ["DEP-009"])

    def test_permissive_licenses_are_clean(self):
        for license_id in ("MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "MPL-2.0"):
            with self.subTest(license_id=license_id):
                components = [{"name": "pkg", "version": "1.0.0", "licenses": [{"license": {"id": license_id}}]}]
                self.assertEqual(sbom_ids(*components), [])

    def test_proprietary_license_name_is_clean(self):
        components = [{"name": "pkg", "version": "1.0.0", "licenses": [{"license": {"name": "Acme Proprietary"}}]}]
        self.assertEqual(sbom_ids(*components), [])


class Dep010MissingLicenseTests(unittest.TestCase):
    def test_missing_license_field(self):
        result = audit_text(sbom({"name": "pkg", "version": "1.0.0"}), "sbom.json")
        self.assertEqual(ids(result.findings), ["DEP-010"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertIn("no license", finding.detail)
        self.assertEqual(finding.evidence["license"], "missing")

    def test_empty_license_list(self):
        components = [{"name": "pkg", "version": "1.0.0", "licenses": []}]
        self.assertEqual(sbom_ids(*components), ["DEP-010"])

    def test_placeholder_licenses(self):
        for token in ("NOASSERTION", "NONE", "UNKNOWN", "n/a"):
            with self.subTest(token=token):
                components = [{"name": "pkg", "version": "1.0.0", "licenses": [{"license": {"id": token}}]}]
                result = audit_text(sbom(*components), "sbom.json")
                self.assertEqual(ids(result.findings), ["DEP-010"])
                self.assertIn("unknown license placeholder", result.findings[0].detail)
                self.assertEqual(result.findings[0].evidence["license"], token)

    def test_known_licenses_are_clean(self):
        for entry in (
            {"license": {"id": "MIT"}},
            {"license": {"name": "Acme Proprietary"}},
            {"expression": "Apache-2.0 OR BSD-3-Clause"},
        ):
            with self.subTest(entry=entry):
                components = [{"name": "pkg", "version": "1.0.0", "licenses": [entry]}]
                self.assertEqual(sbom_ids(*components), [])


class Dep011DeprecatedPackageTests(unittest.TestCase):
    def test_deprecated_pypi_names(self):
        for name in ("pycrypto", "nose", "distribute", "django-nose", "mock"):
            with self.subTest(name=name):
                result = audit_text(f"{name}==1.0.0\n")
                self.assertEqual(ids(result.findings), ["DEP-011"])
                self.assertEqual(result.findings[0].severity, "medium")

    def test_deprecated_npm_names(self):
        for name in ("node-uuid", "request", "left-pad", "tslint", "bower"):
            with self.subTest(name=name):
                result = npm_audit({"dependencies": {name: "1.0.0"}})
                self.assertEqual(ids(result.findings), ["DEP-011"])

    def test_pypi_name_normalization(self):
        self.assertEqual(rule_ids("PyCrypto==2.6.1\n"), ["DEP-011"])

    def test_sbom_grouped_name_uses_last_segment(self):
        components = [{"name": "nose", "group": "acme", "version": "1.3.7", "licenses": [{"license": {"id": "MIT"}}]}]
        result = audit_text(sbom(*components), "sbom.json")
        self.assertEqual(ids(result.findings), ["DEP-011"])
        self.assertEqual(result.findings[0].evidence["name"], "acme/nose")

    def test_safe_packages_are_clean(self):
        for name in ("cryptography", "requests", "flask", "uuid", "eslint", "pytest"):
            with self.subTest(name=name):
                self.assertNotIn("DEP-011", rule_ids(f"{name}==1.0.0\n"))
                self.assertNotIn("DEP-011", npm_ids({"dependencies": {name: "1.0.0"}}))


class Dep012EmptySbomTests(unittest.TestCase):
    def test_empty_components_list(self):
        result = audit_text(sbom(), "sbom.json")
        self.assertEqual(ids(result.findings), ["DEP-012"])
        self.assertEqual(result.findings[0].severity, "low")
        self.assertEqual(result.findings[0].evidence["components"], 0)

    def test_missing_components_key(self):
        text = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"})
        result = audit_text(text, "sbom.json")
        self.assertEqual(ids(result.findings), ["DEP-012"])

    def test_sbom_with_component_is_clean(self):
        components = [{"name": "pkg", "version": "1.0.0", "licenses": [{"license": {"id": "MIT"}}]}]
        self.assertNotIn("DEP-012", sbom_ids(*components))

    def test_empty_other_manifests_are_not_sbom_rule(self):
        self.assertNotIn("DEP-012", rule_ids("", "requirements.txt"))
        self.assertNotIn("DEP-012", npm_ids({"name": "app", "version": "1.0.0"}))


class Dep013LargeDependencyCountTests(unittest.TestCase):
    def test_51_requirements_trigger(self):
        text = "".join(f"pkg{i:02d}==1.0.0\n" for i in range(51))
        result = audit_text(text)
        self.assertEqual(ids(result.findings), ["DEP-013"])
        self.assertEqual(result.findings[0].severity, "low")
        self.assertEqual(result.findings[0].evidence, {"components": 51, "threshold": 50})

    def test_50_requirements_do_not_trigger(self):
        text = "".join(f"pkg{i:02d}==1.0.0\n" for i in range(50))
        self.assertNotIn("DEP-013", rule_ids(text))

    def test_51_npm_dependencies_trigger(self):
        deps = {f"pkg{i:02d}": "1.0.0" for i in range(51)}
        result = npm_audit({"dependencies": deps})
        self.assertEqual(ids(result.findings), ["DEP-013"])

    def test_51_sbom_components_trigger(self):
        components = [
            {"name": f"pkg{i:02d}", "version": "1.0.0", "licenses": [{"license": {"id": "MIT"}}]}
            for i in range(51)
        ]
        result = audit_text(sbom(*components), "sbom.json")
        self.assertEqual(ids(result.findings), ["DEP-013"])

    def test_50_sbom_components_do_not_trigger(self):
        components = [
            {"name": f"pkg{i:02d}", "version": "1.0.0", "licenses": [{"license": {"id": "MIT"}}]}
            for i in range(50)
        ]
        self.assertNotIn("DEP-013", ids(audit_text(sbom(*components), "sbom.json").findings))


class Dep014ModuleReplaceTests(unittest.TestCase):
    def test_remote_replace(self):
        result = audit_text("replace github.com/old/logrus => github.com/acme/logrus-fork v1.9.4\n", "go.mod")
        self.assertEqual(ids(result.findings), ["DEP-014"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.evidence["old"], "github.com/old/logrus")
        self.assertEqual(finding.evidence["new"], "github.com/acme/logrus-fork")
        self.assertEqual(finding.evidence["new_version"], "v1.9.4")

    def test_remote_replace_block(self):
        text = "replace (\n\tgithub.com/a/b => github.com/fork/b v1.1.0\n\tgithub.com/c/d => github.com/fork/d v2.0.0\n)\n"
        result = audit_text(text, "go.mod")
        self.assertEqual(ids(result.findings), ["DEP-014", "DEP-014"])

    def test_local_replace_is_not_dep014(self):
        self.assertNotIn("DEP-014", rule_ids("replace github.com/a/b => ./b\n", "go.mod"))

    def test_no_replace_is_clean(self):
        self.assertNotIn("DEP-014", rule_ids("require github.com/a/b v1.0.0\n", "go.mod"))


class Dep015IncludeTests(unittest.TestCase):
    def test_short_include(self):
        result = audit_text("-r base-requirements.txt\n")
        self.assertEqual(ids(result.findings), ["DEP-015"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.evidence["include"], "-r base-requirements.txt")
        self.assertEqual(finding.line, 1)

    def test_constraint_include(self):
        self.assertEqual(rule_ids("-c constraints.txt\n"), ["DEP-015"])

    def test_equals_include(self):
        result = audit_text("--requirement=other.txt\n")
        self.assertEqual(ids(result.findings), ["DEP-015"])
        self.assertEqual(result.findings[0].evidence["include"], "--requirement=other.txt")

    def test_multiple_includes(self):
        result = audit_text("-r base.txt\nflask==3.0.3\n-c cons.txt\n")
        self.assertEqual(ids(result.findings), ["DEP-015", "DEP-015"])
        self.assertEqual([f.line for f in result.findings], [1, 3])

    def test_no_includes_is_clean(self):
        self.assertNotIn("DEP-015", rule_ids("requests==2.31.0\n"))


class Dep016PrereleaseTests(unittest.TestCase):
    def test_requirements_prerelease(self):
        result = audit_text("pytest==8.0.0rc1\n")
        self.assertEqual(ids(result.findings), ["DEP-016"])
        finding = result.findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.evidence["version"], "8.0.0rc1")

    def test_requirements_alpha_and_dev(self):
        for version in ("1.0.0a1", "1.0.0b2", "2.0.0.dev3", "1.0.0-alpha", "1.0.0-beta.2"):
            with self.subTest(version=version):
                self.assertEqual(rule_ids(f"pkg=={version}\n"), ["DEP-016"])

    def test_npm_prerelease(self):
        for version in ("1.0.0-rc.1", "2.0.0-beta.2", "0.1.0-alpha.1"):
            with self.subTest(version=version):
                self.assertEqual(npm_ids({"dependencies": {"pkg": version}}), ["DEP-016"])

    def test_go_prerelease(self):
        result = audit_text("require github.com/a/b v0.3.0-rc.1\n", "go.mod")
        self.assertEqual(ids(result.findings), ["DEP-016"])
        self.assertEqual(result.findings[0].component, "github.com/a/b")

    def test_sbom_prerelease(self):
        components = [{"name": "pkg", "version": "1.0.0-rc1", "licenses": [{"license": {"id": "MIT"}}]}]
        self.assertEqual(sbom_ids(*components), ["DEP-016"])

    def test_stable_versions_are_clean(self):
        for version in ("1.2.3", "v1.24.0", "2.0.0", "1.2.10", "10.0.0", "0.1.0"):
            with self.subTest(version=version):
                self.assertNotIn("DEP-016", rule_ids(f"pkg=={version}\n"))
                self.assertNotIn("DEP-016", npm_ids({"dependencies": {"pkg": version}}))

    def test_is_prerelease_helper(self):
        for version in ("8.0.0rc1", "1.0.0a1", "1.0.0b2", "2.0.0.dev3", "1.0.0-alpha", "1.2.3-beta.1", "v0.3.0-rc.1"):
            with self.subTest(version=version):
                self.assertTrue(is_prerelease(version))
        for version in ("", None, "1.2.3", "v1.24.0", "2.0.0", "1.2.10", "10.0.0", "0.1.0"):
            with self.subTest(version=version):
                self.assertFalse(is_prerelease(version))


class FindingOrderTests(unittest.TestCase):
    def test_findings_sorted_by_severity(self):
        text = "pycrypto==2.6.1\nrequests>=2.31.0\n-e ./local-utils\nhttp://example.com/pkg.tar.gz\n"
        result = audit_text(text)
        severities = [f.severity for f in result.findings]
        self.assertEqual(severities[0], "high")
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        ranks = [order[s] for s in severities]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_finding_fields_are_populated(self):
        result = audit_text("requests>=2.31.0\n")
        finding = result.findings[0]
        self.assertEqual(finding.file, "requirements.txt")
        self.assertEqual(finding.line, 1)
        self.assertEqual(finding.component, "requests")
        self.assertTrue(finding.title)
        self.assertTrue(finding.detail)
        self.assertTrue(finding.remediation)
        self.assertIsInstance(finding.evidence, dict)

    def test_summary_counts_match_findings(self):
        result = audit_text("requests>=2.31.0\nhttp://example.com/pkg.tar.gz\n")
        summary = result.summary()
        self.assertEqual(summary["total"], len(result.findings))
        self.assertEqual(summary["total"], summary["critical"] + summary["high"] + summary["medium"] + summary["low"])


if __name__ == "__main__":
    unittest.main()
