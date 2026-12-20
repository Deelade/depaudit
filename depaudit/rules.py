"""Detection rules for dependency manifests and SBOM files."""

from __future__ import annotations

import re
from typing import Any

from .models import Component, Finding, Manifest, Rule

RULES: tuple[Rule, ...] = (
    Rule(
        "DEP-001", "Unpinned dependency", "medium",
        "A dependency uses a version range or has no version, so each install can pull different code.",
        "Pin the exact version (for example name==1.2.3) and update it on purpose.",
        ("supply-chain", "pinning"),
    ),
    Rule(
        "DEP-002", "Wildcard or latest version", "high",
        "A dependency accepts any version (*, latest, x or >=0), so an unreviewed release can enter the build.",
        "Replace the wildcard with an exact pinned version.",
        ("supply-chain", "pinning"),
    ),
    Rule(
        "DEP-003", "Missing version", "medium",
        "A dependency has no version value.",
        "Add the exact version you build and test against.",
        ("supply-chain",),
    ),
    Rule(
        "DEP-004", "Git or URL dependency", "medium",
        "A dependency is fetched from a git repository or URL instead of a versioned registry package. The code can change without a version bump.",
        "Pin an immutable commit or release archive with a hash, or use a registry package.",
        ("supply-chain",),
    ),
    Rule(
        "DEP-005", "Insecure HTTP dependency URL", "high",
        "A dependency is downloaded over plain HTTP, so an attacker on the network can replace it.",
        "Use HTTPS with a pinned hash, or an internal HTTPS mirror.",
        ("supply-chain", "transport"),
    ),
    Rule(
        "DEP-006", "Editable or local path requirement", "low",
        "A requirements entry points to a local path or editable install. The build depends on files that are not versioned with the manifest.",
        "Build and publish a versioned package, or pin a git commit.",
        ("reproducibility",),
    ),
    Rule(
        "DEP-007", "Local path in package manifest", "medium",
        "A package manifest points to a local path (file:, link: or a local go.mod replace). Builds on other machines will fail or use different code.",
        "Publish the package or reference a pinned remote version.",
        ("reproducibility",),
    ),
    Rule(
        "DEP-008", "Duplicate dependency entry", "medium",
        "The same dependency appears more than once, so different parts of the build can resolve different versions.",
        "Keep one entry with one exact version.",
        ("hygiene",),
    ),
    Rule(
        "DEP-009", "Copyleft license in dependency", "medium",
        "An SBOM component uses a copyleft license (GPL, AGPL, LGPL, EUPL or SSPL). Copyleft terms can affect how you distribute your product.",
        "Review the license with your team, replace the component or isolate it.",
        ("license", "compliance"),
    ),
    Rule(
        "DEP-010", "Missing or unknown license", "low",
        "An SBOM component has no license or only an unknown placeholder, so its terms cannot be checked.",
        "Ask the maintainer or look up the license, then record it in the SBOM.",
        ("license", "compliance"),
    ),
    Rule(
        "DEP-011", "Deprecated or risky package", "medium",
        "The package name is on a small built-in list of deprecated or known-risky packages.",
        "Replace the package with a maintained alternative.",
        ("supply-chain",),
    ),
    Rule(
        "DEP-012", "SBOM has no components", "low",
        "The CycloneDX document lists no components, so it gives no inventory to review.",
        "Generate the SBOM from the build artifact or lockfile.",
        ("sbom", "hygiene"),
    ),
    Rule(
        "DEP-013", "Large dependency count", "low",
        "The manifest lists more than 50 dependencies, which widens the attack surface and review load.",
        "Remove unused packages and review new ones before adding them.",
        ("hygiene",),
    ),
    Rule(
        "DEP-014", "Module replace directive", "medium",
        "A go.mod replace directive redirects a module to another module. The build may not use the upstream code you think it does.",
        "Remove the replace before release, or pin the fork to a reviewed commit.",
        ("supply-chain", "go"),
    ),
    Rule(
        "DEP-015", "Referenced requirements file not audited", "low",
        "A requirements file includes another file with -r or -c. This offline audit does not follow it, so its packages are not checked.",
        "Audit the referenced file too, or flatten the requirements list.",
        ("coverage",),
    ),
    Rule(
        "DEP-016", "Pre-release version pinned", "low",
        "A dependency is pinned to a pre-release (alpha, beta, rc, dev or nightly) version that may change without notice.",
        "Move to a stable release when one is available.",
        ("supply-chain", "stability"),
    ),
)
RULES_BY_ID = {rule.id: rule for rule in RULES}

COPYLEFT_RE = re.compile(
    r"\b(?:A?L?GPL|EUPL|SSPL|OSL|CPL|EPL|CDDL)\b|GENERAL PUBLIC LICENSE",
    re.I,
)
PRERELEASE_RE = re.compile(
    r"(?:^|[.\-_+])(alpha|beta|rc|pre|preview|dev|canary|nightly|snapshot|next)"
    r"(?:[.\-_]?\d+)?(?:[.\-_+]|$)",
    re.I,
)
PY_PRERELEASE_RE = re.compile(r"^\d+(?:\.\d+)*(?:a|b|rc|alpha|beta|dev|pre)\d+$", re.I)
WILDCARD_TOKEN_RE = re.compile(r"(?:^|[.\s,])[x*](?:$|[.\s,])")
LOCAL_PATH_PREFIXES = (".", "/", "~", "file:")

DEPRECATED_PACKAGES = {
    "pycrypto": "unmaintained and has known vulnerabilities; use cryptography or pycryptodome",
    "nose": "unmaintained test runner; use pytest",
    "distribute": "merged back into setuptools",
    "django-nose": "unmaintained",
    "mock": "backported into unittest.mock; use unittest.mock on Python 3",
    "node-uuid": "deprecated; use the uuid package",
    "request": "deprecated; use fetch or axios",
    "left-pad": "deprecated; String.prototype.padStart is built in",
    "tslint": "deprecated; use eslint",
    "bower": "deprecated package manager",
}


def is_prerelease(version: str | None) -> bool:
    if not version:
        return False
    value = version.strip().lower().lstrip("v=").strip()
    if not value:
        return False
    if PY_PRERELEASE_RE.match(value):
        return True
    return bool(PRERELEASE_RE.search(value))


def is_wildcard(constraint: str) -> bool:
    value = constraint.strip().lower()
    if not value:
        return False
    if value in ("*", "x", "latest", "any"):
        return True
    if value in (">=0", ">=0.0", ">=0.0.0", ">0", ">= 0"):
        return True
    return bool(WILDCARD_TOKEN_RE.search(value))


def _is_pypi_local(component: Component) -> bool:
    if component.ecosystem != "pypi" or component.url is not None:
        return False
    constraint = component.constraint.strip()
    if constraint.startswith(LOCAL_PATH_PREFIXES):
        return True
    raw = component.raw.strip().lower()
    return raw.startswith(("-e ", "--editable ")) and not constraint.startswith(
        ("git+", "hg+", "svn+", "bzr+")
    )


def _is_npm_local(component: Component) -> bool:
    return component.ecosystem == "npm" and component.constraint.lower().startswith(
        ("file:", "link:")
    )


def _make(
    rule_id: str, manifest: Manifest, line: int, component: str,
    detail: str, evidence: dict[str, Any],
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id, severity=rule.severity, file=manifest.file, line=line,
        component=component, title=rule.title, detail=detail,
        remediation=rule.remediation, evidence=evidence,
    )


def evaluate_component(component: Component, manifest: Manifest) -> list[Finding]:
    """Apply every component-level rule to one component."""
    findings: list[Finding] = []
    name = component.name
    ecosystem = component.ecosystem

    def add(rule_id: str, detail: str, evidence: dict[str, Any]) -> None:
        findings.append(
            _make(rule_id, manifest, component.line, name, detail, evidence)
        )

    # Git / URL dependencies.
    if component.url:
        add(
            "DEP-004",
            f"Dependency {name} is fetched from a git repository or URL.",
            {"name": name, "url": component.url},
        )
        if component.url.lower().startswith("http://"):
            add(
                "DEP-005",
                f"Dependency {name} is downloaded over plain HTTP.",
                {"name": name, "url": component.url},
            )

    # Local path / editable dependencies.
    if _is_pypi_local(component):
        add(
            "DEP-006",
            f"Requirement {name} points to a local path.",
            {"name": name, "path": component.constraint or component.raw},
        )
    if _is_npm_local(component):
        add(
            "DEP-007",
            f"Dependency {name} points to a local path.",
            {"name": name, "path": component.constraint},
        )

    # Version pinning rules.
    wildcard = is_wildcard(component.constraint)
    if ecosystem == "pypi" and component.url is None and not _is_pypi_local(component):
        if not component.constraint:
            add(
                "DEP-001",
                f"Dependency {name} has no version pin.",
                {"name": name, "constraint": "(none)"},
            )
        elif wildcard:
            add(
                "DEP-002",
                f"Dependency {name} accepts a wildcard version: {component.constraint}.",
                {"name": name, "constraint": component.constraint},
            )
        elif component.version is None:
            add(
                "DEP-001",
                f"Dependency {name} uses a version range instead of an exact pin.",
                {"name": name, "constraint": component.constraint},
            )
    elif ecosystem == "npm" and component.url is None and not _is_npm_local(component):
        if component.constraint == "":
            add(
                "DEP-003",
                f"Dependency {name} has an empty version value.",
                {"name": name, "constraint": "(empty)"},
            )
        elif wildcard:
            add(
                "DEP-002",
                f"Dependency {name} accepts a wildcard or latest version: {component.constraint}.",
                {"name": name, "constraint": component.constraint},
            )
        elif component.version is None:
            add(
                "DEP-001",
                f"Dependency {name} uses a version range instead of an exact pin.",
                {"name": name, "constraint": component.constraint},
            )
    elif ecosystem in ("go", "sbom") and component.version is None:
        add(
            "DEP-003",
            f"Dependency {name} has no version.",
            {"name": name, "ecosystem": ecosystem},
        )

    # Pre-release versions.
    if component.version and is_prerelease(component.version):
        add(
            "DEP-016",
            f"Dependency {name} is pinned to a pre-release version {component.version}.",
            {"name": name, "version": component.version},
        )

    # Deprecated or risky package names.
    lookup = name.strip().lower()
    if ecosystem in ("sbom", "npm", "go") and "/" in lookup:
        candidates = (lookup, lookup.rsplit("/", 1)[-1])
    elif ecosystem == "pypi":
        candidates = (re.sub(r"[-_.]+", "-", lookup),)
    else:
        candidates = (lookup,)
    for key in candidates:
        if key in DEPRECATED_PACKAGES:
            add(
                "DEP-011",
                f"Dependency {name} is deprecated or risky: {DEPRECATED_PACKAGES[key]}.",
                {"name": name, "reason": DEPRECATED_PACKAGES[key]},
            )
            break

    # SBOM license rules.
    if ecosystem == "sbom":
        if component.license_status == "missing":
            add(
                "DEP-010",
                f"Component {name} has no license in the SBOM.",
                {"name": name, "license": "missing"},
            )
        elif component.license_status == "unknown":
            add(
                "DEP-010",
                f"Component {name} has an unknown license placeholder: {component.license}.",
                {"name": name, "license": component.license},
            )
        elif component.license and COPYLEFT_RE.search(component.license):
            add(
                "DEP-009",
                f"Component {name} uses a copyleft license: {component.license}.",
                {"name": name, "license": component.license},
            )
    return findings


def evaluate_manifest(manifest: Manifest) -> list[Finding]:
    """Apply file-level rules that need the whole manifest."""
    findings: list[Finding] = []
    count = len(manifest.components)

    if manifest.format == "cyclonedx" and count == 0:
        findings.append(
            _make(
                "DEP-012", manifest, 0, "",
                "The CycloneDX SBOM lists no components.",
                {"components": 0},
            )
        )

    if count > 50:
        findings.append(
            _make(
                "DEP-013", manifest, 0, "",
                f"The manifest lists {count} dependencies, more than the threshold of 50.",
                {"components": count, "threshold": 50},
            )
        )

    for include in manifest.includes:
        findings.append(
            _make(
                "DEP-015", manifest, include.line, "",
                f"Included requirements file is not followed by this audit: {include.text}",
                {"include": include.text},
            )
        )

    for replace in manifest.replaces:
        if replace.local:
            findings.append(
                _make(
                    "DEP-007", manifest, replace.line, replace.old,
                    f"Replace directive points module {replace.old} to local path {replace.new}.",
                    {"old": replace.old, "new": replace.new, "local": True},
                )
            )
        else:
            target = replace.new + (f" {replace.new_version}" if replace.new_version else "")
            findings.append(
                _make(
                    "DEP-014", manifest, replace.line, replace.old,
                    f"Replace directive redirects {replace.old} to {target}.",
                    {
                        "old": replace.old,
                        "old_version": replace.old_version,
                        "new": replace.new,
                        "new_version": replace.new_version,
                    },
                )
            )

    # Duplicate dependencies (second and later occurrences).
    seen: dict[str, Component] = {}
    for component in manifest.components:
        if component.ecosystem == "pypi":
            key = re.sub(r"[-_.]+", "-", component.name.strip().lower())
        else:
            key = component.name.strip().lower()
        if key in seen:
            first = seen[key]
            findings.append(
                _make(
                    "DEP-008", manifest, component.line, component.name,
                    f"Dependency {component.name} appears more than once in the manifest.",
                    {
                        "name": component.name,
                        "first_line": first.line,
                        "duplicate_line": component.line,
                        "first_version": first.version,
                        "duplicate_version": component.version,
                    },
                )
            )
        else:
            seen[key] = component
    return findings
