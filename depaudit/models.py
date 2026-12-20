"""Data models shared by the depaudit modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class DependencyError(Exception):
    """Raised when a dependency file cannot be read, parsed or understood."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class Component:
    """One normalized dependency entry."""

    name: str
    version: str | None
    constraint: str
    ecosystem: str
    scope: str
    line: int
    raw: str
    url: str | None = None
    license: str | None = None
    license_status: str = "n/a"


@dataclass(frozen=True)
class IncludeRef:
    """A ``-r`` or ``-c`` include line in a requirements file."""

    line: int
    text: str


@dataclass(frozen=True)
class ReplaceDirective:
    """One go.mod replace directive."""

    old: str
    old_version: str | None
    new: str
    new_version: str | None
    local: bool
    line: int


@dataclass(frozen=True)
class Manifest:
    """A parsed dependency manifest or SBOM."""

    file: str
    format: str
    components: tuple[Component, ...]
    includes: tuple[IncludeRef, ...] = ()
    replaces: tuple[ReplaceDirective, ...] = ()


@dataclass(frozen=True)
class Finding:
    """One rule hit on one component or manifest."""

    rule_id: str
    severity: str
    file: str
    line: int
    component: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "component": self.component,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class AuditResult:
    """Result of auditing one manifest or SBOM file."""

    manifest: Manifest
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
