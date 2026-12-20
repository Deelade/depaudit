"""Report renderers: text and JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import AuditResult, SEVERITIES, Rule
from .rules import RULES

FORMATS = ("text", "json")


def _component_count(count: int) -> str:
    return f"{count} component" if count == 1 else f"{count} components"


def _finding_count(count: int) -> str:
    return f"{count} finding" if count == 1 else f"{count} findings"


def _evidence_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in evidence.items():
        if value is None:
            parts.append(f"{key}=none")
        elif isinstance(value, (str, int, float, bool)):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value)}")
    return "; ".join(parts)


def format_text(result: AuditResult) -> str:
    """Human readable report with a summary and one block per finding."""
    manifest = result.manifest
    summary = result.summary()
    lines = [
        f"depaudit {__version__}: audited {manifest.file} "
        f"({manifest.format}, {_component_count(len(manifest.components))}), "
        f"{_finding_count(summary['total'])} "
        f"(critical {summary['critical']}, high {summary['high']}, "
        f"medium {summary['medium']}, low {summary['low']})"
    ]
    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    for finding in result.findings:
        location = (
            f"{finding.file} line {finding.line}" if finding.line else finding.file
        )
        subject = f" ({finding.component})" if finding.component else ""
        lines.append("")
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} - "
            f"{location}{subject}"
        )
        lines.append(f"  {finding.detail}")
        lines.append(f"  Evidence: {_evidence_text(finding.evidence)}")
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: AuditResult) -> dict[str, Any]:
    """Build the JSON report structure."""
    manifest = result.manifest
    summary = result.summary()
    return {
        "tool": "depaudit",
        "version": __version__,
        "file": manifest.file,
        "format": manifest.format,
        "components": [
            {
                "name": component.name,
                "version": component.version,
                "constraint": component.constraint,
                "ecosystem": component.ecosystem,
                "scope": component.scope,
                "line": component.line,
                "raw": component.raw,
                "url": component.url,
                "license": component.license,
                "license_status": component.license_status,
            }
            for component in manifest.components
        ],
        "summary": {
            "total": summary["total"],
            **{severity: summary[severity] for severity in SEVERITIES},
        },
        "findings": [finding.to_dict() for finding in result.findings],
    }


def format_json(result: AuditResult) -> str:
    return json.dumps(build_report(result), indent=2) + "\n"


def render(result: AuditResult, fmt: str) -> str:
    """Render an audit result in the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every rule with its fix."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
