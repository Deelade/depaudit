"""Manifest auditing engine."""

from __future__ import annotations

from .models import AuditResult, SEVERITY_RANK
from .parsers import load_manifest
from .rules import evaluate_component, evaluate_manifest


def audit_path(path: str) -> AuditResult:
    """Load one manifest or SBOM file and run every rule on it."""
    manifest = load_manifest(path)
    findings = list(evaluate_manifest(manifest))
    for component in manifest.components:
        findings.extend(evaluate_component(component, manifest))
    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id, f.component)
    )
    return AuditResult(manifest=manifest, findings=tuple(findings))
