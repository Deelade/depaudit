"""Shared helpers for the depaudit test suite."""

import json

from depaudit.models import AuditResult, SEVERITY_RANK
from depaudit.parsers import parse_text
from depaudit.rules import evaluate_component, evaluate_manifest


def manifest_for(text, name="requirements.txt"):
    return parse_text(name, text)


def audit_text(text, name="requirements.txt"):
    manifest = parse_text(name, text)
    findings = list(evaluate_manifest(manifest))
    for component in manifest.components:
        findings.extend(evaluate_component(component, manifest))
    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id, f.component)
    )
    return AuditResult(manifest=manifest, findings=tuple(findings))


def ids(findings):
    return [finding.rule_id for finding in findings]


def rule_ids(text, name="requirements.txt"):
    return ids(audit_text(text, name).findings)


def npm_audit(data):
    return audit_text(json.dumps(data), "package.json")


def npm_ids(data):
    return ids(npm_audit(data).findings)
