# Baysöz Labs <baysozlabs@proton.me>
"""Deterministic text, JSON, and SARIF 2.1.0 renderers with Baysöz Labs attribution."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .analyzer import AnalysisResult
from .attribution import ATTRIBUTION, EMAIL, HOMEPAGE, ORG, PROJECT
from .model import Finding, Witness
from .rules import RULES, RULES_BY_ID

SEVERITY_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SECURITY_SCORE = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}


def _finding_dict(finding: Finding) -> dict[str, Any]:
    data: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "table": finding.table,
        "role": finding.role,
        "message": finding.message,
        "remediation": finding.remediation,
        "location": finding.loc.as_dict(),
        "fingerprint": finding.fingerprint,
        "attribution": ATTRIBUTION,
    }
    if finding.witness is not None:
        w = finding.witness
        data["witness"] = {
            "table": w.table,
            "command": w.command,
            "role": w.role,
            "actorTenant": w.actor_tenant,
            "victimTenant": w.victim_tenant,
            "row": w.row,
            "identityBindings": w.identity_bindings,
            "satisfiedBranch": w.satisfied_branch,
            "explanation": w.explanation,
            "location": w.loc.as_dict(),
        }
    return data


def render_json(result: AnalysisResult) -> str:
    payload = {
        "tool": PROJECT,
        "version": __version__,
        "organization": ORG,
        "attribution": ATTRIBUTION,
        "contact": EMAIL,
        "summary": {
            "sources": result.states_scanned,
            "tables": result.tables_scanned,
            "findings": len(result.findings),
            "witnesses": result.witnesses_generated,
            "suppressed": result.suppressed,
            "gateFailed": result.gate_failed,
            "failOn": result.fail_on,
        },
        "findings": [_finding_dict(f) for f in result.findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)


def render_sarif(result: AnalysisResult) -> str:
    rules = []
    for rule in RULES:
        rules.append(
            {
                "id": rule.rule_id,
                "name": rule.title.replace(" ", "").replace("(", "").replace(")", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": f"{rule.remediation} ({ATTRIBUTION})"},
                "helpUri": HOMEPAGE,
                "defaultConfiguration": {"level": SEVERITY_LEVEL.get(rule.severity, "warning")},
                "properties": {
                    "security-severity": SECURITY_SCORE.get(rule.severity, "5.0"),
                    "cwe": rule.cwe,
                    "confidence": rule.confidence,
                    "tags": ["security", "postgres", "rls", "tenant-isolation", "appsec-redteam"],
                    "attribution": ATTRIBUTION,
                },
            }
        )
    results = []
    for finding in result.findings:
        entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": SEVERITY_LEVEL.get(finding.severity, "warning"),
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.loc.file},
                        "region": {
                            "startLine": max(1, finding.loc.line),
                            "startColumn": max(1, finding.loc.column),
                        },
                    }
                }
            ],
            "fingerprints": {"baysozRlsBound/v1": finding.fingerprint},
            "properties": {
                "table": finding.table,
                "role": finding.role,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "remediation": finding.remediation,
                "attribution": ATTRIBUTION,
            },
        }
        if finding.witness is not None:
            w = finding.witness
            entry["properties"]["adversarialWitness"] = {
                "command": w.command,
                "role": w.role,
                "actorTenant": w.actor_tenant,
                "victimTenant": w.victim_tenant,
                "row": w.row,
                "identityBindings": w.identity_bindings,
                "satisfiedBranch": w.satisfied_branch,
                "explanation": w.explanation,
            }
        results.append(entry)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PROJECT,
                        "version": __version__,
                        "informationUri": HOMEPAGE,
                        "organization": ORG,
                        "contact": EMAIL,
                        "rules": rules,
                        "properties": {"attribution": ATTRIBUTION, "license": "MIT"},
                    }
                },
                "results": results,
                "properties": {
                    "attribution": ATTRIBUTION,
                    "organization": ORG,
                    "contact": EMAIL,
                    "sourcesScanned": result.states_scanned,
                    "tablesScanned": result.tables_scanned,
                    "witnessesGenerated": result.witnesses_generated,
                    "suppressed": result.suppressed,
                    "gateFailed": result.gate_failed,
                    "failOn": result.fail_on,
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, sort_keys=True, ensure_ascii=False)


def _format_witness(witness: Witness) -> list[str]:
    return [
        f"    witness: role={witness.role} actor={witness.actor_tenant} victim={witness.victim_tenant} cmd={witness.command}",
        f"    row={json.dumps(witness.row, sort_keys=True)} bindings={json.dumps(witness.identity_bindings, sort_keys=True)}",
        f"    proof: {witness.explanation} [branch={witness.satisfied_branch}]",
    ]


def render_text(result: AnalysisResult) -> str:
    lines = [
        f"{PROJECT} v{__version__} — {ATTRIBUTION}",
        f"Sources: {result.states_scanned} | Tables: {result.tables_scanned} | "
        f"Findings: {len(result.findings)} | Witnesses: {result.witnesses_generated} | "
        f"Baseline-suppressed: {result.suppressed} | Fail-on: {result.fail_on}",
        "",
    ]
    if not result.findings:
        lines.append("PASS: no tenant-isolation boundary violations detected.")
    else:
        for finding in result.findings:
            lines.append(
                f"[{finding.severity.upper()}] {finding.rule_id} {finding.table} "
                f"({finding.role}) @ {finding.loc.file}:{finding.loc.line}"
            )
            lines.append(f"  {finding.message}")
            lines.append(f"  fix: {finding.remediation}")
            lines.append(f"  fp: {finding.fingerprint}")
            if finding.witness is not None:
                lines.extend(_format_witness(finding.witness))
            lines.append("")
    verdict = "FAIL" if result.gate_failed else "PASS"
    lines.append(f"CI GATE: {verdict} — generated by {ATTRIBUTION}")
    return "\n".join(lines) + "\n"


def render_rules(fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps(
            {
                "tool": PROJECT,
                "attribution": ATTRIBUTION,
                "rules": [
                    {
                        "id": r.rule_id,
                        "title": r.title,
                        "severity": r.severity,
                        "cwe": r.cwe,
                        "confidence": r.confidence,
                        "description": r.description,
                        "remediation": r.remediation,
                    }
                    for r in RULES
                ],
            },
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
    lines = [f"{PROJECT} v{__version__} rule catalog — {ATTRIBUTION}", ""]
    for rule in RULES:
        lines.append(f"{rule.rule_id} [{rule.severity.upper()}/{rule.confidence}] {rule.title}")
        lines.append(f"  {rule.description}")
        lines.append(f"  fix: {rule.remediation}")
        lines.append("")
    return "\n".join(lines)


def validate_sarif_levels(result: AnalysisResult) -> bool:
    return all(
        finding.severity in SEVERITY_LEVEL and finding.rule_id in RULES_BY_ID
        for finding in result.findings
    )
