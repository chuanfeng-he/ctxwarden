"""OASIS SARIF v2.1.0 exporter for GitHub Code Scanning Security integration."""

from __future__ import annotations

import json
from typing import Any

from ctxwarden.models import Finding, ScanReport, Severity

_SECURITY_SEVERITY_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.8",
    Severity.MEDIUM: "5.2",
    Severity.LOW: "2.5",
    Severity.INFO: "1.0",
}


def _build_rule_descriptor(finding: Finding) -> dict[str, Any]:
    tags = ["security", "ai-agents", finding.direction.value, finding.category.value]
    if finding.cwe:
        tags.append(f"external/cwe/{finding.cwe.lower()}")
    return {
        "id": finding.rule_id,
        "name": finding.title.replace(" ", ""),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.message},
        "help": {
            "text": finding.remediation or "Review ctxwarden rule documentation.",
            "markdown": f"**Remediation:** {finding.remediation or 'Review ctxwarden rule documentation.'}",
        },
        "properties": {
            "tags": tags,
            "security-severity": _SECURITY_SEVERITY_SCORE[finding.severity],
        },
    }


def render_sarif_report(report: ScanReport, version: str = "0.1.0") -> str:
    """Render ScanReport as an OASIS SARIF v2.1.0 JSON document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = _build_rule_descriptor(finding)

        artifact_uri = (
            "AGENTS.md" if finding.file_path.startswith(".git/") else finding.file_path
        )
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.severity.sarif_level,
                "message": {
                    "text": (
                        f"{finding.message}"
                        + (f" Remediation: {finding.remediation}" if finding.remediation else "")
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": artifact_uri,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": max(1, finding.line),
                                "startColumn": max(1, finding.column),
                            },
                        }
                    }
                ],
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ctxwarden",
                        "version": version,
                        "informationUri": "https://github.com/chuanfeng-he/ctxwarden",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)
