"""SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers."""

from __future__ import annotations

import json
from typing import Any

from .. import __version__
from ..models import ScanResult, Severity
from ..rules import all_rules

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/rajyavardhan01/modelbom"

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _rule_descriptor(rule: Any) -> dict[str, Any]:
    refs = rule.references()
    tags = ["security", "ai-supply-chain", rule.category]
    tags += refs["owasp_llm"] + refs["owasp_agentic"] + refs["mitre_atlas"]
    tags += [c.replace("CWE-", "external/cwe/cwe-") for c in refs["cwe"]]
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {
            "text": f"{rule.description}\n\nRemediation: {rule.remediation}",
            "markdown": f"{rule.description}\n\n**Remediation:** {rule.remediation}",
        },
        "helpUri": rule.help_uri,
        "defaultConfiguration": {"level": _LEVEL[rule.severity]},
        "properties": {
            "tags": tags,
            "precision": "high" if rule.category != "dependency" else "very-high",
            "problem.severity": "error" if rule.severity >= Severity.HIGH else "warning",
            "security-severity": _SECURITY_SEVERITY[rule.severity],
        },
    }


def to_sarif(result: ScanResult) -> dict[str, Any]:
    rules = [r for r in all_rules() if r.id != "MB206"]
    index = {r.id: i for i, r in enumerate(rules)}
    results: list[dict[str, Any]] = []
    for f in result.findings:
        if f.rule_id not in index:
            continue
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
            }
        }
        if f.line:
            location["physicalLocation"]["region"] = {"startLine": f.line}
        entry: dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": _LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [location],
            "partialFingerprints": {"modelbom/v1": f.fingerprint},
            "properties": {
                "severity": f.severity.label,
                "security-severity": _SECURITY_SEVERITY[f.severity],
            },
        }
        if f.details.get("cell") is not None:
            entry["properties"]["notebookCell"] = f.details["cell"]
            entry["properties"]["notebookLine"] = f.details.get("cell_line")
        if f.suppressed:
            entry["suppressions"] = [{"kind": "inSource", "justification": "modelbom: ignore"}]
        results.append(entry)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "modelbom",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": [_rule_descriptor(r) for r in rules],
                    }
                },
                "results": results,
                "columnKind": "unicodeCodePoints",
            }
        ],
    }


def render_sarif(result: ScanResult) -> str:
    return json.dumps(to_sarif(result), indent=2) + "\n"
