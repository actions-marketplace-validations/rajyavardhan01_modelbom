"""Machine-readable JSON report (``schema_version`` 1)."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

from .. import __version__
from ..models import Finding, ScanResult
from ..rules import get_rule

SCHEMA_VERSION = 1


def finding_to_dict(f: Finding) -> dict[str, Any]:
    rule = get_rule(f.rule_id)
    return {
        "rule_id": f.rule_id,
        "title": rule.title,
        "severity": f.severity.label,
        "path": f.path,
        "line": f.line,
        "location": f.location,
        "message": f.message,
        "remediation": rule.remediation,
        "references": rule.references(),
        "fingerprint": f.fingerprint,
        "suppressed": f.suppressed,
        "details": f.details,
    }


def to_dict(result: ScanResult) -> dict[str, Any]:
    suppressed = sum(1 for f in result.findings if f.suppressed)
    max_sev = result.max_severity()
    return {
        "tool": {"name": "modelbom", "version": __version__},
        "schema_version": SCHEMA_VERSION,
        "root": result.root,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "online": result.online,
        "summary": {
            "files_scanned": result.files_scanned,
            "code_files": len(result.code_files),
            "artifacts": len(result.artifacts),
            "model_references": len(result.model_refs),
            "dependencies": len(result.dependencies),
            "findings": result.counts(),
            "suppressed": suppressed,
            "attack_paths": len(result.attack_paths),
            "max_severity": max_sev.label if max_sev is not None else None,
        },
        "findings": [finding_to_dict(f) for f in result.findings],
        "artifacts": [asdict(a) for a in result.artifacts],
        "model_references": [
            {**asdict(r), "ref": r.ref, "pinned": r.pinned} for r in result.model_refs
        ],
        "dependencies": [{**asdict(d), "purl": d.purl} for d in result.dependencies],
        "attack_paths": [
            {
                "id": p.id,
                "kind": p.kind,
                "title": p.title,
                "severity": p.severity.label,
                "precondition": p.precondition,
                "steps": [asdict(s) for s in p.steps],
                "impact": p.impact,
                "nodes": p.nodes,
            }
            for p in result.attack_paths
        ],
    }


def render_json(result: ScanResult) -> str:
    return json.dumps(to_dict(result), indent=2, sort_keys=False, default=str) + "\n"
