"""CycloneDX 1.6 AI-BOM (ML-BOM) output.

Components:

* ``machine-learning-model`` for local model artifacts and for hub / torch.hub references in code
* ``data`` for dataset files and hub datasets
* ``file`` for model configuration files (``config.json``, tokenizer configs, chat templates)
* ``library`` for Python dependencies (``pkg:pypi`` purls)

Findings attached to a component are emitted in the ``vulnerabilities`` section.
"""

from __future__ import annotations

import json
import posixpath
import uuid
from datetime import UTC, datetime
from typing import Any

from .. import __version__
from ..models import Artifact, ModelRef, ScanResult, Severity
from ..rules import get_rule

SPEC_VERSION = "1.6"
_REPO = "https://github.com/rajyavardhan01/modelbom"


def _props(**values: Any) -> list[dict[str, str]]:
    return [
        {"name": f"modelbom:{k.replace('_', '-')}", "value": str(v)}
        for k, v in values.items()
        if v not in (None, "", [], {})
    ]


def _artifact_component(a: Artifact, risk: str | None) -> dict[str, Any]:
    ctype = {"model": "machine-learning-model", "data": "data", "config": "file"}.get(a.kind, "file")
    comp: dict[str, Any] = {
        "type": ctype,
        "bom-ref": a.ref,
        "name": posixpath.basename(a.path),
    }
    if a.sha256:
        comp["hashes"] = [{"alg": "SHA-256", "content": a.sha256}]
    if ctype == "data":
        comp["data"] = [{"type": "dataset", "name": posixpath.basename(a.path)}]
    general = a.details.get("general") if isinstance(a.details.get("general"), dict) else {}
    arch = general.get("general.architecture") if general else None
    if ctype == "machine-learning-model" and arch:
        comp["modelCard"] = {"modelParameters": {"modelArchitecture": str(arch)}}
    comp["properties"] = _props(
        path=a.path,
        format=a.format,
        serialization=a.serialization,
        size=a.size,
        parameters=a.details.get("parameters"),
        tensors=a.details.get("tensors"),
        risk=risk,
    )
    return comp


def _ref_component(ref: ModelRef, referenced_by: list[str], risk: str | None) -> dict[str, Any]:
    is_dataset = ref.kind == "dataset"
    comp: dict[str, Any] = {
        "type": "data" if is_dataset else "machine-learning-model",
        "bom-ref": ref.ref,
        "name": ref.name,
        "version": ref.revision if ref.pinned else "unpinned",
    }
    if ref.source == "huggingface":
        base = "https://huggingface.co/" + ("datasets/" if is_dataset else "")
        comp["externalReferences"] = [{"type": "distribution", "url": base + ref.name}]
        if not is_dataset:
            purl = "pkg:huggingface/" + ref.name.lower()
            if ref.pinned and ref.revision and ref.revision != "<dynamic>":
                purl += "@" + ref.revision.lower()
            comp["purl"] = purl
    else:
        comp["externalReferences"] = [{"type": "vcs", "url": "https://github.com/" + ref.name}]
        comp["purl"] = "pkg:github/" + ref.name.lower() + (f"@{ref.revision}" if ref.revision else "")
    if is_dataset:
        comp["data"] = [{"type": "dataset", "name": ref.name}]
    comp["properties"] = _props(
        source=ref.source,
        pinned=str(ref.pinned).lower(),
        trust_remote_code=str(ref.trust_remote_code).lower() if ref.trust_remote_code else None,
        referenced_by=", ".join(referenced_by),
        risk=risk,
    )
    return comp


def to_cyclonedx(
    result: ScanResult, *, serial: str | None = None, timestamp: str | None = None
) -> dict[str, Any]:
    risk: dict[str, Severity] = {}

    def bump(ref: str, sev: Severity) -> None:
        if sev > Severity.INFO and (ref not in risk or risk[ref] < sev):
            risk[ref] = sev

    affects: list[tuple[str, Any]] = []
    for f in result.reportable():
        target = None
        if f.details.get("artifact"):
            target = f"artifact:{f.details['artifact']}"
        elif f.details.get("ref"):
            target = str(f.details["ref"])
        elif f.details.get("package"):
            target = f"pkg-component:{f.details['package']}"
        if target:
            bump(target, f.severity)
            affects.append((target, f))

    components: list[dict[str, Any]] = []
    for a in result.artifacts:
        r = risk.get(a.ref)
        components.append(_artifact_component(a, r.label if r else None))

    refs: dict[str, ModelRef] = {}
    users: dict[str, list[str]] = {}
    for ref in result.model_refs:
        refs.setdefault(ref.ref, ref)
        users.setdefault(ref.ref, []).append(f"{ref.path}:{ref.line}" if ref.line else ref.path)
    for key, ref in refs.items():
        r = risk.get(key)
        components.append(_ref_component(ref, sorted(set(users[key])), r.label if r else None))

    libs: dict[str, dict[str, Any]] = {}
    for d in result.dependencies:
        entry = libs.setdefault(d.name, {"versions": set(), "specs": set(), "sources": set()})
        if d.version:
            entry["versions"].add(d.version)
        if d.specifier and d.kind == "declared":
            entry["specs"].add(d.specifier)
        entry["sources"].add(d.source)
    lib_refs: dict[str, str] = {}
    for name in sorted(libs):
        entry = libs[name]
        version = sorted(entry["versions"])[0] if entry["versions"] else None
        purl = f"pkg:pypi/{name}" + (f"@{version}" if version else "")
        lib_refs[name] = purl
        comp: dict[str, Any] = {"type": "library", "bom-ref": purl, "name": name, "purl": purl}
        if version:
            comp["version"] = version
        r = risk.get(f"pkg-component:{name}")
        comp["properties"] = _props(
            declared=", ".join(sorted(entry["specs"])),
            sources=", ".join(sorted(entry["sources"])),
            risk=r.label if r else None,
        )
        components.append(comp)

    def resolve(target: str) -> str | None:
        if target.startswith("pkg-component:"):
            return lib_refs.get(target.split(":", 1)[1])
        return target if any(c["bom-ref"] == target for c in components) else None

    vulnerabilities: list[dict[str, Any]] = []
    for target, f in affects:
        bom_ref = resolve(target)
        if bom_ref is None:
            continue
        rule = get_rule(f.rule_id)
        vuln: dict[str, Any] = {
            "bom-ref": f"vuln:{f.rule_id}:{f.fingerprint}",
            "id": str(f.details.get("vuln_id") or f.rule_id),
            "source": (
                {"name": "OSV", "url": f"https://osv.dev/vulnerability/{f.details['vuln_id']}"}
                if f.details.get("vuln_id")
                else {"name": "modelbom", "url": rule.help_uri}
            ),
            "ratings": [{"severity": f.severity.label, "method": "other"}],
            "description": rule.title,
            "detail": f.message,
            "recommendation": rule.remediation,
            "affects": [{"ref": bom_ref}],
        }
        cwes = [int(c.split("-", 1)[1]) for c in rule.cwe if c.startswith("CWE-")]
        if cwes:
            vuln["cwes"] = cwes
        vulnerabilities.append(vuln)

    project = "project"
    root_name = posixpath.basename(result.root.rstrip("/\\").replace("\\", "/")) or "project"
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp
            or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "modelbom",
                        "version": __version__,
                        "externalReferences": [{"type": "vcs", "url": _REPO}],
                    }
                ]
            },
            "component": {"type": "application", "bom-ref": project, "name": root_name},
        },
        "components": components,
        "dependencies": [
            {"ref": project, "dependsOn": [c["bom-ref"] for c in components]},
        ],
    }
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities
    return bom


def render_cyclonedx(result: ScanResult) -> str:
    return json.dumps(to_cyclonedx(result), indent=2) + "\n"
