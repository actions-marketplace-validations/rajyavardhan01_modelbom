"""Scan orchestration: discovery -> code / artifact / dependency analysis -> attack paths."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from .artifacts import DEFAULT_MAX_BYTES, ArtifactOptions, inspect_artifact, is_candidate
from .attack_paths import derive_attack_paths
from .code_rules import scan_notebook_file, scan_python_file
from .deps import HttpJson, collect_dependencies, is_manifest, osv_findings
from .discovery import IgnoreSpec, iter_files, load_ignore
from .graph import Link, build_links
from .models import ScanResult


def scan(
    target: str | Path,
    *,
    excludes: Sequence[str] = (),
    online: bool = False,
    hash_files: bool = True,
    max_bytes: int = DEFAULT_MAX_BYTES,
    http_json: HttpJson | None = None,
) -> ScanResult:
    """Scan a directory (or a single file) and return a :class:`ScanResult`."""
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"no such file or directory: {target}")
    if target_path.is_file():
        root = target_path.parent
        ignore = IgnoreSpec()
        files: Sequence[str] = [target_path.name]
    else:
        root = target_path
        ignore = load_ignore(root, excludes)
        files = list(iter_files(root, ignore))

    result = ScanResult(root=str(target), online=online)
    opts = ArtifactOptions(hash_files=hash_files, max_bytes=max_bytes)
    manifests: list[str] = []
    for rel in files:
        result.files_scanned += 1
        path = root / rel
        lower = rel.lower()
        if lower.endswith(".py"):
            code = scan_python_file(path, rel, root)
        elif lower.endswith(".ipynb"):
            code = scan_notebook_file(path, rel, root)
        else:
            code = None
        if code is not None:
            result.code_files.append(code.code_file)
            result.findings.extend(code.findings)
            result.model_refs.extend(code.model_refs)
        if is_manifest(rel):
            manifests.append(rel)
        if is_candidate(rel):
            artifact, findings = inspect_artifact(path, rel, opts)
            if artifact is not None:
                result.artifacts.append(artifact)
            result.findings.extend(findings)

    deps, dep_findings = collect_dependencies(root, manifests)
    result.dependencies = deps
    result.findings.extend(dep_findings)
    if online:
        result.findings.extend(osv_findings(deps, http_json=http_json))

    for f in result.findings:
        if not f.suppressed and ignore.suppresses(f.rule_id, f.path):
            f.suppressed = True
    result.findings.sort(key=lambda f: (-int(f.severity), f.path, f.line or 0, f.rule_id))

    links: list[Link] = build_links(result)
    result.attack_paths = derive_attack_paths(result, links)
    return result
