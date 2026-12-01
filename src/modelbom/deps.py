"""Dependency manifests and lock files: parsing, pinning analysis (MB301) and OSV lookups (MB302).

Supported inputs: ``requirements*.txt`` / ``*.in`` (with ``-r``/``-c`` includes), ``constraints.txt``,
``pyproject.toml`` (PEP 621, PEP 735 dependency groups, Poetry), ``Pipfile``, and the lock files
``uv.lock``, ``poetry.lock``, ``pdm.lock`` and ``Pipfile.lock``.
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from . import __version__
from .models import Dependency, Finding, Severity

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"

ML_PACKAGES = frozenset(
    {
        "torch",
        "torchvision",
        "torchaudio",
        "transformers",
        "tensorflow",
        "keras",
        "tf-keras",
        "jax",
        "flax",
        "safetensors",
        "huggingface-hub",
        "datasets",
        "diffusers",
        "accelerate",
        "onnx",
        "onnxruntime",
        "onnxruntime-gpu",
        "scikit-learn",
        "joblib",
        "numpy",
        "pandas",
        "sentence-transformers",
        "vllm",
        "openai",
        "anthropic",
        "tiktoken",
        "tokenizers",
        "sentencepiece",
        "peft",
        "trl",
        "bitsandbytes",
        "xgboost",
        "lightgbm",
        "catboost",
        "mlflow",
        "timm",
        "llama-cpp-python",
        "litellm",
        "chromadb",
        "faiss-cpu",
        "faiss-gpu",
        "optimum",
        "deepspeed",
        "ray",
        "gguf",
    }
)
_ML_PREFIXES = ("langchain", "llama-index", "tensorflow-", "keras-", "torch-", "onnxruntime-")
LOCK_FILES = frozenset({"uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"})

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_EXACT = re.compile(r"^===?\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)$")
_HEX_REF = re.compile(r"@[0-9a-f]{7,40}\b")
_EGG = re.compile(r"[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)")

HttpJson = Callable[[str, Any], Any]


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_ml_package(name: str) -> bool:
    n = normalize(name)
    return n in ML_PACKAGES or n.startswith(_ML_PREFIXES)


def is_manifest(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1]
    lower = name.lower()
    if name in LOCK_FILES or name in ("pyproject.toml", "Pipfile"):
        return True
    if lower in ("constraints.txt",) or re.match(r"^(.*[-_.])?requirements([-_.].*)?\.(txt|in)$", lower):
        return True
    return len(parts) > 1 and parts[-2].lower() == "requirements" and lower.endswith((".txt", ".in"))


def _spec_info(spec: str) -> tuple[str | None, bool]:
    """Return (exact_version, pinned) for a PEP 508 version specifier or direct reference."""
    spec = spec.strip()
    if spec.startswith("@"):
        url = spec[1:].strip()
        return None, bool(_HEX_REF.search(url) or "#sha256=" in url or url.endswith(".whl"))
    if spec.startswith("(") and spec.endswith(")"):
        spec = spec[1:-1].strip()
    m = _EXACT.match(spec)
    if m and "*" not in m.group(1):
        return m.group(1), True
    return None, False


def parse_requirement(text: str) -> tuple[str, str, str | None, bool] | None:
    """Parse a single PEP 508 requirement string into (name, specifier, version, pinned)."""
    text = text.split(";", 1)[0].strip()
    if not text:
        return None
    m = _REQ.match(text)
    if not m:
        return None
    name, _extras, rest = m.groups()
    rest = rest.strip()
    version, pinned = _spec_info(rest)
    return normalize(name), rest, version, pinned


def _dep(name: str, spec: str, version: str | None, pinned: bool, rel: str, line: int | None, kind: str) -> Dependency:
    return Dependency(
        name=name,
        specifier=spec,
        version=version,
        pinned=pinned,
        source=rel,
        line=line,
        ml_relevant=is_ml_package(name),
        kind=kind,
    )


def _logical_lines(text: str) -> Iterable[tuple[int, str, str]]:
    """Yield (line_number, content, comment) joining backslash continuations."""
    buf = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        if not buf:
            start = number
        content, _, comment = raw.partition(" #")
        if raw.lstrip().startswith("#"):
            content, comment = "", raw.lstrip()[1:]
        if content.rstrip().endswith("\\"):
            buf += content.rstrip()[:-1] + " "
            continue
        yield start, (buf + content).strip(), comment
        buf = ""
    if buf:
        yield start, buf.strip(), ""


def parse_requirements_text(text: str, rel: str) -> tuple[list[Dependency], list[str], dict[int, str]]:
    """Return (dependencies, include_paths, comments_by_line)."""
    deps: list[Dependency] = []
    includes: list[str] = []
    comments: dict[int, str] = {}
    for number, content, comment in _logical_lines(text):
        if comment:
            comments[number] = comment
        if not content:
            continue
        if content.startswith(("-r", "--requirement", "-c", "--constraint")):
            parts = content.replace("=", " ").split(None, 1)
            if len(parts) == 2:
                includes.append(parts[1].strip())
            continue
        if content.startswith(("-e", "--editable")):
            egg = _EGG.search(content)
            if egg:
                pinned = bool(_HEX_REF.search(content))
                deps.append(_dep(normalize(egg.group(1)), content, None, pinned, rel, number, "declared"))
            continue
        if content.startswith("-"):
            continue
        content = content.split(" --", 1)[0].strip()
        if re.match(r"^[a-z+]+://", content):
            egg = _EGG.search(content)
            if egg:
                pinned = bool(_HEX_REF.search(content))
                deps.append(_dep(normalize(egg.group(1)), content, None, pinned, rel, number, "declared"))
            continue
        parsed = parse_requirement(content)
        if parsed:
            name, spec, version, pinned = parsed
            deps.append(_dep(name, spec, version, pinned, rel, number, "declared"))
    return deps, includes, comments


def _find_line(lines: list[str], *needles: str) -> int | None:
    for i, text in enumerate(lines, start=1):
        if all(n in text for n in needles):
            return i
    return None


def _from_pep508_list(items: Iterable[Any], rel: str, lines: list[str]) -> list[Dependency]:
    out = []
    for item in items:
        if not isinstance(item, str):
            continue
        parsed = parse_requirement(item)
        if parsed:
            name, spec, version, pinned = parsed
            out.append(_dep(name, spec, version, pinned, rel, _find_line(lines, item), "declared"))
    return out


def _poetry_entry(name: str, value: Any) -> tuple[str, str | None, bool]:
    spec = value.get("version", "") if isinstance(value, dict) else str(value)
    if isinstance(value, dict) and "git" in value:
        rev = str(value.get("rev", ""))
        return f"git {value['git']}", None, bool(re.fullmatch(r"[0-9a-f]{7,40}", rev))
    spec = str(spec).strip()
    if re.fullmatch(r"[0-9][A-Za-z0-9.+!_-]*", spec):
        return spec, spec, True
    version, pinned = _spec_info(spec)
    return spec, version, pinned


def parse_pyproject(text: str, rel: str) -> list[Dependency]:
    data = tomllib.loads(text)
    lines = text.splitlines()
    deps: list[Dependency] = []
    project = data.get("project", {})
    deps += _from_pep508_list(project.get("dependencies", []), rel, lines)
    for group in project.get("optional-dependencies", {}).values():
        deps += _from_pep508_list(group, rel, lines)
    for group in data.get("dependency-groups", {}).values():
        deps += _from_pep508_list(group, rel, lines)
    poetry = data.get("tool", {}).get("poetry", {})
    sections = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    sections += [g.get("dependencies", {}) for g in poetry.get("group", {}).values() if isinstance(g, dict)]
    for section in sections:
        for name, value in section.items():
            if name.lower() == "python":
                continue
            spec, version, pinned = _poetry_entry(name, value)
            deps.append(_dep(normalize(name), spec, version, pinned, rel, _find_line(lines, name), "declared"))
    return deps


def parse_pipfile(text: str, rel: str) -> list[Dependency]:
    data = tomllib.loads(text)
    lines = text.splitlines()
    deps: list[Dependency] = []
    for section in ("packages", "dev-packages"):
        for name, value in data.get(section, {}).items():
            spec = value.get("version", "*") if isinstance(value, dict) else str(value)
            version, pinned = _spec_info(spec)
            deps.append(_dep(normalize(name), spec, version, pinned, rel, _find_line(lines, name), "declared"))
    return deps


def parse_lockfile(text: str, rel: str) -> list[Dependency]:
    name = rel.rsplit("/", 1)[-1]
    deps: list[Dependency] = []
    if name == "Pipfile.lock":
        data = json.loads(text)
        for section in ("default", "develop"):
            for pkg, info in data.get(section, {}).items():
                version, pinned = _spec_info(str(info.get("version", ""))) if isinstance(info, dict) else (None, False)
                deps.append(_dep(normalize(pkg), str(info.get("version", "")), version, pinned, rel, None, "locked"))
        return deps
    data = tomllib.loads(text)
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict) or "name" not in pkg or "version" not in pkg:
            continue
        source = pkg.get("source", {})
        if isinstance(source, dict) and ("editable" in source or "virtual" in source):
            continue
        version = str(pkg["version"])
        deps.append(_dep(normalize(str(pkg["name"])), f"=={version}", version, True, rel, None, "locked"))
    return deps


_SUPPRESS = re.compile(r"modelbom:\s*ignore(?:\[([A-Za-z0-9_,\s]+)\])?", re.IGNORECASE)


def _suppressed(comment: str | None, rule_id: str) -> bool:
    if not comment:
        return False
    m = _SUPPRESS.search(comment)
    if not m:
        return False
    return m.group(1) is None or rule_id in {x.strip().upper() for x in m.group(1).split(",")}


def collect_dependencies(root: Path, manifests: Iterable[str]) -> tuple[list[Dependency], list[Finding]]:
    """Parse all manifests (following requirement includes) and compute MB301 findings."""
    queue = list(manifests)
    seen: set[str] = set()
    deps: list[Dependency] = []
    comments: dict[tuple[str, int], str] = {}
    errors: list[Finding] = []
    while queue:
        rel = queue.pop(0)
        if rel in seen:
            continue
        seen.add(rel)
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        name = rel.rsplit("/", 1)[-1]
        try:
            if name in LOCK_FILES:
                deps += parse_lockfile(text, rel)
            elif name == "pyproject.toml":
                deps += parse_pyproject(text, rel)
                for i, line in enumerate(text.splitlines(), start=1):
                    if "#" in line:
                        comments[(rel, i)] = line.split("#", 1)[1]
            elif name == "Pipfile":
                deps += parse_pipfile(text, rel)
            else:
                found, includes, cmts = parse_requirements_text(text, rel)
                deps += found
                comments.update({(rel, n): c for n, c in cmts.items()})
                base = Path(rel).parent
                for inc in includes:
                    inc_rel = (base / inc).as_posix()
                    if (root / inc_rel).resolve().is_relative_to(root.resolve()):
                        queue.append(inc_rel)
        except (tomllib.TOMLDecodeError, json.JSONDecodeError, AttributeError, TypeError) as exc:
            errors.append(Finding("MB100", Severity.INFO, rel, f"could not parse manifest: {exc}"))
    pinned_names = {d.name for d in deps if d.pinned}
    findings: list[Finding] = list(errors)
    reported: set[tuple[str, str]] = set()
    for d in deps:
        if d.kind != "declared" or not d.ml_relevant or d.pinned or d.name in pinned_names:
            continue
        key = (d.source, d.name)
        if key in reported:
            continue
        reported.add(key)
        spec = d.specifier or "any version"
        # Version ranges in pyproject.toml are normal for libraries; only applications need
        # exact pins, which belong in a lock file. Report those as informational.
        is_pyproject = d.source.rsplit("/", 1)[-1] == "pyproject.toml"
        message = f"{d.name} declared as '{spec}' with no exact pin or lock file entry"
        if is_pyproject:
            message += " (fine for a library; applications should commit a lock file)"
        finding = Finding(
            "MB301",
            Severity.INFO if is_pyproject else Severity.LOW,
            d.source,
            message,
            line=d.line,
            snippet=f"{d.name} {d.specifier}".strip(),
            details={"package": d.name, "purl": d.purl},
        )
        finding.suppressed = _suppressed(comments.get((d.source, d.line or -1)), "MB301")
        findings.append(finding)
    return deps, findings


# --- OSV -------------------------------------------------------------------------------------


def _http_json(url: str, payload: Any = None, timeout: float = 20.0) -> Any:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method="POST" if data is not None else "GET",
        headers={"Content-Type": "application/json", "User-Agent": f"modelbom/{__version__}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


_OSV_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def _fixed_versions(vuln: dict[str, Any], package: str) -> list[str]:
    out: list[str] = []
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if normalize(str(pkg.get("name", ""))) != package:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    out.append(str(event["fixed"]))
    return sorted(set(out))


def osv_findings(deps: list[Dependency], http_json: HttpJson | None = None, max_details: int = 100) -> list[Finding]:
    """Query OSV.dev for every exactly pinned dependency and return MB302/MB303 findings."""
    call = http_json or (lambda url, payload: _http_json(url, payload))
    pinned: dict[tuple[str, str], Dependency] = {}
    for d in deps:
        if d.version and (d.name, d.version) not in pinned:
            pinned[(d.name, d.version)] = d
    if not pinned:
        return []
    keys = list(pinned)[:1000]
    queries = [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in keys]
    try:
        batch = call(OSV_BATCH_URL, {"queries": queries})
        results = batch.get("results", [])
        findings: list[Finding] = []
        details_cache: dict[str, dict[str, Any]] = {}
        for (name, version), result in zip(keys, results, strict=False):
            for vuln_ref in (result or {}).get("vulns", []) or []:
                vid = str(vuln_ref.get("id"))
                if vid not in details_cache and len(details_cache) < max_details:
                    details_cache[vid] = call(OSV_VULN_URL.format(id=vid), None) or {}
                vuln = details_cache.get(vid, {})
                sev_text = str(vuln.get("database_specific", {}).get("severity", "")).upper()
                sev = _OSV_SEVERITY.get(sev_text, Severity.HIGH)
                aliases = [a for a in vuln.get("aliases", []) if str(a).startswith("CVE-")]
                summary = str(vuln.get("summary", "")).strip()
                fixed = _fixed_versions(vuln, name)
                dep = pinned[(name, version)]
                label = vid + (f" ({', '.join(aliases)})" if aliases else "")
                msg = f"{name} {version} is affected by {label}"
                if summary:
                    msg += f": {summary}"
                if fixed:
                    msg += f" (fixed in {', '.join(fixed[:3])})"
                findings.append(
                    Finding(
                        "MB302",
                        sev,
                        dep.source,
                        msg,
                        line=dep.line,
                        snippet=f"{name}=={version} {vid}",
                        details={
                            "package": name,
                            "version": version,
                            "purl": dep.purl,
                            "vuln_id": vid,
                            "aliases": aliases,
                            "summary": summary,
                            "fixed": fixed,
                        },
                    )
                )
        return findings
    except (OSError, ValueError, AttributeError) as exc:  # URLError and timeouts are OSErrors
        return [Finding("MB303", Severity.INFO, ".", f"OSV.dev lookup failed: {exc}")]
