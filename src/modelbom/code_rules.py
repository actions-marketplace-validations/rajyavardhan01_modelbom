"""Source-code rules (MB1xx) for Python files and Jupyter notebooks, implemented with :mod:`ast`.

The analysis is intra-file and literal-based: calls are matched by their resolved dotted name
(``import torch as t`` makes ``t.load`` resolve to ``torch.load``), and hub repository IDs or URLs
are only recognized when written as string literals.
"""

from __future__ import annotations

import ast
import json
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .artifacts import ARTIFACT_EXTS
from .models import CodeFile, Finding, LoadSite, ModelRef, Severity

MAX_SOURCE_BYTES = 4 * 1024 * 1024

_SUPPRESS = re.compile(r"#\s*modelbom:\s*ignore(?:\[([A-Za-z0-9_,\s]+)\])?", re.IGNORECASE)
_HUB_ID = re.compile(r"^(?:[A-Za-z0-9][\w.\-]*/)?[A-Za-z0-9][\w.\-]*$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_URL = re.compile(r"^https?://", re.IGNORECASE)
_LOCAL_HINTS = ("checkpoint", "output", "model", "saved", "tmp", "cache", "local", "data")

_DATASET_BUILDERS = frozenset(
    {
        "csv",
        "json",
        "parquet",
        "text",
        "arrow",
        "pandas",
        "imagefolder",
        "audiofolder",
        "videofolder",
        "webdataset",
        "xml",
        "sql",
        "generator",
        "spark",
    }
)
_UNSAFE_DESER = frozenset(
    {
        "pickle.load",
        "pickle.loads",
        "pickle.Unpickler",
        "_pickle.load",
        "_pickle.loads",
        "cPickle.load",
        "cPickle.loads",
        "dill.load",
        "dill.loads",
        "cloudpickle.load",
        "cloudpickle.loads",
        "joblib.load",
        "sklearn.externals.joblib.load",
        "pandas.read_pickle",
        "shelve.open",
        "jsonpickle.decode",
    }
)
_TORCH_LOAD = frozenset({"torch.load", "torch.serialization.load"})
_DOWNLOADS = frozenset(
    {
        "urllib.request.urlretrieve",
        "urllib.request.urlopen",
        "urllib.urlretrieve",
        "requests.get",
        "httpx.get",
        "wget.download",
    }
)
_LC_HF_EMBEDDINGS = frozenset(
    {"HuggingFaceEmbeddings", "HuggingFaceBgeEmbeddings", "HuggingFaceInstructEmbeddings"}
)
_LOAD_TAILS = frozenset(
    {"load", "loads", "load_model", "read_pickle", "load_file", "load_local", "from_pretrained", "Unpickler"}
)


@dataclass
class CodeScan:
    """Output of scanning one file."""

    code_file: CodeFile
    findings: list[Finding] = field(default_factory=list)
    model_refs: list[ModelRef] = field(default_factory=list)


@dataclass
class _Ctx:
    rel: str
    root: Path
    file_dir: Path
    lines: list[str]
    aliases: dict[str, str]
    scan: CodeScan
    cell: int | None = None

    def location(self, node: ast.AST) -> dict[str, Any]:
        line = getattr(node, "lineno", None)
        if self.cell is None:
            return {"line": line}
        return {"line": None, "cell": self.cell, "cell_line": line}

    def snippet(self, node: ast.AST) -> str:
        start = getattr(node, "lineno", 1) - 1
        end = getattr(node, "end_lineno", start + 1)
        text = " ".join(x.strip() for x in self.lines[start:end])
        return text[:200]

    def suppressed(self, node: ast.AST, rule_id: str) -> bool:
        start = getattr(node, "lineno", 1) - 1
        end = getattr(node, "end_lineno", start + 1)
        for text in self.lines[start:end]:
            m = _SUPPRESS.search(text)
            if not m:
                continue
            if m.group(1) is None:
                return True
            ids = {x.strip().upper() for x in m.group(1).split(",")}
            if rule_id.upper() in ids:
                return True
        return False

    def add(self, rule_id: str, sev: Severity, node: ast.AST, message: str, **details: Any) -> Finding:
        loc = self.location(node)
        extra = {k: v for k, v in loc.items() if k != "line"}
        extra.update({k: v for k, v in details.items() if v is not None})
        finding = Finding(
            rule_id=rule_id,
            severity=sev,
            path=self.rel,
            message=message,
            line=loc["line"],
            snippet=self.snippet(node),
            details=extra,
            suppressed=self.suppressed(node, rule_id),
        )
        self.scan.findings.append(finding)
        return finding


# --- helpers ---------------------------------------------------------------------------------


def collect_aliases(trees: list[ast.AST]) -> tuple[dict[str, str], set[str]]:
    aliases: dict[str, str] = {}
    imports: set[str] = set()
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    imports.add(a.name.split(".", 1)[0])
                    if a.asname:
                        aliases[a.asname] = a.name
                    else:
                        top = a.name.split(".", 1)[0]
                        aliases.setdefault(top, top)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                imports.add(node.module.split(".", 1)[0])
                for a in node.names:
                    if a.name != "*":
                        aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases, imports


def dotted_name(node: ast.AST, aliases: dict[str, str]) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(aliases.get(node.id, node.id))
    elif isinstance(node, ast.Call):
        inner = dotted_name(node.func, aliases)
        if inner is None:
            return None
        parts.append(inner + "()")
    else:
        return None
    parts.reverse()
    return ".".join(parts)


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _const(node: ast.expr | None) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    return _MISSING if node is None else _DYNAMIC


class _Sentinel:
    def __init__(self, name: str) -> None:
        self.name = name

    def __repr__(self) -> str:
        return self.name


_MISSING = _Sentinel("<missing>")
_DYNAMIC = _Sentinel("<dynamic>")


def _arg(call: ast.Call, index: int, *names: str) -> ast.expr | None:
    for n in names:
        v = _kw(call, n)
        if v is not None:
            return v
    if len(call.args) > index and not isinstance(call.args[index], ast.Starred):
        return call.args[index]
    return None


def _is_true(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _tail(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _url_has_artifact_ext(url: str) -> bool:
    path = re.split(r"[?#]", url, maxsplit=1)[0].lower()
    return any(path.endswith(ext) for ext in ARTIFACT_EXTS)


def _looks_like_hub_id(ctx: _Ctx, value: str, allow_bare: bool) -> bool:
    if not _HUB_ID.match(value) or value.startswith(".") or value.count("/") > 1:
        return False
    lower = value.lower()
    if any(lower.endswith(ext) for ext in ARTIFACT_EXTS | {".json", ".txt", ".yaml", ".yml"}):
        return False
    if (ctx.file_dir / value).exists() or (ctx.root / value).exists():
        return False
    if "/" not in value:
        if not allow_bare:
            return False
        if not (re.search(r"\d", value) or "-" in value):
            return False
        if lower.startswith(_LOCAL_HINTS):
            return False
    return True


# --- rule implementations ----------------------------------------------------------------------


def _hub_target(name: str, call: ast.Call) -> tuple[ast.expr | None, str, bool] | None:
    """Return (id_node, kind, allow_bare) when ``name`` is a hub-loading call."""
    tail = _tail(name)
    if tail == "from_pretrained":
        return _arg(call, 0, "pretrained_model_name_or_path"), "model", True
    if tail in ("hf_hub_download", "snapshot_download") and (
        name == tail or name.startswith("huggingface_hub")
    ):
        kind = "dataset" if _const(_kw(call, "repo_type")) == "dataset" else "model"
        return _arg(call, 0, "repo_id"), kind, False
    if tail == "load_dataset" and (name == tail or name.startswith("datasets")):
        return _arg(call, 0, "path"), "dataset", True
    if name.startswith("transformers.") and tail == "pipeline":
        return _arg(call, 1, "model"), "model", True
    if tail in ("SentenceTransformer", "CrossEncoder") and (
        name == tail or name.startswith("sentence_transformers")
    ):
        return _arg(call, 0, "model_name_or_path", "model_name"), "model", True
    if tail in _LC_HF_EMBEDDINGS:
        return _kw(call, "model_name"), "model", True
    return None


def _revision_node(call: ast.Call, name: str) -> ast.expr | None:
    """``revision=`` or, for LangChain embeddings, ``model_kwargs={"revision": ...}``."""
    rev = _kw(call, "revision")
    if rev is not None or _tail(name) not in _LC_HF_EMBEDDINGS:
        return rev
    mk = _kw(call, "model_kwargs")
    if isinstance(mk, ast.Dict):
        for k, v in zip(mk.keys, mk.values, strict=False):
            if isinstance(k, ast.Constant) and k.value == "revision":
                return v
    elif mk is not None:
        return mk  # dynamic kwargs: cannot decide statically
    return None


def _short(name: str) -> str:
    return ".".join(name.split(".")[-2:])


def _check_hub(ctx: _Ctx, call: ast.Call, name: str) -> None:
    target = _hub_target(name, call)
    if target is None:
        return
    id_node, kind, allow_bare = target
    value = _const(id_node)
    if not isinstance(value, str):
        return
    if kind == "dataset" and value.lower() in _DATASET_BUILDERS:
        return
    if not _looks_like_hub_id(ctx, value, allow_bare):
        return
    rev_node = _revision_node(call, name)
    rev = _const(rev_node)
    revision: str | None
    if rev is _MISSING:
        revision = None
    elif rev is _DYNAMIC:
        revision = "<dynamic>"
    else:
        revision = str(rev)
    ref = ModelRef(
        source="huggingface",
        name=value,
        kind=kind,
        revision=revision,
        path=ctx.rel,
        line=getattr(call, "lineno", None),
        call=name,
        trust_remote_code=_is_true(_kw(call, "trust_remote_code")),
    )
    ctx.scan.model_refs.append(ref)
    what = "dataset" if kind == "dataset" else "model"
    if revision is None:
        ctx.add(
            "MB102",
            Severity.MEDIUM,
            call,
            f"{what} '{value}' loaded via {_tail(name)}() without revision=",
            ref=ref.ref,
            kind=kind,
            hub_id=value,
        )
    elif revision in ("main", "master"):
        ctx.add(
            "MB102",
            Severity.MEDIUM,
            call,
            f"{what} '{value}' pinned to branch '{revision}', which moves",
            ref=ref.ref,
            kind=kind,
            hub_id=value,
        )
    elif revision != "<dynamic>" and not _COMMIT.match(revision):
        ctx.add(
            "MB102",
            Severity.LOW,
            call,
            f"{what} '{value}' pinned to '{revision}', a mutable ref; prefer a commit SHA",
            ref=ref.ref,
            kind=kind,
            hub_id=value,
        )


def _check_torch(ctx: _Ctx, call: ast.Call, name: str) -> None:
    if name in _TORCH_LOAD:
        wo = _kw(call, "weights_only")
        if _is_true(wo):
            return
        if wo is not None and not _is_false(wo):
            return  # dynamic value: cannot decide statically
        msg = (
            "torch.load(..., weights_only=False) unpickles arbitrary objects"
            if _is_false(wo)
            else "torch.load() without weights_only=True (the safe default only applies to torch>=2.6)"
        )
        ctx.add("MB103", Severity.HIGH, call, msg)
        return
    if name == "torch.hub.load":
        if _const(_kw(call, "source")) == "local":
            return
        repo = _const(_arg(call, 0, "repo_or_dir"))
        if not isinstance(repo, str):
            return
        repo_name, _, ref = repo.partition(":")
        ctx.scan.model_refs.append(
            ModelRef(
                source="torch-hub",
                name=repo_name,
                kind="model",
                revision=ref or None,
                path=ctx.rel,
                line=getattr(call, "lineno", None),
                call=name,
            )
        )
        hub_ref = f"hub:{repo_name}@{ref or 'unpinned'}"
        if not ref:
            ctx.add(
                "MB108",
                Severity.HIGH,
                call,
                f"torch.hub.load('{repo}') runs hubconf.py from the repository's default branch",
                ref=hub_ref,
                hub_id=repo_name,
            )
        elif not _COMMIT.match(ref):
            ctx.add(
                "MB108",
                Severity.MEDIUM,
                call,
                f"torch.hub.load('{repo}') runs repository code pinned to mutable ref '{ref}'",
                ref=hub_ref,
                hub_id=repo_name,
            )
        return
    if name == "torch.hub.download_url_to_file":
        hp = _arg(call, 2, "hash_prefix")
        if hp is None or (isinstance(hp, ast.Constant) and hp.value is None):
            url = _const(_arg(call, 0, "url"))
            shown = url if isinstance(url, str) else "a URL"
            ctx.add("MB107", Severity.MEDIUM, call, f"downloads {shown} without hash_prefix=")
        return
    if name == "torch.hub.load_state_dict_from_url" and not _is_true(_kw(call, "check_hash")):
        url = _const(_arg(call, 0, "url"))
        shown = url if isinstance(url, str) else "a URL"
        ctx.add("MB107", Severity.MEDIUM, call, f"downloads {shown} without check_hash=True")


def _check_deser(ctx: _Ctx, call: ast.Call, name: str) -> None:
    if name in _UNSAFE_DESER:
        ctx.add("MB104", Severity.HIGH, call, f"{name}() deserializes code-carrying data")
    elif name == "numpy.load" and _is_true(_kw(call, "allow_pickle")):
        ctx.add("MB104", Severity.HIGH, call, "numpy.load(..., allow_pickle=True) can unpickle objects")
    elif "keras" in name and _tail(name) == "load_model" and _is_false(_kw(call, "safe_mode")):
        ctx.add("MB105", Severity.HIGH, call, f"{_short(name)}(..., safe_mode=False) allows serialized code")
    elif "keras" in name and _tail(name) == "enable_unsafe_deserialization":
        ctx.add("MB105", Severity.HIGH, call, f"{name}() disables Keras safe mode globally")


def _check_yaml(ctx: _Ctx, call: ast.Call, name: str) -> None:
    if not name.startswith("yaml."):
        return
    tail = _tail(name)
    if tail in ("unsafe_load", "unsafe_load_all"):
        ctx.add("MB106", Severity.MEDIUM, call, f"{name}() constructs arbitrary Python objects")
    elif tail in ("full_load", "full_load_all"):
        ctx.add("MB106", Severity.LOW, call, f"{name}() is broader than needed; use yaml.safe_load")
    elif tail in ("load", "load_all"):
        loader = _arg(call, 1, "Loader")
        loader_name = dotted_name(loader, ctx.aliases) if loader is not None else None
        if loader_name and ("SafeLoader" in loader_name or "BaseLoader" in loader_name):
            return
        if loader_name and "FullLoader" in loader_name:
            ctx.add("MB106", Severity.LOW, call, f"{name}(..., Loader=FullLoader); use yaml.safe_load")
            return
        shown = loader_name or "no Loader"
        ctx.add("MB106", Severity.MEDIUM, call, f"{name}() with {shown}; use yaml.safe_load")


def _check_download(ctx: _Ctx, call: ast.Call, name: str) -> None:
    if name not in _DOWNLOADS:
        return
    url = _const(_arg(call, 0, "url"))
    if isinstance(url, str) and _URL.match(url) and _url_has_artifact_ext(url):
        ctx.add(
            "MB107",
            Severity.MEDIUM,
            call,
            f"{name}('{url}') fetches a model/data file without verifying a checksum",
            url=url,
        )


def _check_keywords(ctx: _Ctx, call: ast.Call, name: str) -> None:
    if _is_true(_kw(call, "trust_remote_code")):
        target = _hub_target(name, call)
        hub_id = _const(target[0]) if target else None
        ref = None
        if isinstance(hub_id, str):
            rev = _const(_kw(call, "revision"))
            rev_s = None if rev is _MISSING else ("<dynamic>" if rev is _DYNAMIC else str(rev))
            kind = target[1] if target else "model"
            prefix = "dataset:" if kind == "dataset" else ""
            ref = f"hf:{prefix}{hub_id}@{rev_s or 'unpinned'}"
        ctx.add(
            "MB101",
            Severity.HIGH,
            call,
            f"trust_remote_code=True in {_short(name)}() executes code shipped with the model",
            ref=ref,
            hub_id=hub_id if isinstance(hub_id, str) else None,
        )
    if _is_true(_kw(call, "allow_dangerous_deserialization")):
        ctx.add(
            "MB109",
            Severity.HIGH,
            call,
            f"allow_dangerous_deserialization=True in {_short(name)}() unpickles the stored index",
        )
    if _is_false(_kw(call, "use_safetensors")):
        ctx.add("MB110", Severity.MEDIUM, call, f"use_safetensors=False in {_short(name)}()")


def _record_load_site(ctx: _Ctx, call: ast.Call, name: str, before: int) -> None:
    tail = _tail(name)
    new_rules = [f.rule_id for f in ctx.scan.findings[before:]]
    is_load = tail in _LOAD_TAILS or name in _DOWNLOADS or bool(new_rules)
    if not is_load:
        return
    literals = [
        a.value
        for a in list(call.args) + [k.value for k in call.keywords]
        if isinstance(a, ast.Constant) and isinstance(a.value, str)
    ]
    rule_id = next((r for r in new_rules if r in ("MB103", "MB104", "MB105", "MB107", "MB109")), None)
    ctx.scan.code_file.load_sites.append(
        LoadSite(
            path=ctx.rel,
            line=getattr(call, "lineno", None),
            call=name,
            rule_id=rule_id,
            literals=literals,
        )
    )


def _scan_tree(ctx: _Ctx, tree: ast.AST) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 512:
            line = getattr(node, "lineno", None)
            ctx.scan.code_file.literals.append((node.value, line if ctx.cell is None else None))
        if not isinstance(node, ast.Call):
            continue
        name = dotted_name(node.func, ctx.aliases) or ""
        before = len(ctx.scan.findings)
        _check_keywords(ctx, node, name)
        _check_hub(ctx, node, name)
        _check_torch(ctx, node, name)
        _check_deser(ctx, node, name)
        _check_yaml(ctx, node, name)
        _check_download(ctx, node, name)
        _record_load_site(ctx, node, name, before)


# --- entry points ----------------------------------------------------------------------------


def _parse_failure(rel: str, message: str) -> CodeScan:
    scan = CodeScan(CodeFile(rel))
    scan.findings.append(Finding("MB100", Severity.INFO, rel, message))
    return scan


def _parse(source: str, filename: str = "<unknown>") -> ast.AST:
    """Parse scanned code without letting its own SyntaxWarnings reach our stderr."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(source, filename=filename)


def scan_python_source(source: str, rel: str, root: Path, file_dir: Path) -> CodeScan:
    try:
        tree = _parse(source, rel)
    except (SyntaxError, ValueError) as exc:
        return _parse_failure(rel, f"could not parse: {exc}")
    aliases, imports = collect_aliases([tree])
    scan = CodeScan(CodeFile(rel, imports=imports))
    ctx = _Ctx(rel, root, file_dir, source.splitlines(), aliases, scan)
    _scan_tree(ctx, tree)
    return scan


def scan_python_file(path: Path, rel: str, root: Path) -> CodeScan:
    if path.stat().st_size > MAX_SOURCE_BYTES:
        return _parse_failure(rel, f"skipped: larger than {MAX_SOURCE_BYTES} bytes")
    source = path.read_text(encoding="utf-8", errors="replace")
    return scan_python_source(source, rel, root, path.parent)


def _clean_cell(source: str) -> str:
    """Neutralise IPython magics and shell escapes so the cell parses as Python.

    Each such line becomes ``pass`` at the same indentation, which keeps line numbers and
    keeps indented blocks non-empty.
    """
    lines = source.splitlines()
    if lines and lines[0].lstrip().startswith("%%"):
        return ""
    out = []
    continuing = False  # inside a magic/shell line continued with a trailing backslash
    indent = ""
    for ln in lines:
        stripped = ln.lstrip()
        if continuing:
            out.append("")
        elif stripped.startswith(("%", "!")) or (stripped.endswith("?") and " " not in stripped):
            indent = ln[: len(ln) - len(stripped)]
            out.append(indent + "pass")
        else:
            out.append(ln)
            continue
        continuing = ln.rstrip().endswith("\\")
    return "\n".join(out)


def scan_notebook_file(path: Path, rel: str, root: Path) -> CodeScan:
    if path.stat().st_size > MAX_SOURCE_BYTES * 4:
        return _parse_failure(rel, "skipped: notebook too large")
    try:
        nb = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        return _parse_failure(rel, f"invalid notebook JSON: {exc}")
    cells = nb.get("cells", []) if isinstance(nb, dict) else []
    parsed: list[tuple[int, str, ast.AST]] = []
    errors: list[str] = []
    for index, cell in enumerate(cells, start=1):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        src = cell.get("source", "")
        src = "".join(src) if isinstance(src, list) else str(src)
        src = _clean_cell(src)
        try:
            parsed.append((index, src, _parse(src, rel)))
        except (SyntaxError, ValueError) as exc:
            errors.append(f"cell {index}: {exc.__class__.__name__}")
    aliases, imports = collect_aliases([t for _, _, t in parsed])
    scan = CodeScan(CodeFile(rel, imports=imports))
    for index, src, tree in parsed:
        ctx = _Ctx(rel, root, path.parent, src.splitlines(), aliases, scan, cell=index)
        _scan_tree(ctx, tree)
    if errors:
        scan.findings.append(
            Finding("MB100", Severity.INFO, rel, "could not parse " + ", ".join(errors[:5]))
        )
    return scan
