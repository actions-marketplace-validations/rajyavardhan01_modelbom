"""Model, dataset and model-configuration artifact inspection.

Every format is inspected statically: headers are parsed with ``struct``/``json``, archives are
read with ``zipfile`` and pickle payloads go through :mod:`modelbom.pickle_scan`. No artifact is
ever loaded with the library that would normally consume it.
"""

from __future__ import annotations

import ast
import bz2
import hashlib
import json
import lzma
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from .models import Artifact, Finding, Severity
from .pickle_scan import PickleReport, analyze_pickle, looks_like_pickle

DEFAULT_MAX_BYTES = 64 * 1024 * 1024

PICKLE_EXTS = frozenset({".pkl", ".pickle", ".dill"})
TORCH_EXTS = frozenset({".pt", ".pth", ".bin", ".ckpt"})
OTHER_MODEL_EXTS = {".onnx": "onnx", ".pb": "tensorflow-pb", ".tflite": "tflite", ".mlmodel": "coreml"}
DATA_EXTS = {
    ".parquet": "parquet",
    ".arrow": "arrow",
    ".feather": "feather",
    ".csv": "csv",
    ".tsv": "tsv",
    ".jsonl": "jsonl",
    ".ndjson": "jsonl",
    ".tfrecord": "tfrecord",
}
MODEL_EXTS = frozenset(
    PICKLE_EXTS
    | TORCH_EXTS
    | set(OTHER_MODEL_EXTS)
    | {".joblib", ".npy", ".npz", ".keras", ".h5", ".hdf5", ".safetensors", ".gguf"}
)
ARTIFACT_EXTS = frozenset(MODEL_EXTS | set(DATA_EXTS))
CONFIG_NAMES = frozenset({"config.json", "tokenizer_config.json", "chat_template.jinja"})

_HDF5_SIG = b"\x89HDF\r\n\x1a\n"
_ZIP_SIG = b"PK\x03\x04"
_NPY_MAGIC = b"\x93NUMPY"
_LAMBDA_RE = re.compile(rb'"class_name"\s*:\s*"(?:Lambda|__lambda__)"')
_TEMPLATE_RISK = re.compile(
    r"__[A-Za-z]+__|\|\s*attr\s*\(|\\x5f|\\u005f|\bpopen\b|\bsubprocess\b|\bos\.system\b"
)


@dataclass
class ArtifactOptions:
    hash_files: bool = True
    max_bytes: int = DEFAULT_MAX_BYTES


@dataclass
class _Inspection:
    format: str
    kind: str
    serialization: str
    details: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)


def is_candidate(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return Path(name).suffix.lower() in ARTIFACT_EXTS or name in CONFIG_NAMES


# --- small helpers ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_capped(fh: BinaryIO, cap: int) -> tuple[bytes, bool]:
    data = fh.read(cap + 1)
    return data[:cap], len(data) > cap


def _compression(head: bytes) -> str | None:
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:3] == b"BZh":
        return "bz2"
    if head[:6] == b"\xfd7zXZ\x00" or head[:3] == b"]\x00\x00":
        return "xz"
    if head[:4] == b"\x04\x22\x4d\x18":
        return "lz4"
    if len(head) >= 2 and head[0] == 0x78 and (head[0] * 256 + head[1]) % 31 == 0:
        return "zlib"
    return None


def _decompress(data: bytes, kind: str, cap: int) -> tuple[bytes, bool]:
    if kind in ("zlib", "gzip"):
        wbits = zlib.MAX_WBITS if kind == "zlib" else 16 + zlib.MAX_WBITS
        dz = zlib.decompressobj(wbits)
        out = dz.decompress(data, cap)
        return out, bool(dz.unconsumed_tail)
    if kind == "bz2":
        db = bz2.BZ2Decompressor()
        out = db.decompress(data, max_length=cap)
        return out, not db.eof and not db.needs_input
    if kind == "xz":
        dl = lzma.LZMADecompressor()
        out = dl.decompress(data, max_length=cap)
        return out, not dl.eof and not dl.needs_input
    raise ValueError(f"unsupported compression: {kind}")


def _finding(rule: str, sev: Severity, rel: str, msg: str, **details: Any) -> Finding:
    return Finding(rule, sev, rel, msg, details={k: v for k, v in details.items() if v is not None})


def pickle_findings(report: PickleReport, rel: str, member: str | None = None) -> list[Finding]:
    """Translate a :class:`PickleReport` into findings for one artifact (or archive member)."""
    where = f" in {member}" if member else ""
    out: list[Finding] = []
    if report.dangerous:
        names = sorted({i.qualname for i in report.dangerous})
        out.append(
            _finding(
                "MB201",
                Severity.CRITICAL,
                rel,
                f"pickle{where} imports dangerous callables: {', '.join(names)}",
                member=member,
                imports=names,
            )
        )
    if report.unknown:
        names = sorted({i.qualname for i in report.unknown})
        out.append(
            _finding(
                "MB202",
                Severity.MEDIUM,
                rel,
                f"pickle{where} imports non-allowlisted callables: {', '.join(names)}",
                member=member,
                imports=names,
            )
        )
    if report.pickles == 0 and report.error:
        out.append(
            _finding(
                "MB205",
                Severity.LOW,
                rel,
                f"could not parse pickle{where}: {report.error}",
                member=member,
            )
        )
    elif report.truncated:
        out.append(
            _finding(
                "MB205",
                Severity.LOW,
                rel,
                f"pickle{where} larger than the analysis limit; analyzed the first "
                f"{report.bytes_analyzed} bytes",
                member=member,
            )
        )
    return out


def _with_pickle_format_note(insp: _Inspection, rel: str) -> _Inspection:
    """Add MB203 when a pickle-based artifact has no stronger pickle finding."""
    strong = {"MB201", "MB202"}
    if not any(f.rule_id in strong for f in insp.findings) and insp.details.get("pickles", 0):
        insp.findings.append(
            _finding(
                "MB203",
                Severity.LOW,
                rel,
                f"{insp.format} artifact uses pickle serialization; prefer safetensors",
            )
        )
    return insp


def _merge_pickle_details(target: dict[str, Any], report: PickleReport) -> None:
    det = report.to_details()
    target["pickles"] = int(target.get("pickles", 0)) + int(det["pickles"])  # type: ignore[arg-type]
    for key in ("imports", "dangerous_imports", "unknown_imports"):
        merged = set(target.get(key, [])) | set(det[key])  # type: ignore[arg-type]
        target[key] = sorted(merged)
    if det["protocol"] is not None and "protocol" not in target:
        target["protocol"] = det["protocol"]


# --- format handlers -------------------------------------------------------------------------


def _inspect_pickle_bytes(
    data: bytes, truncated: bool, rel: str, fmt: str, opts: ArtifactOptions
) -> _Inspection:
    insp = _Inspection(fmt, "model", "pickle")
    comp = None if looks_like_pickle(data[:2]) else _compression(data[:8])
    if comp == "lz4":
        insp.details["compression"] = comp
        insp.findings.append(
            _finding("MB205", Severity.LOW, rel, "lz4-compressed payload; not inspected")
        )
        return insp
    if comp is not None:
        insp.details["compression"] = comp
        try:
            data, more = _decompress(data, comp, opts.max_bytes)
        except (OSError, ValueError, EOFError, lzma.LZMAError, zlib.error) as exc:
            insp.findings.append(
                _finding("MB205", Severity.LOW, rel, f"could not decompress {comp} payload: {exc}")
            )
            return insp
        truncated = truncated or more
    report = analyze_pickle(data, truncated=truncated)
    _merge_pickle_details(insp.details, report)
    insp.findings.extend(pickle_findings(report, rel))
    return _with_pickle_format_note(insp, rel)


def _inspect_zip_pickles(path: Path, rel: str, fmt_hint: str, opts: ArtifactOptions) -> _Inspection:
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        pkl_members = [n for n in names if n.endswith(".pkl")]
        torchscript = any("/code/" in f"/{n}" for n in names) or any(
            n.endswith("constants.pkl") for n in names
        )
        fmt = "torchscript" if torchscript else fmt_hint
        insp = _Inspection(fmt, "model", "pickle", {"members": len(names)})
        budget = opts.max_bytes
        for member in pkl_members:
            if budget <= 0:
                insp.findings.append(
                    _finding("MB205", Severity.LOW, rel, "analysis limit reached; some members skipped")
                )
                break
            with zf.open(member) as fh:
                data, truncated = _read_capped(fh, budget)
            budget -= len(data)
            report = analyze_pickle(data, truncated=truncated)
            _merge_pickle_details(insp.details, report)
            insp.findings.extend(pickle_findings(report, rel, member=member))
    return _with_pickle_format_note(insp, rel)


def _npy_header(data: bytes) -> tuple[dict[str, Any], int] | None:
    if not data.startswith(_NPY_MAGIC) or len(data) < 10:
        return None
    major = data[6]
    if major == 1:
        hlen = struct.unpack("<H", data[8:10])[0]
        start = 10
    else:
        if len(data) < 12:
            return None
        hlen = struct.unpack("<I", data[8:12])[0]
        start = 12
    raw = data[start : start + hlen]
    if len(raw) < hlen:
        return None
    try:
        header = ast.literal_eval(raw.decode("utf-8" if major >= 3 else "latin-1"))
    except (ValueError, SyntaxError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict):
        return None
    return header, start + hlen


def _has_object_dtype(descr: object) -> bool:
    if isinstance(descr, str):
        return descr.lstrip("|<>=").startswith("O")
    if isinstance(descr, list | tuple):
        return any(_has_object_dtype(x) for x in descr)
    return False


def _inspect_npy_bytes(data: bytes, truncated: bool, rel: str, member: str | None) -> _Inspection:
    insp = _Inspection("numpy", "model", "safe")
    parsed = _npy_header(data)
    where = f" in {member}" if member else ""
    if parsed is None:
        insp.findings.append(_finding("MB205", Severity.LOW, rel, f"invalid .npy header{where}"))
        return insp
    header, offset = parsed
    insp.details["dtype"] = str(header.get("descr"))
    insp.details["shape"] = list(header.get("shape", ()))
    if _has_object_dtype(header.get("descr")):
        insp.serialization = "pickle"
        report = analyze_pickle(data[offset:], truncated=truncated)
        _merge_pickle_details(insp.details, report)
        insp.findings.extend(pickle_findings(report, rel, member=member))
        _with_pickle_format_note(insp, rel)
    return insp


def _inspect_npz(path: Path, rel: str, opts: ArtifactOptions) -> _Inspection:
    insp = _Inspection("numpy-npz", "model", "safe")
    with zipfile.ZipFile(path) as zf:
        members = [n for n in zf.namelist() if n.endswith(".npy")]
        insp.details["arrays"] = len(members)
        for member in members:
            with zf.open(member) as fh:
                data, truncated = _read_capped(fh, opts.max_bytes)
            sub = _inspect_npy_bytes(data, truncated, rel, member)
            if sub.serialization == "pickle":
                insp.serialization = "pickle"
                insp.details["pickles"] = int(insp.details.get("pickles", 0)) + int(
                    sub.details.get("pickles", 0)
                )
                for key in ("imports", "dangerous_imports", "unknown_imports"):
                    merged = set(insp.details.get(key, [])) | set(sub.details.get(key, []))
                    insp.details[key] = sorted(merged)
            insp.findings.extend(f for f in sub.findings if f.rule_id != "MB203")
    if insp.serialization == "pickle":
        _with_pickle_format_note(insp, rel)
    return insp


def _walk_layers(obj: object, out: list[str]) -> None:
    if isinstance(obj, dict):
        cls = obj.get("class_name")
        if cls in ("Lambda", "__lambda__"):
            name = obj.get("config", {}).get("name") if isinstance(obj.get("config"), dict) else None
            out.append(str(name or cls))
        for v in obj.values():
            _walk_layers(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _walk_layers(v, out)


def _inspect_keras_zip(path: Path, rel: str, opts: ArtifactOptions) -> _Inspection:
    insp = _Inspection("keras", "model", "safe")
    with zipfile.ZipFile(path) as zf:
        names = set(zf.namelist())
        if "config.json" not in names:
            insp.findings.append(_finding("MB205", Severity.LOW, rel, "keras archive has no config.json"))
            return insp
        with zf.open("config.json") as fh:
            raw, truncated = _read_capped(fh, opts.max_bytes)
        if "metadata.json" in names:
            with zf.open("metadata.json") as fh:
                try:
                    meta = json.loads(fh.read(1024 * 1024))
                    insp.details["keras_version"] = meta.get("keras_version")
                except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
                    pass
    try:
        config = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        msg = "config.json truncated" if truncated else f"invalid config.json: {exc}"
        insp.findings.append(_finding("MB205", Severity.LOW, rel, msg))
        return insp
    lambdas: list[str] = []
    _walk_layers(config, lambdas)
    if lambdas:
        insp.serialization = "code"
        insp.details["lambda_layers"] = lambdas
        insp.findings.append(
            _finding(
                "MB204",
                Severity.HIGH,
                rel,
                f"Keras model contains Lambda layer(s): {', '.join(lambdas)}",
                layers=lambdas,
            )
        )
    return insp


def _is_hdf5(head: bytes) -> bool:
    return any(head[o : o + 8] == _HDF5_SIG for o in (0, 512, 1024, 2048))


def _inspect_h5(fh: BinaryIO, rel: str, opts: ArtifactOptions) -> _Inspection:
    insp = _Inspection("keras-h5", "model", "safe")
    fh.seek(0)
    data, truncated = _read_capped(fh, opts.max_bytes)
    hits = len(_LAMBDA_RE.findall(data))
    if hits:
        insp.serialization = "code"
        insp.details["lambda_layers"] = hits
        insp.findings.append(
            _finding("MB204", Severity.HIGH, rel, f"HDF5 model config contains {hits} Lambda layer(s)")
        )
    elif truncated:
        insp.findings.append(
            _finding(
                "MB205",
                Severity.LOW,
                rel,
                f"HDF5 file larger than the analysis limit; searched the first {len(data)} bytes",
            )
        )
    return insp


def _inspect_safetensors(fh: BinaryIO, size: int, rel: str) -> _Inspection:
    insp = _Inspection("safetensors", "model", "safe")
    fh.seek(0)
    raw_len = fh.read(8)
    if len(raw_len) < 8:
        insp.findings.append(_finding("MB205", Severity.LOW, rel, "file too small for safetensors"))
        return insp
    n = struct.unpack("<Q", raw_len)[0]
    if n > min(size - 8, 100 * 1024 * 1024):
        insp.findings.append(_finding("MB205", Severity.LOW, rel, "invalid safetensors header length"))
        return insp
    try:
        header = json.loads(fh.read(n))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        insp.findings.append(_finding("MB205", Severity.LOW, rel, f"invalid safetensors header: {exc}"))
        return insp
    if not isinstance(header, dict):
        insp.findings.append(_finding("MB205", Severity.LOW, rel, "safetensors header is not an object"))
        return insp
    metadata = header.pop("__metadata__", None)
    params = 0
    dtypes: set[str] = set()
    max_end = 0
    for info in header.values():
        if not isinstance(info, dict):
            continue
        dtypes.add(str(info.get("dtype")))
        count = 1
        for dim in info.get("shape", []):
            count *= int(dim)
        params += count
        offsets = info.get("data_offsets") or [0, 0]
        max_end = max(max_end, int(offsets[-1]))
    insp.details.update({"tensors": len(header), "parameters": params, "dtypes": sorted(dtypes)})
    if isinstance(metadata, dict):
        insp.details["metadata"] = {str(k): str(v) for k, v in list(metadata.items())[:32]}
    if 8 + n + max_end > size:
        insp.findings.append(
            _finding("MB205", Severity.LOW, rel, "safetensors data section is shorter than the header declares")
        )
    return insp


class _GGUFReader:
    _SCALARS = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}

    def __init__(self, fh: BinaryIO, size: int, version: int) -> None:
        self.fh = fh
        self.size = size
        self.len_fmt = "<I" if version == 1 else "<Q"

    def _read(self, n: int) -> bytes:
        data = self.fh.read(n)
        if len(data) != n:
            raise ValueError("unexpected end of GGUF header")
        return data

    def _unpack(self, fmt: str) -> Any:
        return struct.unpack(fmt, self._read(struct.calcsize(fmt)))[0]

    def string(self) -> str:
        n = self._unpack(self.len_fmt)
        if n > 64 * 1024 * 1024 or self.fh.tell() + n > self.size:
            raise ValueError("GGUF string length out of bounds")
        return self._read(n).decode("utf-8", errors="replace")

    def value(self, vtype: int, keep: bool) -> Any:
        if vtype in self._SCALARS:
            return self._unpack(self._SCALARS[vtype])
        if vtype == 8:
            return self.string() if keep else self._skip_string()
        if vtype == 9:
            etype = self._unpack("<I")
            count = self._unpack(self.len_fmt)
            if etype in self._SCALARS:
                nbytes = struct.calcsize(self._SCALARS[etype]) * count
                if self.fh.tell() + nbytes > self.size:
                    raise ValueError("GGUF array out of bounds")
                self.fh.seek(nbytes, 1)
            else:
                for _ in range(count):
                    self.value(etype, keep=False)
            return f"<array:{count}>"
        raise ValueError(f"unknown GGUF value type {vtype}")

    def _skip_string(self) -> None:
        n = self._unpack(self.len_fmt)
        if self.fh.tell() + n > self.size:
            raise ValueError("GGUF string length out of bounds")
        self.fh.seek(n, 1)
        return None


def _template_risks(text: str) -> list[str]:
    return sorted({m.group(0) for m in _TEMPLATE_RISK.finditer(text)})[:10]


def _template_finding(rel: str, text: str, where: str) -> Finding | None:
    risks = _template_risks(text)
    if not risks:
        return None
    return _finding(
        "MB207",
        Severity.HIGH,
        rel,
        f"chat template{where} references {', '.join(risks)}",
        markers=risks,
    )


def _inspect_gguf(fh: BinaryIO, size: int, rel: str) -> _Inspection:
    insp = _Inspection("gguf", "model", "safe")
    fh.seek(4)
    try:
        version = struct.unpack("<I", fh.read(4))[0]
        reader = _GGUFReader(fh, size, version)
        tensors = reader._unpack(reader.len_fmt)
        kv_count = reader._unpack(reader.len_fmt)
        insp.details.update({"version": version, "tensors": tensors, "metadata_keys": kv_count})
        general: dict[str, Any] = {}
        for _ in range(min(kv_count, 100_000)):
            key = reader.string()
            vtype = reader._unpack("<I")
            keep = key.startswith("general.") or key.startswith("tokenizer.chat_template")
            val = reader.value(vtype, keep)
            if key.startswith("general.") and isinstance(val, str | int | float | bool):
                general[key] = val
            if key.startswith("tokenizer.chat_template") and isinstance(val, str):
                f = _template_finding(rel, val, f" ({key})")
                if f:
                    insp.serialization = "code"
                    insp.findings.append(f)
        if general:
            insp.details["general"] = dict(list(general.items())[:32])
    except (ValueError, struct.error) as exc:
        insp.findings.append(_finding("MB205", Severity.LOW, rel, f"could not parse GGUF header: {exc}"))
    return insp


def _inspect_config(path: Path, rel: str, name: str) -> _Inspection | None:
    if path.stat().st_size > 16 * 1024 * 1024:
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    if name == "chat_template.jinja":
        insp = _Inspection("chat-template", "config", "code")
        f = _template_finding(rel, text, "")
        if f:
            insp.findings.append(f)
        return insp
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    if name == "tokenizer_config.json" and "chat_template" in data:
        insp = _Inspection("hf-tokenizer-config", "config", "code")
        tpl = data["chat_template"]
        templates: list[tuple[str, str]] = []
        if isinstance(tpl, str):
            templates.append(("", tpl))
        elif isinstance(tpl, list):
            for entry in tpl:
                if isinstance(entry, dict) and isinstance(entry.get("template"), str):
                    templates.append((f" ({entry.get('name', 'unnamed')})", entry["template"]))
        for where, text_t in templates:
            f = _template_finding(rel, text_t, where)
            if f:
                insp.findings.append(f)
        return insp
    if name == "config.json" and ("auto_map" in data or "architectures" in data or "model_type" in data):
        insp = _Inspection("hf-config", "config", "safe")
        insp.details["model_type"] = data.get("model_type")
        insp.details["architectures"] = data.get("architectures")
        if "auto_map" in data:
            insp.serialization = "code"
            auto_map = data["auto_map"]
            modules = sorted({str(v) for v in auto_map.values()}) if isinstance(auto_map, dict) else []
            insp.details["auto_map"] = modules
            insp.findings.append(
                _finding(
                    "MB208",
                    Severity.MEDIUM,
                    rel,
                    "config.json declares auto_map; loading requires custom code"
                    + (f" ({', '.join(modules[:5])})" if modules else ""),
                    modules=modules,
                )
            )
        return insp
    return None


# --- dispatcher ------------------------------------------------------------------------------


def _dispatch(path: Path, rel: str, ext: str, name: str, size: int, opts: ArtifactOptions) -> _Inspection | None:
    if name in CONFIG_NAMES:
        return _inspect_config(path, rel, name)
    if ext in DATA_EXTS:
        return _Inspection(DATA_EXTS[ext], "data", "safe")
    if ext in OTHER_MODEL_EXTS:
        return _Inspection(OTHER_MODEL_EXTS[ext], "model", "safe")
    with path.open("rb") as fh:
        head = fh.read(4096)
        if ext == ".safetensors":
            return _inspect_safetensors(fh, size, rel)
        if ext == ".gguf":
            if head[:4] != b"GGUF":
                return _Inspection("gguf", "model", "unknown", findings=[
                    _finding("MB205", Severity.LOW, rel, "missing GGUF magic")
                ])
            return _inspect_gguf(fh, size, rel)
        if ext in (".h5", ".hdf5") or (ext == ".keras" and _is_hdf5(head)):
            if not _is_hdf5(head):
                return _Inspection("keras-h5", "model", "unknown", findings=[
                    _finding("MB205", Severity.LOW, rel, "missing HDF5 signature")
                ])
            return _inspect_h5(fh, rel, opts)
        if ext == ".npy":
            fh.seek(0)
            data, truncated = _read_capped(fh, opts.max_bytes)
            return _inspect_npy_bytes(data, truncated, rel, None)
    if head.startswith(_ZIP_SIG):
        try:
            if ext == ".keras":
                return _inspect_keras_zip(path, rel, opts)
            if ext == ".npz":
                return _inspect_npz(path, rel, opts)
            return _inspect_zip_pickles(path, rel, "pytorch-zip", opts)
        except zipfile.BadZipFile as exc:
            return _Inspection("zip", "model", "unknown", findings=[
                _finding("MB205", Severity.LOW, rel, f"corrupt zip archive: {exc}")
            ])
    if ext in (".keras", ".npz"):
        return _Inspection(ext.lstrip("."), "model", "unknown", findings=[
            _finding("MB205", Severity.LOW, rel, "expected a zip archive")
        ])
    if ext in TORCH_EXTS and not looks_like_pickle(head[:2]) and _compression(head[:8]) is None:
        return None  # an arbitrary binary that merely shares the extension
    fmt = {".joblib": "joblib"}.get(ext, "pytorch-legacy" if ext in TORCH_EXTS else "pickle")
    with path.open("rb") as fh:
        data, truncated = _read_capped(fh, opts.max_bytes)
    return _inspect_pickle_bytes(data, truncated, rel, fmt, opts)


def inspect_artifact(path: Path, rel: str, opts: ArtifactOptions) -> tuple[Artifact | None, list[Finding]]:
    """Inspect one candidate file. Returns ``(None, [])`` when the file is not an artifact."""
    name = rel.rsplit("/", 1)[-1]
    ext = Path(name).suffix.lower()
    size = path.stat().st_size
    try:
        insp = _dispatch(path, rel, ext, name, size, opts)
    except OSError as exc:
        return None, [_finding("MB205", Severity.LOW, rel, f"could not read file: {exc}")]
    except Exception as exc:  # hostile files must never crash the scan
        insp = _Inspection(
            ext.lstrip(".") or "unknown",
            "model",
            "unknown",
            findings=[_finding("MB205", Severity.LOW, rel, f"{type(exc).__name__}: {exc}")],
        )
    if insp is None:
        return None, []
    digest = sha256_file(path) if opts.hash_files else None
    artifact = Artifact(
        path=rel,
        format=insp.format,
        kind=insp.kind,
        size=size,
        sha256=digest,
        serialization=insp.serialization,
        details=insp.details,
    )
    findings = insp.findings
    if not findings:
        findings = [
            _finding("MB206", Severity.INFO, rel, f"{insp.format} {insp.kind} inventoried")
        ]
    for f in findings:
        f.details.setdefault("artifact", rel)
    return artifact, findings
