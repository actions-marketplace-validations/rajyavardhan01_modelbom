"""Static pickle analysis built on :func:`pickletools.genops`.

Nothing here ever unpickles data. The opcode stream is decoded and a small stack machine
tracks enough state to resolve which callables (``GLOBAL``, ``INST``, ``STACK_GLOBAL``) a pickle
would import when loaded. Those imports are then classified as dangerous, allowlisted,
framework classes (low risk) or unknown.
"""

from __future__ import annotations

import io
import pickletools
from dataclasses import dataclass, field

from .models import Severity

_MARK = object()
_ANY = object()

_STRING_OPS = frozenset(
    {
        "STRING",
        "BINSTRING",
        "SHORT_BINSTRING",
        "UNICODE",
        "BINUNICODE",
        "SHORT_BINUNICODE",
        "BINUNICODE8",
    }
)
_MEMO_PUT_OPS = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_MEMO_GET_OPS = frozenset({"GET", "BINGET", "LONG_BINGET"})
_CALL_OPS = frozenset({"REDUCE", "BUILD", "NEWOBJ", "NEWOBJ_EX", "OBJ", "INST"})

# --- classification tables -------------------------------------------------------------------

_DANGEROUS_MODULES = frozenset(
    {
        "os",
        "posix",
        "nt",
        "subprocess",
        "sys",
        "socket",
        "shutil",
        "runpy",
        "pty",
        "importlib",
        "imp",
        "ctypes",
        "marshal",
        "webbrowser",
        "requests",
        "urllib",
        "urllib2",
        "urllib3",
        "httpx",
        "http",
        "aiohttp",
        "ftplib",
        "smtplib",
        "telnetlib",
        "paramiko",
        "pickle",
        "_pickle",
        "cPickle",
        "dill",
        "cloudpickle",
        "code",
        "codeop",
        "commands",
        "popen2",
        "multiprocessing",
        "pdb",
        "bdb",
        "timeit",
        "cProfile",
        "profile",
        "trace",
        "zipimport",
        "pkgutil",
        "asyncio",
        "signal",
        "shelve",
        "pexpect",
    }
)
_DANGEROUS_MODULE_PREFIXES = ("torch.hub",)
_DANGEROUS_BUILTINS = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "open",
        "__import__",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "input",
        "breakpoint",
        "exit",
        "quit",
    }
)
_DANGEROUS_CALLABLES = frozenset(
    {
        ("operator", "attrgetter"),
        ("operator", "methodcaller"),
        ("_operator", "attrgetter"),
        ("_operator", "methodcaller"),
        ("types", "FunctionType"),
        ("types", "CodeType"),
        ("types", "LambdaType"),
        ("io", "open"),
        ("_io", "open"),
        ("io", "FileIO"),
        ("_io", "FileIO"),
        ("torch", "load"),
        ("torch.serialization", "load"),
        ("numpy", "load"),
        ("numpy.lib.npyio", "load"),
        ("joblib", "load"),
        ("joblib.numpy_pickle", "load"),
        ("pandas", "read_pickle"),
        ("pandas.io.pickle", "read_pickle"),
    }
)
_REVIEW_CALLABLES = {
    ("functools", "partial"): "can wrap arbitrary callables",
    ("_functools", "partial"): "can wrap arbitrary callables",
    ("torch.storage", "_load_from_bytes"): "performs a nested torch deserialization",
    ("builtins", "type"): "can construct new classes",
}
_SAFE_EXACT = frozenset(
    {
        ("collections", "OrderedDict"),
        ("collections", "defaultdict"),
        ("collections", "deque"),
        ("collections", "Counter"),
        ("copyreg", "_reconstructor"),
        ("copy_reg", "_reconstructor"),
        ("copyreg", "__newobj__"),
        ("copyreg", "__newobj_ex__"),
        ("numpy", "ndarray"),
        ("numpy", "dtype"),
        ("numpy.core.multiarray", "_reconstruct"),
        ("numpy._core.multiarray", "_reconstruct"),
        ("numpy.core.multiarray", "scalar"),
        ("numpy._core.multiarray", "scalar"),
        ("numpy.core.numeric", "_frombuffer"),
        ("numpy._core.numeric", "_frombuffer"),
        ("torch", "Size"),
        ("torch", "device"),
        ("torch", "dtype"),
        ("torch.serialization", "_get_layout"),
        ("decimal", "Decimal"),
        ("fractions", "Fraction"),
        ("uuid", "UUID"),
        ("pathlib", "PosixPath"),
        ("pathlib", "WindowsPath"),
        ("pathlib", "PurePosixPath"),
        ("pathlib", "PureWindowsPath"),
    }
)
_SAFE_BUILTINS = frozenset(
    {
        "set",
        "frozenset",
        "bytearray",
        "bytes",
        "slice",
        "complex",
        "range",
        "list",
        "dict",
        "tuple",
        "str",
        "int",
        "float",
        "bool",
        "object",
    }
)
_SAFE_MODULE_PREFIXES = ("datetime", "numpy.dtypes")
_LOW_EXACT = {("_codecs", "encode"): "used by NumPy pickles to encode raw bytes", ("re", "_compile"): ""}
_FRAMEWORK_ROOTS = frozenset(
    {
        "torch",
        "numpy",
        "sklearn",
        "xgboost",
        "lightgbm",
        "catboost",
        "scipy",
        "pandas",
        "joblib",
        "transformers",
        "tokenizers",
    }
)


@dataclass
class PickleImport:
    module: str
    name: str
    position: int
    severity: Severity | None  # None = allowlisted
    reason: str

    @property
    def qualname(self) -> str:
        return f"{self.module}.{self.name}" if self.name else self.module


@dataclass
class PickleReport:
    imports: list[PickleImport] = field(default_factory=list)
    pickles: int = 0
    protocol: int | None = None
    calls: int = 0
    error: str | None = None
    truncated: bool = False
    bytes_analyzed: int = 0

    @property
    def dangerous(self) -> list[PickleImport]:
        return [i for i in self.imports if i.severity == Severity.CRITICAL]

    @property
    def unknown(self) -> list[PickleImport]:
        return [i for i in self.imports if i.severity == Severity.MEDIUM]

    @property
    def low(self) -> list[PickleImport]:
        return [i for i in self.imports if i.severity == Severity.LOW]

    def to_details(self) -> dict[str, object]:
        return {
            "pickles": self.pickles,
            "protocol": self.protocol,
            "calls": self.calls,
            "imports": sorted({i.qualname for i in self.imports}),
            "dangerous_imports": sorted({i.qualname for i in self.dangerous}),
            "unknown_imports": sorted({i.qualname for i in self.unknown}),
            "bytes_analyzed": self.bytes_analyzed,
            "truncated": self.truncated,
        }


def classify(module: str, name: str) -> tuple[Severity | None, str]:
    """Return ``(severity, reason)``; severity ``None`` means allowlisted."""
    if module == "__builtin__":
        module = "builtins"
    root = module.split(".", 1)[0]
    if module == "builtins":
        if name in _DANGEROUS_BUILTINS:
            return Severity.CRITICAL, "evaluates code or accesses arbitrary attributes/files"
        if name in _SAFE_BUILTINS:
            return None, "builtin container type"
    if (module, name) in _DANGEROUS_CALLABLES:
        return Severity.CRITICAL, "loads or executes further code"
    if root in _DANGEROUS_MODULES or module.startswith(_DANGEROUS_MODULE_PREFIXES):
        return Severity.CRITICAL, f"module '{module}' can execute commands, code or network I/O"
    if (module, name) in _REVIEW_CALLABLES:
        return Severity.MEDIUM, _REVIEW_CALLABLES[(module, name)]
    if (module, name) in _SAFE_EXACT or module.startswith(_SAFE_MODULE_PREFIXES):
        return None, "allowlisted"
    if module in ("torch._utils", "torch._tensor") and name.startswith("_rebuild"):
        return None, "tensor reconstruction helper"
    if module == "torch" and name.endswith("Storage"):
        return None, "tensor storage type"
    if (module, name) in _LOW_EXACT:
        return Severity.LOW, _LOW_EXACT[(module, name)] or "allowlisted with review"
    if root in _FRAMEWORK_ROOTS:
        return Severity.LOW, "framework class (its own reconstruction code runs on load)"
    return Severity.MEDIUM, "not on the allowlist"


def _record(report: PickleReport, module: str, name: str, pos: int) -> None:
    sev, reason = classify(module, name)
    report.imports.append(PickleImport(module, name, pos, sev, reason))


def _pop(stack: list[object]) -> object:
    return stack.pop() if stack else _ANY


def _apply_generic(stack: list[object], op: pickletools.OpcodeInfo) -> None:
    before = op.stack_before
    if pickletools.markobject in before:
        idx = before.index(pickletools.markobject)
        while stack and stack[-1] is not _MARK:
            stack.pop()
        if stack:
            stack.pop()
        for _ in range(idx):
            _pop(stack)
    else:
        for _ in before:
            _pop(stack)
    for item in op.stack_after:
        stack.append(_MARK if item is pickletools.markobject else _ANY)


def _split_global(arg: object) -> tuple[str, str]:
    text = str(arg)
    module, _, name = text.partition(" ")
    return module.strip(), name.strip()


def _scan_one(stream: io.BytesIO, report: PickleReport, scratch: PickleReport) -> int:
    """Decode one pickle from the current stream position into ``scratch``.

    Returns the offset just past ``STOP`` (or -1 if the stream ended first). Imports recorded
    before an exception stay in ``scratch``: a real unpickler would already have executed them.
    """
    stack: list[object] = []
    memo: dict[int, object] = {}
    end = -1
    for op, arg, pos in pickletools.genops(stream):
        name = op.name
        position = pos if pos is not None else -1
        if name == "PROTO":
            if report.protocol is None and isinstance(arg, int):
                report.protocol = arg
        elif name in _STRING_OPS:
            stack.append(arg if isinstance(arg, str) else _ANY)
        elif name == "MEMOIZE":
            memo[len(memo)] = stack[-1] if stack else _ANY
        elif name in _MEMO_PUT_OPS:
            memo[int(arg)] = stack[-1] if stack else _ANY
        elif name in _MEMO_GET_OPS:
            stack.append(memo.get(int(arg), _ANY))
        elif name == "DUP":
            stack.append(stack[-1] if stack else _ANY)
        elif name == "GLOBAL":
            module, gname = _split_global(arg)
            _record(scratch, module, gname, position)
            stack.append(_ANY)
        elif name == "INST":
            module, gname = _split_global(arg)
            _record(scratch, module, gname, position)
            _apply_generic(stack, op)
        elif name == "STACK_GLOBAL":
            gname = _pop(stack)
            module = _pop(stack)
            if isinstance(module, str) and isinstance(gname, str):
                _record(scratch, module, gname, position)
            else:
                scratch.imports.append(
                    PickleImport(
                        "<dynamic>",
                        "",
                        position,
                        Severity.MEDIUM,
                        "STACK_GLOBAL operands could not be resolved statically",
                    )
                )
            stack.append(_ANY)
        elif name in ("EXT1", "EXT2", "EXT4"):
            scratch.imports.append(
                PickleImport(
                    f"<extension:{arg}>",
                    "",
                    position,
                    Severity.MEDIUM,
                    "copyreg extension code resolves to a callable at load time",
                )
            )
            stack.append(_ANY)
        elif name == "STOP":
            end = position + 1
            break
        else:
            _apply_generic(stack, op)
        if name in _CALL_OPS:
            report.calls += 1
    return end


def analyze_pickle(data: bytes, *, truncated: bool = False, max_pickles: int = 32) -> PickleReport:
    """Statically analyze one or more concatenated pickle streams in ``data``."""
    report = PickleReport(truncated=truncated, bytes_analyzed=len(data))
    stream = io.BytesIO(data)
    offset = 0
    while offset < len(data) and report.pickles < max_pickles:
        if report.pickles > 0 and data[offset : offset + 1] != b"\x80":
            break  # trailing raw data (for example tensor storage in legacy torch files)
        stream.seek(offset)
        scratch = PickleReport()
        plausible = report.pickles == 0 or looks_like_pickle(data[offset : offset + 2])
        try:
            end = _scan_one(stream, report, scratch)
        except Exception as exc:  # pickletools raises ValueError and friends on bad input
            if plausible:
                report.imports.extend(scratch.imports)
            if report.pickles == 0:
                report.error = f"{type(exc).__name__}: {exc}"
            break
        if plausible:
            report.imports.extend(scratch.imports)
        if end <= offset:
            if report.pickles == 0:
                report.error = "pickle stream ended without STOP"
            break
        report.pickles += 1
        offset = end
    return report


def looks_like_pickle(head: bytes) -> bool:
    """Cheap check for a protocol 2+ pickle header."""
    return len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 5
