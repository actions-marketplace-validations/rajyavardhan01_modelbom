"""Test fixtures. Malicious artifacts are built in temporary directories at test time and are
never loaded; nothing hostile is committed to the repository."""

from __future__ import annotations

import io
import json
import pickle
import struct
import zipfile
import zlib
from collections import OrderedDict
from pathlib import Path

# Protocol 0: GLOBAL os.system, call with ('echo test',)
MALICIOUS_P0 = b"cos\nsystem\n(S'echo test'\ntR."

# Protocol 4: STACK_GLOBAL with strings pushed via memo (MEMOIZE / POP / BINGET)
MALICIOUS_P4 = (
    b"\x80\x04"
    + b"\x8c\x02os\x94"  # SHORT_BINUNICODE 'os', MEMOIZE -> memo[0]
    + b"0"  # POP
    + b"h\x00"  # BINGET 0 -> 'os'
    + b"\x8c\x06system\x94"  # SHORT_BINUNICODE 'system', MEMOIZE
    + b"\x93\x94"  # STACK_GLOBAL, MEMOIZE
    + b"\x8c\x09echo test\x94"
    + b"\x85\x94"  # TUPLE1
    + b"R\x94"  # REDUCE
    + b"."
)

# Protocol 4: builtins.eval via STACK_GLOBAL
EVAL_P4 = b"\x80\x04\x8c\x08builtins\x8c\x04eval\x93\x8c\x011\x85R."

# Protocol 2 legacy-builtin spelling
BUILTIN_P2 = b"\x80\x02c__builtin__\nexec\nq\x00X\x01\x00\x00\x001\x85Rq\x01."

# A torch-style state dict pickle: allowlisted tensor helper + OrderedDict
BENIGN_TORCH_P2 = (
    b"\x80\x02ctorch._utils\n_rebuild_tensor_v2\nq\x00"
    b"ccollections\nOrderedDict\nq\x01)Rq\x02."
)

# STACK_GLOBAL whose operands are not literal strings (EMPTY_TUPLE twice)
DYNAMIC_P4 = b"\x80\x04))\x93)R."


class Custom:
    """A class outside the allowlist, used to produce MB202."""

    def __init__(self) -> None:
        self.value = 1


def benign_pickle(protocol: int = 4) -> bytes:
    return pickle.dumps({"weights": [1.0, 2.0], "names": ("a", "b")}, protocol=protocol)


def ordered_dict_pickle(protocol: int = 4) -> bytes:
    return pickle.dumps(OrderedDict(a=1, b=2), protocol=protocol)


def custom_pickle() -> bytes:
    return pickle.dumps(Custom(), protocol=4)


def write(root: Path, rel: str, content: bytes | str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    else:
        path.write_bytes(content)
    return path


def torch_zip(data_pkl: bytes, member_prefix: str = "archive") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(f"{member_prefix}/data.pkl", data_pkl)
        zf.writestr(f"{member_prefix}/version", "3\n")
        zf.writestr(f"{member_prefix}/data/0", b"\x00" * 16)
    return buf.getvalue()


def keras_zip(with_lambda: bool) -> bytes:
    layers = [{"class_name": "Dense", "config": {"name": "dense", "units": 4}}]
    if with_lambda:
        layers.append({"class_name": "Lambda", "config": {"name": "scale", "function": "..."}})
    config = {"class_name": "Sequential", "config": {"name": "seq", "layers": layers}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("config.json", json.dumps(config))
        zf.writestr("metadata.json", json.dumps({"keras_version": "3.8.0"}))
        zf.writestr("model.weights.h5", b"")
    return buf.getvalue()


def hdf5_with_lambda() -> bytes:
    sig = b"\x89HDF\r\n\x1a\n"
    config = json.dumps({"class_name": "Model", "config": {"layers": [{"class_name": "Lambda"}]}})
    return sig + b"\x00" * 64 + config.encode() + b"\x00" * 64


def safetensors_bytes(truncate: bool = False) -> bytes:
    header = {
        "weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
        "bias": {"dtype": "F32", "shape": [2], "data_offsets": [16, 24]},
        "__metadata__": {"format": "pt"},
    }
    raw = json.dumps(header).encode()
    body = b"\x00" * (8 if truncate else 24)
    return struct.pack("<Q", len(raw)) + raw + body


def npy_bytes(descr: str, payload: bytes) -> bytes:
    header = f"{{'descr': '{descr}', 'fortran_order': False, 'shape': (1,), }}"
    total = 10 + len(header) + 1
    pad = (64 - total % 64) % 64
    header = header + " " * pad + "\n"
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header.encode("latin-1") + payload


def _gguf_string(text: str) -> bytes:
    raw = text.encode()
    return struct.pack("<Q", len(raw)) + raw


def gguf_bytes(template: str) -> bytes:
    out = b"GGUF" + struct.pack("<I", 3) + struct.pack("<Q", 0) + struct.pack("<Q", 3)
    out += _gguf_string("general.architecture") + struct.pack("<I", 8) + _gguf_string("llama")
    out += (
        _gguf_string("tokenizer.ggml.scores")
        + struct.pack("<I", 9)
        + struct.pack("<I", 6)
        + struct.pack("<Q", 3)
        + struct.pack("<fff", 0.1, 0.2, 0.3)
    )
    out += _gguf_string("tokenizer.chat_template") + struct.pack("<I", 8) + _gguf_string(template)
    return out


def zlib_joblib(payload: bytes) -> bytes:
    return zlib.compress(payload)
