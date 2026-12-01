"""File discovery with default excludes, ``--exclude`` globs and ``.modelbomignore``.

``.modelbomignore`` format (one entry per line, ``#`` starts a comment)::

    data/raw/            # exclude a directory everywhere it appears
    *.ckpt               # exclude by basename
    models/legacy/*.pkl  # exclude by path glob (relative to the scan root)
    MB202:models/*.pkl   # keep scanning these files but suppress rule MB202 for them
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        "site-packages",
        "dist",
        "build",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".ipynb_checkpoints",
    }
)

IGNORE_FILE = ".modelbomignore"
_RULE_SCOPED = re.compile(r"^(MB\d{3}):(.+)$")


def match_glob(pattern: str, rel: str) -> bool:
    """Match a gitignore-style pattern against a relative POSIX path."""
    pattern = pattern.strip()
    if not pattern:
        return False
    parts = rel.split("/")
    if pattern.endswith("/"):
        pat = pattern.rstrip("/").lstrip("/")
        for i in range(1, len(parts) + 1):
            prefix = "/".join(parts[:i])
            if fnmatch.fnmatchcase(prefix, pat):
                return True
            if "/" not in pat and fnmatch.fnmatchcase(parts[i - 1], pat):
                return True
        return False
    if "/" not in pattern:
        return any(fnmatch.fnmatchcase(part, pattern) for part in parts)
    pat = pattern.lstrip("/")
    if fnmatch.fnmatchcase(rel, pat):
        return True
    return rel.startswith(pat.rstrip("/") + "/")


@dataclass
class IgnoreSpec:
    path_globs: list[str] = field(default_factory=list)
    rule_globs: list[tuple[str, str]] = field(default_factory=list)

    def excludes(self, rel: str) -> bool:
        return any(match_glob(p, rel) for p in self.path_globs)

    def suppresses(self, rule_id: str, rel: str) -> bool:
        return any(rid == rule_id and match_glob(p, rel) for rid, p in self.rule_globs)


def parse_ignore_lines(lines: Iterable[str]) -> IgnoreSpec:
    spec = IgnoreSpec()
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = _RULE_SCOPED.match(line)
        if m:
            spec.rule_globs.append((m.group(1), m.group(2).strip()))
        else:
            spec.path_globs.append(line)
    return spec


def load_ignore(root: Path, extra_excludes: Iterable[str] = ()) -> IgnoreSpec:
    lines: list[str] = []
    ignore_path = root / IGNORE_FILE
    if ignore_path.is_file():
        lines.extend(ignore_path.read_text(encoding="utf-8", errors="replace").splitlines())
    spec = parse_ignore_lines(lines)
    spec.path_globs.extend(p for p in extra_excludes if p.strip())
    return spec


def iter_files(root: Path, ignore: IgnoreSpec) -> Iterator[str]:
    """Yield relative POSIX paths of regular files under ``root`` (symlinks are skipped)."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        kept = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if d in DEFAULT_EXCLUDED_DIRS or ignore.excludes(rel + "/") or ignore.excludes(rel):
                continue
            if os.path.islink(os.path.join(dirpath, d)):
                continue
            kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if ignore.excludes(rel):
                continue
            yield rel
