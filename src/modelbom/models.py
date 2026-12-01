"""Core data model shared by scanners, the attack-path engine and the reporters."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Ordered severity scale used for findings, attack paths and ``--fail-on``."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown severity: {value!r}") from exc


@dataclass
class Finding:
    """A single issue reported against a file location."""

    rule_id: str
    severity: Severity
    path: str
    message: str
    line: int | None = None
    snippet: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    suppressed: bool = False

    @property
    def location(self) -> str:
        if self.line is not None:
            return f"{self.path}:{self.line}"
        cell = self.details.get("cell")
        if cell is not None:
            return f"{self.path} (cell {cell}, line {self.details.get('cell_line')})"
        return self.path

    @property
    def fingerprint(self) -> str:
        """Stable identifier that survives unrelated line shifts."""
        basis = "|".join(
            [
                self.rule_id,
                self.path,
                self.snippet or self.message,
                str(self.details.get("cell", "")),
                str(self.details.get("member", "")),
            ]
        )
        return hashlib.sha256(basis.encode()).hexdigest()[:16]


@dataclass
class Artifact:
    """A model, dataset or model-configuration file found on disk."""

    path: str
    format: str
    kind: str  # "model" | "data" | "config"
    size: int
    sha256: str | None
    serialization: str  # "pickle" | "safe" | "code" | "unknown"
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def ref(self) -> str:
        return f"artifact:{self.path}"


@dataclass
class ModelRef:
    """A remote model or dataset referenced from source code."""

    source: str  # "huggingface" | "torch-hub"
    name: str
    kind: str  # "model" | "dataset"
    revision: str | None
    path: str
    line: int | None
    call: str
    trust_remote_code: bool = False

    @property
    def pinned(self) -> bool:
        return self.revision is not None and self.revision not in ("main", "master")

    @property
    def ref(self) -> str:
        prefix = "hf" if self.source == "huggingface" else "hub"
        kind = "dataset:" if self.kind == "dataset" else ""
        return f"{prefix}:{kind}{self.name}@{self.revision or 'unpinned'}"


@dataclass
class Dependency:
    """A Python package declared in a manifest or lock file."""

    name: str  # PEP 503 normalized
    specifier: str
    version: str | None  # exact version when pinned
    pinned: bool
    source: str
    line: int | None
    ml_relevant: bool
    kind: str = "declared"  # "declared" | "locked"

    @property
    def purl(self) -> str:
        if self.version:
            return f"pkg:pypi/{self.name}@{self.version}"
        return f"pkg:pypi/{self.name}"


@dataclass
class LoadSite:
    """A call in source code that loads or downloads a model or data file."""

    path: str
    line: int | None
    call: str
    rule_id: str | None
    literals: list[str] = field(default_factory=list)


@dataclass
class CodeFile:
    """Facts extracted from one Python file or notebook, used to build the graph."""

    path: str
    imports: set[str] = field(default_factory=set)
    literals: list[tuple[str, int | None]] = field(default_factory=list)
    load_sites: list[LoadSite] = field(default_factory=list)


@dataclass
class AttackStep:
    rule_id: str
    location: str
    description: str
    fingerprint: str


@dataclass
class AttackPath:
    """A chain of findings whose preconditions combine into a concrete compromise."""

    id: str
    kind: str
    title: str
    severity: Severity
    precondition: str
    steps: list[AttackStep]
    impact: str
    nodes: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    root: str
    findings: list[Finding] = field(default_factory=list)
    artifacts: list[Artifact] = field(default_factory=list)
    model_refs: list[ModelRef] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    code_files: list[CodeFile] = field(default_factory=list)
    attack_paths: list[AttackPath] = field(default_factory=list)
    files_scanned: int = 0
    online: bool = False

    def active(self) -> list[Finding]:
        """Findings that are not suppressed."""
        return [f for f in self.findings if not f.suppressed]

    def reportable(self) -> list[Finding]:
        """Active findings excluding pure inventory records (MB206)."""
        return [f for f in self.active() if f.rule_id != "MB206"]

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.reportable():
            out[f.severity.label] += 1
        return out

    def max_severity(self) -> Severity | None:
        sevs = [f.severity for f in self.reportable()]
        return max(sevs) if sevs else None
