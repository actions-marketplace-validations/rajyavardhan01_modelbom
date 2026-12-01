"""Dependency graph: source files, remote models/datasets, local artifacts and packages.

Nodes are connected by ``loads`` / ``downloads`` / ``references`` / ``declares`` / ``imports``
edges. The graph is the substrate for the attack-path engine and can be exported as Mermaid,
Graphviz DOT or JSON.
"""

from __future__ import annotations

import json
import posixpath
from dataclasses import dataclass, field
from typing import Any

from .artifacts import ARTIFACT_EXTS
from .deps import normalize
from .models import AttackPath, ScanResult, Severity

_IMPORT_TO_DIST = {
    "sklearn": "scikit-learn",
    "yaml": "pyyaml",
    "cv2": "opencv-python",
    "PIL": "pillow",
    "huggingface_hub": "huggingface-hub",
    "sentence_transformers": "sentence-transformers",
    "llama_index": "llama-index",
    "llama_cpp": "llama-cpp-python",
    "tf_keras": "tf-keras",
}


@dataclass(frozen=True)
class Link:
    source: str  # code file path
    target: str  # artifact path
    label: str  # "loads" | "references"
    line: int | None


@dataclass
class Graph:
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: list[tuple[str, str, str]] = field(default_factory=list)

    def add_node(self, node_id: str, node_type: str, label: str) -> None:
        self.nodes.setdefault(node_id, {"id": node_id, "type": node_type, "label": label, "risk": None})

    def add_edge(self, source: str, target: str, label: str) -> None:
        edge = (source, target, label)
        if edge not in self.edges:
            self.edges.append(edge)

    def mark(self, node_id: str, severity: Severity) -> None:
        node = self.nodes.get(node_id)
        if node is None:
            return
        current = node["risk"]
        if current is None or Severity.parse(current) < severity:
            node["risk"] = severity.label


def _norm_literal(value: str) -> str | None:
    value = value.strip().replace("\\", "/")
    if not value or "://" in value or "\n" in value:
        return None
    if not any(value.lower().endswith(ext) for ext in ARTIFACT_EXTS) and "/" not in value:
        return None
    return posixpath.normpath(value)


def build_links(result: ScanResult) -> list[Link]:
    """Link string literals in code to artifacts found on disk."""
    by_path = {a.path: a for a in result.artifacts}
    by_base: dict[str, list[str]] = {}
    for a in result.artifacts:
        by_base.setdefault(posixpath.basename(a.path), []).append(a.path)
    links: list[Link] = []
    seen: set[tuple[str, str]] = set()
    for cf in result.code_files:
        load_literals = {lit for site in cf.load_sites for lit in site.literals}
        code_dir = posixpath.dirname(cf.path)
        for value, line in cf.literals:
            norm = _norm_literal(value)
            if norm is None:
                continue
            target = None
            if norm in by_path:
                target = norm
            else:
                joined = posixpath.normpath(posixpath.join(code_dir, norm)) if code_dir else norm
                if joined in by_path:
                    target = joined
                else:
                    candidates = by_base.get(posixpath.basename(norm), [])
                    if len(candidates) == 1 and any(norm.lower().endswith(e) for e in ARTIFACT_EXTS):
                        target = candidates[0]
            if target is None or (cf.path, target) in seen:
                continue
            seen.add((cf.path, target))
            label = "loads" if value in load_literals else "references"
            links.append(Link(cf.path, target, label, line))
    return links


def _dist_for_import(module: str, declared: set[str]) -> str | None:
    for candidate in (_IMPORT_TO_DIST.get(module, ""), normalize(module)):
        if candidate and candidate in declared:
            return candidate
    if module == "faiss":
        return next((d for d in sorted(declared) if d.startswith("faiss")), None)
    return None


def build_graph(result: ScanResult, links: list[Link] | None = None) -> Graph:
    links = build_links(result) if links is None else links
    g = Graph()
    for a in result.artifacts:
        g.add_node(a.ref, "artifact" if a.kind != "data" else "data", a.path)
    for ref in result.model_refs:
        node_type = "dataset" if ref.kind == "dataset" else "model"
        label = f"{ref.name} @ {ref.revision or 'unpinned'}"
        g.add_node(ref.ref, node_type, label)
        file_id = f"file:{ref.path}"
        g.add_node(file_id, "file", ref.path)
        verb = "downloads" if ref.call.endswith(("hf_hub_download", "snapshot_download")) else "loads"
        g.add_edge(file_id, ref.ref, verb)
    for link in links:
        file_id = f"file:{link.source}"
        g.add_node(file_id, "file", link.source)
        g.add_edge(file_id, f"artifact:{link.target}", link.label)
    declared = {d.name for d in result.dependencies}
    for d in result.dependencies:
        pkg_id = f"pkg:{d.name}"
        label = d.name + (f" {d.version}" if d.version else (f" {d.specifier}" if d.specifier else ""))
        if pkg_id in g.nodes and d.version:
            g.nodes[pkg_id]["label"] = label
        g.add_node(pkg_id, "package", label)
        manifest = f"file:{d.source}"
        g.add_node(manifest, "manifest", d.source)
        g.add_edge(manifest, pkg_id, "declares")
    for cf in result.code_files:
        for module in sorted(cf.imports):
            dist = _dist_for_import(module, declared)
            if dist is None:
                continue
            file_id = f"file:{cf.path}"
            g.add_node(file_id, "file", cf.path)
            g.add_edge(file_id, f"pkg:{dist}", "imports")
    for f in result.reportable():
        if f.severity == Severity.INFO:
            continue
        g.mark(f"file:{f.path}", f.severity)
        g.mark(f"artifact:{f.details.get('artifact', f.path)}", f.severity)
        if f.details.get("ref"):
            g.mark(str(f.details["ref"]), f.severity)
        if f.details.get("package"):
            g.mark(f"pkg:{f.details['package']}", f.severity)
    return g


# --- exporters -------------------------------------------------------------------------------

_MERMAID_SHAPES = {
    "file": ('["', '"]'),
    "manifest": ('["', '"]'),
    "artifact": ('[/"', '"/]'),
    "data": ('[("', '")]'),
    "model": ('(["', '"])'),
    "dataset": ('[("', '")]'),
    "package": ('{{"', '"}}'),
}


def _mermaid_text(text: str) -> str:
    return text.replace('"', "#quot;").replace("<", "#lt;").replace(">", "#gt;")


def to_mermaid(graph: Graph, paths: list[AttackPath]) -> str:
    ids = {node_id: f"n{i}" for i, node_id in enumerate(graph.nodes, start=1)}
    out = ["flowchart LR"]
    for node_id, node in graph.nodes.items():
        left, right = _MERMAID_SHAPES.get(node["type"], ('["', '"]'))
        prefix = {"model": "model: ", "dataset": "dataset: ", "package": ""}.get(node["type"], "")
        out.append(f"  {ids[node_id]}{left}{_mermaid_text(prefix + node['label'])}{right}")
    for src, dst, label in graph.edges:
        if src in ids and dst in ids:
            out.append(f"  {ids[src]} -->|{label}| {ids[dst]}")
    for path in paths:
        nodes = [n for n in path.nodes if n in ids]
        for a, b in zip(nodes, nodes[1:], strict=False):
            out.append(f"  {ids[a]} -.->|{path.id}| {ids[b]}")
    out.append("  classDef critical fill:#fde2e2,stroke:#c0392b,stroke-width:3px")
    out.append("  classDef high fill:#fdebd0,stroke:#d35400,stroke-width:2px")
    out.append("  classDef medium fill:#fcf3cf,stroke:#b7950b")
    out.append("  classDef low fill:#eaf2f8,stroke:#5d6d7e")
    for level in ("critical", "high", "medium", "low"):
        members = [ids[n] for n, node in graph.nodes.items() if node["risk"] == level]
        if members:
            out.append(f"  class {','.join(members)} {level}")
    for path in paths:
        out.append(f"  %% {path.id} [{path.severity.label}] {path.title}")
    return "\n".join(out) + "\n"


_DOT_SHAPES = {
    "file": "note",
    "manifest": "note",
    "artifact": "box3d",
    "data": "cylinder",
    "model": "component",
    "dataset": "cylinder",
    "package": "hexagon",
}
_DOT_COLORS = {"critical": "#c0392b", "high": "#d35400", "medium": "#b7950b", "low": "#5d6d7e"}


def _dot_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def to_dot(graph: Graph, paths: list[AttackPath]) -> str:
    out = ["digraph modelbom {", "  rankdir=LR;", '  node [fontname="Helvetica", fontsize=10];']
    for node_id, node in graph.nodes.items():
        attrs = [f'label="{_dot_text(node["label"])}"', f'shape={_DOT_SHAPES.get(node["type"], "box")}']
        if node["risk"] in _DOT_COLORS:
            attrs.append(f'color="{_DOT_COLORS[node["risk"]]}"')
            attrs.append("penwidth=2")
        out.append(f'  "{_dot_text(node_id)}" [{", ".join(attrs)}];')
    for src, dst, label in graph.edges:
        out.append(f'  "{_dot_text(src)}" -> "{_dot_text(dst)}" [label="{label}"];')
    for path in paths:
        nodes = [n for n in path.nodes if n in graph.nodes]
        for a, b in zip(nodes, nodes[1:], strict=False):
            out.append(
                f'  "{_dot_text(a)}" -> "{_dot_text(b)}" '
                f'[label="{path.id}", color="#c0392b", style=dashed, fontcolor="#c0392b"];'
            )
    out.append("}")
    return "\n".join(out) + "\n"


def to_json(graph: Graph, paths: list[AttackPath]) -> str:
    payload = {
        "nodes": list(graph.nodes.values()),
        "edges": [{"source": s, "target": t, "label": label} for s, t, label in graph.edges],
        "attack_paths": [
            {
                "id": p.id,
                "kind": p.kind,
                "title": p.title,
                "severity": p.severity.label,
                "nodes": p.nodes,
            }
            for p in paths
        ],
    }
    return json.dumps(payload, indent=2) + "\n"
