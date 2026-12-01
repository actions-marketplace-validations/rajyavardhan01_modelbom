"""Command-line interface.

Exit codes:
  0  success (``scan``: no unsuppressed finding at or above ``--fail-on``)
  1  ``scan`` found at least one unsuppressed finding at or above ``--fail-on``
  2  usage error (bad arguments, missing path)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .artifacts import DEFAULT_MAX_BYTES
from .graph import build_graph, build_links, to_dot, to_json, to_mermaid
from .models import ScanResult, Severity
from .report import render_cyclonedx, render_json, render_sarif, render_text
from .rules import all_rules
from .scanner import scan

_SEVERITIES = [s.label for s in Severity]


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", help="directory or file to scan")
    p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="exclude paths matching GLOB (repeatable; .modelbomignore is also honored)",
    )
    p.add_argument("--no-hash", action="store_true", help="skip SHA-256 hashing of artifacts")
    p.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        metavar="N",
        help=f"per-artifact analysis limit in bytes (default {DEFAULT_MAX_BYTES})",
    )
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="modelbom",
        description=(
            "Find unsafe model loading, poisoned artifacts and unpinned AI dependencies, "
            "and emit a CycloneDX AI-BOM. Never loads what it scans."
        ),
    )
    parser.add_argument("--version", action="version", version=f"modelbom {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_scan = sub.add_parser("scan", help="scan code, artifacts and dependencies")
    _add_common(p_scan)
    p_scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_scan.add_argument(
        "--fail-on",
        choices=_SEVERITIES,
        default="high",
        help="exit 1 if a finding at or above this severity exists (default: high)",
    )
    p_scan.add_argument("--online", action="store_true", help="query OSV.dev for known vulnerabilities")
    p_scan.add_argument("--verbose", action="store_true", help="also list inventory records (MB206)")
    p_scan.add_argument("--no-color", action="store_true", help="disable ANSI colors")

    p_bom = sub.add_parser("bom", help="write a CycloneDX 1.6 AI-BOM")
    _add_common(p_bom)
    p_bom.add_argument("--online", action="store_true", help="include OSV.dev vulnerabilities")

    p_graph = sub.add_parser("graph", help="export the dependency and attack-path graph")
    _add_common(p_graph)
    p_graph.add_argument("--format", choices=["mermaid", "dot", "json"], default="mermaid")

    p_rules = sub.add_parser("rules", help="list rules and their standard mappings")
    p_rules.add_argument("--format", choices=["text", "json", "markdown"], default="text")

    sub.add_parser("version", help="print the version")
    return parser


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _run_scan(args: argparse.Namespace) -> ScanResult:
    return scan(
        args.path,
        excludes=args.exclude,
        online=getattr(args, "online", False),
        hash_files=not args.no_hash,
        max_bytes=args.max_bytes,
    )


def _rules_text(fmt: str) -> str:
    rules = all_rules()
    if fmt == "json":
        payload = [
            {
                "id": r.id,
                "title": r.title,
                "severity": r.severity.label,
                "category": r.category,
                "description": r.description,
                "remediation": r.remediation,
                "references": r.references(),
                "help_uri": r.help_uri,
            }
            for r in rules
        ]
        return json.dumps(payload, indent=2) + "\n"
    if fmt == "markdown":
        out = [
            "| Rule | Severity | Title | OWASP LLM / Agentic | MITRE ATLAS | CWE |",
            "|---|---|---|---|---|---|",
        ]
        for r in rules:
            owasp = ", ".join(r.owasp_llm + r.owasp_agentic) or "—"
            out.append(
                f"| [{r.id}](#{r.id.lower()}) | {r.severity.label} | {r.title} | {owasp} | "
                f"{', '.join(r.atlas) or '—'} | {', '.join(r.cwe) or '—'} |"
            )
        out.append("")
        for r in rules:
            out.append(f"### {r.id}")
            out.append("")
            out.append(f"**{r.title}** · default severity `{r.severity.label}` · {r.category}")
            out.append("")
            out.append(r.description)
            out.append("")
            out.append(f"**Remediation:** {r.remediation}")
            out.append("")
        return "\n".join(out)
    lines = []
    for r in rules:
        refs = ", ".join(r.owasp_llm + r.owasp_agentic + r.atlas + r.cwe)
        lines.append(f"{r.id}  {r.severity.label:<8}  {r.title}")
        if refs:
            lines.append(f"       {refs}")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help(sys.stderr)
        return 2
    if args.command == "version":
        print(f"modelbom {__version__}")
        return 0
    if args.command == "rules":
        sys.stdout.write(_rules_text(args.format))
        return 0
    if not Path(args.path).exists():
        print(f"modelbom: error: no such file or directory: {args.path}", file=sys.stderr)
        return 2
    if args.max_bytes <= 0:
        print("modelbom: error: --max-bytes must be positive", file=sys.stderr)
        return 2
    result = _run_scan(args)

    if args.command == "bom":
        _write(render_cyclonedx(result), args.output)
        return 0
    if args.command == "graph":
        links = build_links(result)
        graph = build_graph(result, links)
        render = {"mermaid": to_mermaid, "dot": to_dot, "json": to_json}[args.format]
        _write(render(graph, result.attack_paths), args.output)
        return 0

    if args.format == "json":
        text = render_json(result)
    elif args.format == "sarif":
        text = render_sarif(result)
    else:
        color = (
            not args.no_color
            and not args.output
            and sys.stdout.isatty()
            and "NO_COLOR" not in os.environ
        )
        text = render_text(result, color=color, verbose=args.verbose)
    _write(text, args.output)
    threshold = Severity.parse(args.fail_on)
    failing = [f for f in result.reportable() if f.severity >= threshold]
    return 1 if failing else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
