"""Human-readable terminal report."""

from __future__ import annotations

from .. import __version__
from ..models import ScanResult, Severity
from ..rules import get_rule

_COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def render_text(result: ScanResult, *, color: bool = False, verbose: bool = False) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    lines: list[str] = []
    lines.append(paint(f"modelbom {__version__}", _BOLD) + f" · scanned {result.root}")
    lines.append(
        f"  {result.files_scanned} files · {len(result.code_files)} code files · "
        f"{len(result.artifacts)} artifacts · {len(result.model_refs)} hub references · "
        f"{len(result.dependencies)} dependencies"
    )
    shown = [f for f in result.active() if verbose or f.rule_id != "MB206"]
    for sev in sorted(Severity, reverse=True):
        group = [f for f in shown if f.severity == sev]
        if not group:
            continue
        lines.append("")
        lines.append(paint(sev.label.upper(), _COLORS[sev]))
        for f in group:
            rule = get_rule(f.rule_id)
            lines.append(f"  {paint(f.rule_id, _COLORS[sev])}  {f.location}")
            lines.append(f"         {f.message}")
            if sev > Severity.INFO:
                lines.append(f"         fix: {rule.remediation}")
    if result.attack_paths:
        lines.append("")
        lines.append(paint("ATTACK PATHS", _BOLD))
        for p in result.attack_paths:
            lines.append(f"  {paint(p.id, _COLORS[p.severity])}  [{p.severity.label}] {p.title}")
            lines.append(f"         precondition: {p.precondition}")
            for i, step in enumerate(p.steps, start=1):
                lines.append(f"         {i}. {step.rule_id} {step.location}: {step.description}")
            lines.append(f"         impact: {p.impact}")
    counts = result.counts()
    suppressed = sum(1 for f in result.findings if f.suppressed)
    parts = [f"{n} {label}" for label, n in counts.items() if n]
    summary = " · ".join(parts) if parts else "no findings"
    extra = f"  ({suppressed} suppressed)" if suppressed else ""
    lines.append("")
    lines.append(paint("Summary: ", _BOLD) + summary + f" · {len(result.attack_paths)} attack paths{extra}")
    return "\n".join(lines) + "\n"
