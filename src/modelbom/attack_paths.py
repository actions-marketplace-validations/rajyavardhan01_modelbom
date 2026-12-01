"""Attack-path engine.

Each path rule states a precondition (what the adversary must be able to do), the findings that
must co-occur (the exploitation steps) and the postcondition (impact). This mirrors attack-graph
generation where edges are state transitions enabled by specific weaknesses: a path is reported
only when every step is present in the scan.
"""

from __future__ import annotations

from collections import defaultdict

from .graph import Link
from .models import AttackPath, AttackStep, Finding, ModelRef, ScanResult, Severity

_LOADERS = ("MB103", "MB104", "MB105")


def _step(f: Finding, description: str | None = None) -> AttackStep:
    return AttackStep(f.rule_id, f.location, description or f.message, f.fingerprint)


class _Builder:
    def __init__(self) -> None:
        self.paths: list[AttackPath] = []
        self._seen: set[tuple[str, tuple[str, ...]]] = set()

    def add(
        self,
        kind: str,
        title: str,
        severity: Severity,
        precondition: str,
        steps: list[AttackStep],
        impact: str,
        nodes: list[str],
    ) -> None:
        key = (kind, tuple(s.fingerprint for s in steps))
        if key in self._seen:
            return
        self._seen.add(key)
        self.paths.append(AttackPath("", kind, title, severity, precondition, steps, impact, nodes))


def derive_attack_paths(result: ScanResult, links: list[Link]) -> list[AttackPath]:
    active = [f for f in result.reportable() if f.severity > Severity.INFO]
    by_rule: dict[str, list[Finding]] = defaultdict(list)
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for f in active:
        by_rule[f.rule_id].append(f)
        by_file[f.path].append(f)
    refs: dict[str, ModelRef] = {r.ref: r for r in result.model_refs}
    b = _Builder()

    # 1. Unpinned hub repository + trust_remote_code -> code execution at load time.
    for rc in by_rule["MB101"]:
        for up in by_rule["MB102"]:
            same_call = (
                up.path == rc.path
                and up.line == rc.line
                and up.details.get("cell") == rc.details.get("cell")
            )
            if not same_call:
                continue
            hub_id = up.details.get("hub_id", "the repository")
            b.add(
                "remote-code-on-load",
                "Upstream repository change executes code at load time",
                Severity.CRITICAL,
                f"adversary can push to, take over or impersonate '{hub_id}'",
                [_step(up), _step(rc)],
                f"arbitrary code execution in the process that runs {rc.path}",
                [str(up.details.get("ref")), f"file:{rc.path}"],
            )

    # 2. Dangerous artifact + code that loads it.
    artifact_rules = {"MB201": Severity.CRITICAL, "MB204": Severity.HIGH, "MB207": Severity.HIGH}
    for rule_id, sev in artifact_rules.items():
        for af in by_rule[rule_id]:
            target = str(af.details.get("artifact", af.path))
            for link in links:
                if link.target != target:
                    continue
                loaders = [f for f in by_file[link.source] if f.rule_id in _LOADERS]
                if link.label != "loads" and not loaders:
                    continue
                steps = [_step(af)]
                if loaders:
                    steps.append(_step(loaders[0]))
                path_sev = sev
                if rule_id == "MB204" and any(f.rule_id == "MB105" for f in loaders):
                    path_sev = Severity.CRITICAL
                b.add(
                    "malicious-artifact-loaded",
                    f"Unsafe artifact {target} is loaded by {link.source}",
                    path_sev,
                    f"{target} was produced or replaced by an untrusted party",
                    steps,
                    f"code embedded in {target} runs when {link.source} executes",
                    [f"artifact:{target}", f"file:{link.source}"],
                )

    # 3. Unverified download + unsafe deserialization in the same file.
    for dl in by_rule["MB107"]:
        loaders = [f for f in by_file[dl.path] if f.rule_id in _LOADERS]
        if loaders:
            b.add(
                "unverified-download-deserialized",
                "Unverified download is deserialized",
                Severity.HIGH,
                "adversary controls the download host, a mirror, DNS or the network path",
                [_step(dl), _step(loaders[0])],
                f"arbitrary code execution when {dl.path} unpickles the substituted file",
                [f"file:{dl.path}"],
            )

    # 4. Unpinned file download from a hub + unsafe deserialization in the same file.
    for up in by_rule["MB102"]:
        ref = refs.get(str(up.details.get("ref")))
        if ref is None or ref.kind != "model" or not ref.call.endswith(("hf_hub_download", "snapshot_download")):
            continue
        loaders = [f for f in by_file[up.path] if f.rule_id in _LOADERS]
        if loaders:
            b.add(
                "upstream-file-swap-deserialized",
                "Upstream model file swap is deserialized",
                Severity.HIGH,
                f"adversary can push a new revision to '{ref.name}'",
                [_step(up), _step(loaders[0])],
                f"arbitrary code execution when {up.path} unpickles the downloaded file",
                [ref.ref, f"file:{up.path}"],
            )

    # 5. Unpinned dataset -> silent training-data poisoning.
    for up in by_rule["MB102"]:
        if up.details.get("kind") != "dataset":
            continue
        hub_id = up.details.get("hub_id", "the dataset")
        b.add(
            "dataset-poisoning",
            "Upstream dataset change poisons training data",
            Severity.HIGH,
            f"adversary can push a new revision to dataset '{hub_id}'",
            [_step(up)],
            "poisoned or backdoored samples flow into models trained by " + up.path,
            [str(up.details.get("ref")), f"file:{up.path}"],
        )

    # 6. Pickled vector index -> code execution in the retrieval service.
    for vf in by_rule["MB109"]:
        b.add(
            "poisoned-vector-index",
            "Poisoned vector index executes code",
            Severity.HIGH,
            "adversary can write the stored index or poison the pipeline that builds it",
            [_step(vf)],
            f"arbitrary code execution in the retrieval service running {vf.path}",
            [f"file:{vf.path}"],
        )

    # 7. torch.hub repository code from a moving branch.
    for hf in by_rule["MB108"]:
        if hf.severity < Severity.HIGH:
            continue
        hub_id = hf.details.get("hub_id", "the repository")
        b.add(
            "remote-hub-code",
            "torch.hub repository change executes code",
            Severity.HIGH,
            f"adversary can push to or take over the GitHub repository '{hub_id}'",
            [_step(hf)],
            f"hubconf.py runs inside the process that executes {hf.path}",
            [str(hf.details.get("ref")), f"file:{hf.path}"],
        )

    # 8. Known-vulnerable dependency imported by code (one path per package and importer).
    importers: dict[str, list[str]] = defaultdict(list)
    for cf in result.code_files:
        for module in cf.imports:
            importers[module.replace("_", "-").lower()].append(cf.path)
    vulns_by_pkg: dict[str, list[Finding]] = defaultdict(list)
    for vf in by_rule["MB302"]:
        vulns_by_pkg[str(vf.details.get("package", ""))].append(vf)
    for package, vulns in sorted(vulns_by_pkg.items()):
        vulns.sort(key=lambda f: -int(f.severity))
        count = len(vulns)
        label = f"{count} advisor{'y' if count == 1 else 'ies'}"
        for path in sorted(set(importers.get(package, []))):
            b.add(
                "vulnerable-dependency-imported",
                f"Vulnerable {package} ({label}) is imported by {path}",
                vulns[0].severity,
                f"a published vulnerability in {package} is reachable through code that imports it",
                [_step(v) for v in vulns[:3]],
                f"{path} runs with a dependency that has {label}",
                [f"pkg:{package}", f"file:{path}"],
            )

    ordered = sorted(b.paths, key=lambda p: (-int(p.severity), p.kind, p.title))
    for i, p in enumerate(ordered, start=1):
        p.id = f"AP-{i}"
    return ordered
