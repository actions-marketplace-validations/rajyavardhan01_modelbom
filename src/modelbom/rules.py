"""Rule catalog. Every finding produced by modelbom references one of these rules.

References use public identifiers only: OWASP Top 10 for LLM Applications 2025 (``LLMxx:2025``),
OWASP Top 10 for Agentic Applications 2026 (``ASIxx:2026``), MITRE ATLAS technique IDs and CWE IDs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Severity

DOCS_URL = "https://github.com/rajyavardhan01/modelbom/blob/main/docs/rules.md"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    category: str  # "code" | "artifact" | "dependency"
    description: str
    remediation: str
    owasp_llm: tuple[str, ...] = ()
    owasp_agentic: tuple[str, ...] = ()
    atlas: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()

    @property
    def help_uri(self) -> str:
        return f"{DOCS_URL}#{self.id.lower()}"

    @property
    def name(self) -> str:
        """CamelCase name, as expected by SARIF ``reportingDescriptor.name``."""
        return "".join(w[:1].upper() + w[1:] for w in re.split(r"[^A-Za-z0-9]+", self.title) if w)

    def references(self) -> dict[str, list[str]]:
        return {
            "owasp_llm": list(self.owasp_llm),
            "owasp_agentic": list(self.owasp_agentic),
            "mitre_atlas": list(self.atlas),
            "cwe": list(self.cwe),
        }


_S = Severity

_RULES: list[Rule] = [
    Rule(
        "MB100",
        "Source file could not be analyzed",
        _S.INFO,
        "code",
        "The Python file or notebook could not be parsed (syntax error, unsupported encoding or "
        "size limit), so code rules were not applied to it.",
        "Fix the syntax error, or exclude the file with --exclude or .modelbomignore.",
    ),
    Rule(
        "MB101",
        "Remote code execution enabled at model load",
        _S.HIGH,
        "code",
        "trust_remote_code=True lets the model or dataset repository ship Python code that runs "
        "inside your process when it is loaded. Anyone who can change that repository (a "
        "compromised maintainer account, a look-alike name, a transferred namespace) can execute "
        "code on every machine that loads it.",
        "Remove trust_remote_code=True where the architecture is supported natively. If custom "
        "code is required, pin revision= to a reviewed commit SHA and audit or vendor the code.",
        owasp_llm=("LLM03:2025",),
        owasp_agentic=("ASI04:2026", "ASI05:2026"),
        atlas=("AML.T0010.003", "AML.T0010.001"),
        cwe=("CWE-829", "CWE-94"),
    ),
    Rule(
        "MB102",
        "Hub model or dataset without a pinned revision",
        _S.MEDIUM,
        "code",
        "A hub reference without revision= (or pinned to a branch) resolves to whatever the "
        "default branch contains at load time. An upstream change, malicious or accidental, "
        "silently swaps the weights, tokenizer, custom code or training data your system uses.",
        'Pass revision="<commit-sha>" (a full 40-character commit hash, not a branch or tag) '
        "and update it deliberately.",
        owasp_llm=("LLM03:2025", "LLM04:2025"),
        owasp_agentic=("ASI04:2026",),
        atlas=("AML.T0010.003", "AML.T0010.002"),
        cwe=("CWE-1357", "CWE-494"),
    ),
    Rule(
        "MB103",
        "torch.load without weights_only=True",
        _S.HIGH,
        "code",
        "torch.load is built on pickle. Without weights_only=True a crafted checkpoint can execute "
        "arbitrary code. PyTorch 2.6 changed the default to True, but code that runs on older "
        "versions, or passes weights_only=False, remains exposed.",
        "Call torch.load(path, weights_only=True) explicitly and prefer safetensors for weights.",
        owasp_llm=("LLM03:2025",),
        atlas=("AML.T0011.000",),
        cwe=("CWE-502",),
    ),
    Rule(
        "MB104",
        "Unsafe deserialization API",
        _S.HIGH,
        "code",
        "pickle, dill, cloudpickle, joblib, shelve, pandas.read_pickle and "
        "numpy.load(allow_pickle=True) execute code embedded in the data they load. Loading a "
        "model or dataset file from an untrusted or unverified source with these APIs is "
        "equivalent to running a program from that source.",
        "Use a data-only format (safetensors, JSON, Parquet, ONNX), or verify the file's SHA-256 "
        "against a trusted value before loading it.",
        owasp_llm=("LLM03:2025", "LLM04:2025"),
        atlas=("AML.T0011.000", "AML.T0148"),
        cwe=("CWE-502",),
    ),
    Rule(
        "MB105",
        "Keras unsafe deserialization enabled",
        _S.HIGH,
        "code",
        "load_model(..., safe_mode=False) or keras.config.enable_unsafe_deserialization() allows "
        "Lambda layers and other serialized Python code inside a Keras model file to run when the "
        "model is loaded.",
        "Keep safe_mode=True (the default) and replace Lambda layers with registered custom "
        "layer classes.",
        owasp_llm=("LLM03:2025",),
        atlas=("AML.T0011.000", "AML.T0148"),
        cwe=("CWE-502", "CWE-94"),
    ),
    Rule(
        "MB106",
        "Unsafe YAML loading",
        _S.MEDIUM,
        "code",
        "yaml.load without a safe loader and yaml.unsafe_load can construct arbitrary Python "
        "objects from configuration files, model cards or experiment definitions. "
        "yaml.full_load is less permissive but still broader than needed (reported as low).",
        "Use yaml.safe_load, or pass Loader=yaml.SafeLoader.",
        owasp_llm=("LLM03:2025",),
        atlas=("AML.T0011.000",),
        cwe=("CWE-502",),
    ),
    Rule(
        "MB107",
        "Model or data downloaded without integrity verification",
        _S.MEDIUM,
        "code",
        "Downloading model or data files over the network without checking a known hash lets a "
        "compromised host, mirror or network path substitute the file before it is loaded or "
        "used for training.",
        "Verify a pinned SHA-256 after download (for example hash_prefix= or check_hash=True for "
        "torch.hub helpers, or hashlib), or fetch from a hub by commit SHA.",
        owasp_llm=("LLM03:2025", "LLM04:2025"),
        atlas=("AML.T0010.002", "AML.T0010.003"),
        cwe=("CWE-494", "CWE-353"),
    ),
    Rule(
        "MB108",
        "torch.hub.load executes repository code",
        _S.HIGH,
        "code",
        "torch.hub.load downloads a GitHub repository and runs its hubconf.py. Without a pinned "
        "ref, every run executes whatever the default branch contains at that moment. A pinned "
        "tag is reported as medium because tags can be moved.",
        "Pin the ref ('owner/repo:<commit-sha>'), review hubconf.py, or vendor the model "
        "definition and load weights only.",
        owasp_llm=("LLM03:2025",),
        owasp_agentic=("ASI04:2026",),
        atlas=("AML.T0010.001", "AML.T0010.003"),
        cwe=("CWE-829", "CWE-494"),
    ),
    Rule(
        "MB109",
        "Dangerous deserialization enabled for a vector store",
        _S.HIGH,
        "code",
        "allow_dangerous_deserialization=True loads a pickled vector index (for example "
        "FAISS.load_local). Whoever can write that index file, or poison the pipeline that "
        "builds it, can execute code in the retrieval service.",
        "Only load indexes your own pipeline produced and stored in a write-protected location, "
        "verify their hash, or use a vector store that persists data without pickle.",
        owasp_llm=("LLM03:2025", "LLM08:2025"),
        owasp_agentic=("ASI06:2026",),
        atlas=("AML.T0011.000", "AML.T0070"),
        cwe=("CWE-502",),
    ),
    Rule(
        "MB110",
        "safetensors explicitly disabled",
        _S.MEDIUM,
        "code",
        "use_safetensors=False forces pickle-based weight files even when a safetensors version "
        "of the model is available.",
        "Remove use_safetensors=False (or set it to True) and publish safetensors weights.",
        owasp_llm=("LLM03:2025",),
        atlas=("AML.T0011.000",),
        cwe=("CWE-502",),
    ),
    Rule(
        "MB201",
        "Pickle artifact imports dangerous callables",
        _S.CRITICAL,
        "artifact",
        "The pickle stream in this artifact references callables that can execute commands, "
        "spawn processes, open network connections, evaluate code or load further pickles. "
        "Loading the file runs them.",
        "Do not load this file. Obtain the artifact from a trusted source or regenerate it, "
        "and publish weights as safetensors.",
        owasp_llm=("LLM03:2025", "LLM04:2025"),
        owasp_agentic=("ASI04:2026",),
        atlas=("AML.T0148", "AML.T0011.000", "AML.T0115.001"),
        cwe=("CWE-502",),
    ),
    Rule(
        "MB202",
        "Pickle artifact imports non-allowlisted callables",
        _S.MEDIUM,
        "artifact",
        "The pickle references callables outside modelbom's allowlist of common tensor, "
        "container and framework types (or a global that cannot be resolved statically). They "
        "are not necessarily malicious, but each one is code that runs at load time.",
        "Review the listed imports. If they are expected (your own classes), suppress with a "
        "'MB202:<glob>' line in .modelbomignore; otherwise treat the file as untrusted.",
        owasp_llm=("LLM03:2025",),
        atlas=("AML.T0011.000",),
        cwe=("CWE-502",),
    ),
    Rule(
        "MB203",
        "Pickle-based model format",
        _S.LOW,
        "artifact",
        "This artifact uses a pickle-based format. No dangerous import was detected, but pickle "
        "formats can carry code and static analysis cannot prove a pickle safe.",
        "Convert weights to safetensors (or ONNX/GGUF for inference) and load them with a "
        "data-only loader.",
        owasp_llm=("LLM03:2025",),
        atlas=("AML.T0011.000",),
        cwe=("CWE-502",),
    ),
    Rule(
        "MB204",
        "Keras model contains a Lambda layer",
        _S.HIGH,
        "artifact",
        "Lambda layers serialize Python bytecode inside the model file. Loading with unsafe "
        "deserialization enabled, or with older Keras versions, executes it.",
        "Replace Lambda layers with registered custom layer classes and keep safe_mode=True.",
        owasp_llm=("LLM03:2025",),
        atlas=("AML.T0148", "AML.T0018.001"),
        cwe=("CWE-94", "CWE-502"),
    ),
    Rule(
        "MB205",
        "Artifact could not be fully analyzed",
        _S.LOW,
        "artifact",
        "The file is truncated, corrupt, compressed with an unsupported codec, or larger than the "
        "analysis limit, so modelbom could not inspect all of it.",
        "Inspect the artifact manually or raise --max-bytes, and treat it as untrusted until "
        "verified.",
    ),
    Rule(
        "MB206",
        "Artifact inventoried",
        _S.INFO,
        "artifact",
        "Inventory record: the artifact was hashed and added to the AI-BOM, and static inspection "
        "found no issue. Shown in JSON output and with --verbose; never affects --fail-on.",
        "None required.",
    ),
    Rule(
        "MB207",
        "Chat template contains code-execution primitives",
        _S.HIGH,
        "artifact",
        "Chat templates are Jinja programs rendered at inference time. This template references "
        "Python internals (dunder attributes, the attr filter, escaped underscores or process "
        "APIs) of the kind used in template-engine sandbox escapes.",
        "Replace the template with a reviewed one from a trusted source, and render templates "
        "in a sandboxed environment with a current template engine.",
        owasp_llm=("LLM03:2025",),
        owasp_agentic=("ASI05:2026",),
        atlas=("AML.T0148", "AML.T0011.000"),
        cwe=("CWE-1336",),
    ),
    Rule(
        "MB208",
        "Model directory requires custom code",
        _S.MEDIUM,
        "artifact",
        "This config.json declares auto_map, so loading the model requires executing Python "
        "modules shipped with the model (trust_remote_code).",
        "Review the referenced modules and pin the revision, or use a natively supported "
        "architecture.",
        owasp_llm=("LLM03:2025",),
        owasp_agentic=("ASI04:2026",),
        atlas=("AML.T0010.003",),
        cwe=("CWE-829",),
    ),
    Rule(
        "MB301",
        "AI/ML dependency not pinned",
        _S.LOW,
        "dependency",
        "The dependency is declared with a range or without a version, and no lock file or "
        "other manifest pins it. A new release, or a compromised one, is picked up "
        "automatically.",
        "Pin exact versions (==) or commit a lock file (uv.lock, poetry.lock, pdm.lock, "
        "Pipfile.lock) and install with hashes.",
        owasp_llm=("LLM03:2025",),
        owasp_agentic=("ASI04:2026",),
        atlas=("AML.T0010.001",),
        cwe=("CWE-1357",),
    ),
    Rule(
        "MB302",
        "Known vulnerability in a pinned dependency",
        _S.HIGH,
        "dependency",
        "OSV.dev reports a published vulnerability for this exact package version "
        "(only checked with --online).",
        "Upgrade to a fixed version listed in the advisory.",
        owasp_llm=("LLM03:2025",),
        atlas=("AML.T0010.001",),
        cwe=("CWE-1395",),
    ),
    Rule(
        "MB303",
        "Online vulnerability lookup failed",
        _S.INFO,
        "dependency",
        "--online was requested but OSV.dev could not be queried, so known vulnerabilities were "
        "not checked.",
        "Check network access to api.osv.dev and re-run.",
    ),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}


def get_rule(rule_id: str) -> Rule:
    return RULES[rule_id]


def all_rules() -> list[Rule]:
    return list(_RULES)
