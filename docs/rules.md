# modelbom rules

Generated with `modelbom rules --format markdown`. Severities are defaults; some rules emit a lower or higher severity for specific cases (noted in the description).

References: OWASP Top 10 for LLM Applications 2025 (`LLMxx:2025`), OWASP Top 10 for Agentic Applications 2026 (`ASIxx:2026`), [MITRE ATLAS](https://atlas.mitre.org/) technique IDs, and [CWE](https://cwe.mitre.org/) IDs.

| Rule | Severity | Title | OWASP LLM / Agentic | MITRE ATLAS | CWE |
|---|---|---|---|---|---|
| [MB100](#mb100) | info | Source file could not be analyzed | — | — | — |
| [MB101](#mb101) | high | Remote code execution enabled at model load | LLM03:2025, ASI04:2026, ASI05:2026 | AML.T0010.003, AML.T0010.001 | CWE-829, CWE-94 |
| [MB102](#mb102) | medium | Hub model or dataset without a pinned revision | LLM03:2025, LLM04:2025, ASI04:2026 | AML.T0010.003, AML.T0010.002 | CWE-1357, CWE-494 |
| [MB103](#mb103) | high | torch.load without weights_only=True | LLM03:2025 | AML.T0011.000 | CWE-502 |
| [MB104](#mb104) | high | Unsafe deserialization API | LLM03:2025, LLM04:2025 | AML.T0011.000, AML.T0148 | CWE-502 |
| [MB105](#mb105) | high | Keras unsafe deserialization enabled | LLM03:2025 | AML.T0011.000, AML.T0148 | CWE-502, CWE-94 |
| [MB106](#mb106) | medium | Unsafe YAML loading | LLM03:2025 | AML.T0011.000 | CWE-502 |
| [MB107](#mb107) | medium | Model or data downloaded without integrity verification | LLM03:2025, LLM04:2025 | AML.T0010.002, AML.T0010.003 | CWE-494, CWE-353 |
| [MB108](#mb108) | high | torch.hub.load executes repository code | LLM03:2025, ASI04:2026 | AML.T0010.001, AML.T0010.003 | CWE-829, CWE-494 |
| [MB109](#mb109) | high | Dangerous deserialization enabled for a vector store | LLM03:2025, LLM08:2025, ASI06:2026 | AML.T0011.000, AML.T0070 | CWE-502 |
| [MB110](#mb110) | medium | safetensors explicitly disabled | LLM03:2025 | AML.T0011.000 | CWE-502 |
| [MB201](#mb201) | critical | Pickle artifact imports dangerous callables | LLM03:2025, LLM04:2025, ASI04:2026 | AML.T0148, AML.T0011.000, AML.T0115.001 | CWE-502 |
| [MB202](#mb202) | medium | Pickle artifact imports non-allowlisted callables | LLM03:2025 | AML.T0011.000 | CWE-502 |
| [MB203](#mb203) | low | Pickle-based model format | LLM03:2025 | AML.T0011.000 | CWE-502 |
| [MB204](#mb204) | high | Keras model contains a Lambda layer | LLM03:2025 | AML.T0148, AML.T0018.001 | CWE-94, CWE-502 |
| [MB205](#mb205) | low | Artifact could not be fully analyzed | — | — | — |
| [MB206](#mb206) | info | Artifact inventoried | — | — | — |
| [MB207](#mb207) | high | Chat template contains code-execution primitives | LLM03:2025, ASI05:2026 | AML.T0148, AML.T0011.000 | CWE-1336 |
| [MB208](#mb208) | medium | Model directory requires custom code | LLM03:2025, ASI04:2026 | AML.T0010.003 | CWE-829 |
| [MB301](#mb301) | low | AI/ML dependency not pinned | LLM03:2025, ASI04:2026 | AML.T0010.001 | CWE-1357 |
| [MB302](#mb302) | high | Known vulnerability in a pinned dependency | LLM03:2025 | AML.T0010.001 | CWE-1395 |
| [MB303](#mb303) | info | Online vulnerability lookup failed | — | — | — |

### MB100

**Source file could not be analyzed** · default severity `info` · code

The Python file or notebook could not be parsed (syntax error, unsupported encoding or size limit), so code rules were not applied to it.

**Remediation:** Fix the syntax error, or exclude the file with --exclude or .modelbomignore.

### MB101

**Remote code execution enabled at model load** · default severity `high` · code

trust_remote_code=True lets the model or dataset repository ship Python code that runs inside your process when it is loaded. Anyone who can change that repository (a compromised maintainer account, a look-alike name, a transferred namespace) can execute code on every machine that loads it.

**Remediation:** Remove trust_remote_code=True where the architecture is supported natively. If custom code is required, pin revision= to a reviewed commit SHA and audit or vendor the code.

### MB102

**Hub model or dataset without a pinned revision** · default severity `medium` · code

A hub reference without revision= (or pinned to a branch) resolves to whatever the default branch contains at load time. An upstream change, malicious or accidental, silently swaps the weights, tokenizer, custom code or training data your system uses.

**Remediation:** Pass revision="<commit-sha>" (a full 40-character commit hash, not a branch or tag) and update it deliberately.

### MB103

**torch.load without weights_only=True** · default severity `high` · code

torch.load is built on pickle. Without weights_only=True a crafted checkpoint can execute arbitrary code. PyTorch 2.6 changed the default to True, but code that runs on older versions, or passes weights_only=False, remains exposed.

**Remediation:** Call torch.load(path, weights_only=True) explicitly and prefer safetensors for weights.

### MB104

**Unsafe deserialization API** · default severity `high` · code

pickle, dill, cloudpickle, joblib, shelve, pandas.read_pickle and numpy.load(allow_pickle=True) execute code embedded in the data they load. Loading a model or dataset file from an untrusted or unverified source with these APIs is equivalent to running a program from that source.

**Remediation:** Use a data-only format (safetensors, JSON, Parquet, ONNX), or verify the file's SHA-256 against a trusted value before loading it.

### MB105

**Keras unsafe deserialization enabled** · default severity `high` · code

load_model(..., safe_mode=False) or keras.config.enable_unsafe_deserialization() allows Lambda layers and other serialized Python code inside a Keras model file to run when the model is loaded.

**Remediation:** Keep safe_mode=True (the default) and replace Lambda layers with registered custom layer classes.

### MB106

**Unsafe YAML loading** · default severity `medium` · code

yaml.load without a safe loader and yaml.unsafe_load can construct arbitrary Python objects from configuration files, model cards or experiment definitions. yaml.full_load is less permissive but still broader than needed (reported as low).

**Remediation:** Use yaml.safe_load, or pass Loader=yaml.SafeLoader.

### MB107

**Model or data downloaded without integrity verification** · default severity `medium` · code

Downloading model or data files over the network without checking a known hash lets a compromised host, mirror or network path substitute the file before it is loaded or used for training.

**Remediation:** Verify a pinned SHA-256 after download (for example hash_prefix= or check_hash=True for torch.hub helpers, or hashlib), or fetch from a hub by commit SHA.

### MB108

**torch.hub.load executes repository code** · default severity `high` · code

torch.hub.load downloads a GitHub repository and runs its hubconf.py. Without a pinned ref, every run executes whatever the default branch contains at that moment. A pinned tag is reported as medium because tags can be moved.

**Remediation:** Pin the ref ('owner/repo:<commit-sha>'), review hubconf.py, or vendor the model definition and load weights only.

### MB109

**Dangerous deserialization enabled for a vector store** · default severity `high` · code

allow_dangerous_deserialization=True loads a pickled vector index (for example FAISS.load_local). Whoever can write that index file, or poison the pipeline that builds it, can execute code in the retrieval service.

**Remediation:** Only load indexes your own pipeline produced and stored in a write-protected location, verify their hash, or use a vector store that persists data without pickle.

### MB110

**safetensors explicitly disabled** · default severity `medium` · code

use_safetensors=False forces pickle-based weight files even when a safetensors version of the model is available.

**Remediation:** Remove use_safetensors=False (or set it to True) and publish safetensors weights.

### MB201

**Pickle artifact imports dangerous callables** · default severity `critical` · artifact

The pickle stream in this artifact references callables that can execute commands, spawn processes, open network connections, evaluate code or load further pickles. Loading the file runs them.

**Remediation:** Do not load this file. Obtain the artifact from a trusted source or regenerate it, and publish weights as safetensors.

### MB202

**Pickle artifact imports non-allowlisted callables** · default severity `medium` · artifact

The pickle references callables outside modelbom's allowlist of common tensor, container and framework types (or a global that cannot be resolved statically). They are not necessarily malicious, but each one is code that runs at load time.

**Remediation:** Review the listed imports. If they are expected (your own classes), suppress with a 'MB202:<glob>' line in .modelbomignore; otherwise treat the file as untrusted.

### MB203

**Pickle-based model format** · default severity `low` · artifact

This artifact uses a pickle-based format. No dangerous import was detected, but pickle formats can carry code and static analysis cannot prove a pickle safe.

**Remediation:** Convert weights to safetensors (or ONNX/GGUF for inference) and load them with a data-only loader.

### MB204

**Keras model contains a Lambda layer** · default severity `high` · artifact

Lambda layers serialize Python bytecode inside the model file. Loading with unsafe deserialization enabled, or with older Keras versions, executes it.

**Remediation:** Replace Lambda layers with registered custom layer classes and keep safe_mode=True.

### MB205

**Artifact could not be fully analyzed** · default severity `low` · artifact

The file is truncated, corrupt, compressed with an unsupported codec, or larger than the analysis limit, so modelbom could not inspect all of it.

**Remediation:** Inspect the artifact manually or raise --max-bytes, and treat it as untrusted until verified.

### MB206

**Artifact inventoried** · default severity `info` · artifact

Inventory record: the artifact was hashed and added to the AI-BOM, and static inspection found no issue. Shown in JSON output and with --verbose; never affects --fail-on.

**Remediation:** None required.

### MB207

**Chat template contains code-execution primitives** · default severity `high` · artifact

Chat templates are Jinja programs rendered at inference time. This template references Python internals (dunder attributes, the attr filter, escaped underscores or process APIs) of the kind used in template-engine sandbox escapes.

**Remediation:** Replace the template with a reviewed one from a trusted source, and render templates in a sandboxed environment with a current template engine.

### MB208

**Model directory requires custom code** · default severity `medium` · artifact

This config.json declares auto_map, so loading the model requires executing Python modules shipped with the model (trust_remote_code).

**Remediation:** Review the referenced modules and pin the revision, or use a natively supported architecture.

### MB301

**AI/ML dependency not pinned** · default severity `low` · dependency

The dependency is declared with a range or without a version, and no lock file or other manifest pins it. A new release, or a compromised one, is picked up automatically.

**Remediation:** Pin exact versions (==) or commit a lock file (uv.lock, poetry.lock, pdm.lock, Pipfile.lock) and install with hashes.

### MB302

**Known vulnerability in a pinned dependency** · default severity `high` · dependency

OSV.dev reports a published vulnerability for this exact package version (only checked with --online).

**Remediation:** Upgrade to a fixed version listed in the advisory.

### MB303

**Online vulnerability lookup failed** · default severity `info` · dependency

--online was requested but OSV.dev could not be queried, so known vulnerabilities were not checked.

**Remediation:** Check network access to api.osv.dev and re-run.
