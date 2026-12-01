# Methodology

modelbom implements the automated vulnerability discovery and exploit-pathway analysis described
in:

> R. Handa, "Securing the Intelligent Software Supply Chain: Vulnerability Detection and Exploit
> Pathways in AI-Integrated Systems," *Journal of Computational Analysis and Applications*,
> 34(12), 46–56, 2025. doi:10.48047/jocaaa.2025.34.12.06 ·
> <https://eudoxuspress.com/index.php/pub/article/view/4301>

The paper treats an AI-integrated system as both a computational and a cognitive artifact. Its
supply chain mixes ordinary code dependencies with trained models, data pipelines and
algorithmic decision components, and defending it requires inventory, dependency mapping and
attack-path reasoning across all of them. This page maps each part of the paper to what modelbom
does in v0.1.0. It also says plainly what is not implemented.

## 1. Architectural vulnerabilities → rule families

| Paper section | Concept | modelbom |
|---|---|---|
| *Multi-Layered Attack Surfaces* | Repositories host novel artifacts (model weights, training configurations, preprocessing pipelines) next to traditional code. Poisoning exploits the learner's dependence on data integrity. | Three rule families that scan code (`MB1xx`), artifacts (`MB2xx`) and dependency manifests (`MB3xx`) in one pass, so model files and the code that loads them are analyzed together. |
| *Upstream and Downstream Threats*: upstream | Compromised model repositories, malicious training datasets and tampered architectures. Trojaned networks behave normally until triggered. Pre-trained models and transfer learning import these risks. | `MB102` unpinned hub models/datasets · `MB101` `trust_remote_code` · `MB108` `torch.hub.load` · `MB208` `auto_map` custom code · `MB201`/`MB202` dangerous or unknown pickle imports · `MB204` Keras Lambda layers · `MB207` chat templates with code-execution primitives |
| *Upstream and Downstream Threats*: downstream | Integration points where AI components meet infrastructure: containerized inference, orchestration, CI pipelines that retrain models, and the pre/post-processing logic around them. | `MB103` `torch.load` without `weights_only` · `MB104` pickle-family loaders · `MB105` Keras unsafe mode · `MB106` unsafe YAML · `MB109` pickled vector indexes (`allow_dangerous_deserialization`) · `MB110` safetensors disabled |
| Table 1 | Attack categories in ML supply chains | Each rule carries OWASP LLM 2025 / OWASP Agentic 2026 / MITRE ATLAS / CWE references so findings can be grouped by attack category ([rules.md](rules.md)). |

**Not in scope for a static scanner:** detecting trojans by measuring classification cost or
activation anomalies (the paper's discussion of trojan detection requires executing the model)
and verifying privacy-preserving computation (homomorphic encryption, secure MPC, differential
privacy).

## 2. Automated vulnerability discovery → inventory, AI-BOM, graph

### Comprehensive Component Analysis

The paper calls for software composition analysis that catalogs "traditional libraries and AI
artifacts while tracking provenance and version histories", extended "beyond conventional
package managers to encompass model registries, dataset repositories, and configuration
management systems", including data provenance metadata.

| Requirement | Implementation |
|---|---|
| Catalog traditional libraries | `deps.py` parses requirements files (with `-r`/`-c` includes), PEP 621 / PEP 735 / Poetry `pyproject.toml`, `Pipfile`, and `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`. |
| Catalog AI artifacts | `artifacts.py` recognizes 20+ model, data and config formats and records format, size, SHA-256 and serialization class (`pickle`, `safe`, `code`). |
| Model registries / dataset repositories | `code_rules.py` records every literal hub reference (`from_pretrained`, `hf_hub_download`, `snapshot_download`, `load_dataset`, `pipeline`, sentence-transformers, LangChain HF embeddings, `torch.hub.load`) with its revision. |
| Provenance and versions | Pinning analysis (`MB102`, `MB108`, `MB301`); hashes for local artifacts; commit-SHA vs branch vs tag distinction. |
| Shareable inventory | `modelbom bom` emits a CycloneDX 1.6 AI-BOM: `machine-learning-model`, `data`, `file` and `library` components, purls, hashes, and a `vulnerabilities` section. |

### Dependency Mapping and Anomaly Detection

Dependency graph mining "captures code-level dependencies alongside data flow relationships,
model inheritance chains, and runtime service communication patterns" and identifies "critical
paths where single compromised components affect multiple downstream systems".

| Requirement | Implementation |
|---|---|
| Code-level dependencies | `imports` edges from source files to declared packages; `declares` edges from manifests. |
| Data-flow relationships (approximated statically) | `loads` / `downloads` edges from source files to hub models and datasets; `loads` / `references` edges from source files to local artifacts, found by matching string literals to artifact paths. |
| Critical paths | Node risk is the maximum severity of attached findings; attack paths (below) mark the chains that matter. |
| Export | `modelbom graph --format mermaid|dot|json`. |

**Not implemented yet:** the ML-based anomaly detection discussed in this section and in Table 2
(decision trees, SVMs, neural networks and ensembles over operational telemetry). v0.1.0 is
fully deterministic. A statistical anomaly model over artifact inventories across commits is on
the roadmap.

## 3. Exploit pathway analysis → attack-path engine

### Attack Graph Generation

The paper builds directed graphs where "nodes represent system states and edges denote state
transitions achieved through successful exploitation", with attacker capabilities modeled as
"preconditions and postconditions associated with each exploitable vulnerability". It also uses
path analysis to find "critical vulnerabilities whose elimination would sever multiple attack
paths".

`attack_paths.py` implements this as a small rule base. Each path rule states:

- **precondition**: the adversary capability that starts the chain (for example "can push to
  or take over the upstream repository");
- **steps**: the findings that must co-occur (each step is an edge enabled by a specific weakness);
- **postcondition / impact**: the resulting state (for example "arbitrary code execution in the
  process that runs `train.py`").

| Table 3 element | modelbom |
|---|---|
| System states (nodes) | graph nodes: files, artifacts, hub refs, packages |
| State transitions (edges) | `loads`, `downloads`, `references`, `imports`, `declares` |
| Attacker capabilities (pre/postconditions) | `precondition` and `impact` fields of each attack path |
| Critical vulnerabilities / prioritize defenses | attack-path severity ordering; each path lists the findings to remove to break it |

Path rules in v0.1.0:

| Kind | Preconditions (findings) | Postcondition |
|---|---|---|
| `remote-code-on-load` | `MB102` + `MB101` in the same call | code execution at load time |
| `malicious-artifact-loaded` | `MB201` / `MB204` / `MB207` artifact + code that loads or references it | embedded code runs when the code executes |
| `unverified-download-deserialized` | `MB107` + `MB103`/`MB104`/`MB105` in the same file | code execution via a substituted download |
| `upstream-file-swap-deserialized` | unpinned `hf_hub_download`/`snapshot_download` + unsafe loader in the same file | code execution after an upstream file swap |
| `dataset-poisoning` | `MB102` on a dataset | poisoned samples reach training |
| `poisoned-vector-index` | `MB109` | code execution in the retrieval service |
| `remote-hub-code` | `MB108` on a moving branch | repository code runs in-process |
| `vulnerable-dependency-imported` | `MB302` + a source file importing the package | known vulnerability reachable from code |

Suppressed findings never participate in attack paths.

### Simulation-Based Modeling

The paper's cyber-range and simulation-based validation, which executes attack scenarios in
controlled environments, is **out of scope** for modelbom, which is a static analyzer by design.
modelbom's JSON and graph output are meant to feed such exercises: an attack path is a ready-made
scenario to replay in an isolated environment.

## 4. Integration with development and deployment pipelines

The paper calls for CI security gates "validating code quality, model integrity, data
provenance, and dependency trustworthiness", executing automatically from commit to deployment.

| Requirement | Implementation |
|---|---|
| Automated gate | `modelbom scan --fail-on <level>` with documented exit codes |
| Code-scanning integration | SARIF 2.1.0 with `security-severity`, partial fingerprints and in-source suppressions |
| GitHub Actions | composite action (`action.yml`) that installs modelbom, scans and uploads SARIF |
| Developer workflow | `.pre-commit-hooks.yaml` |
| Model integrity / data provenance | artifact rules + hub pinning rules + AI-BOM hashes |
| Dependency trustworthiness | `MB301` pinning, optional `MB302` OSV lookups |

The multi-cloud orchestration concerns in Table 4 (identity federation, data transit, unified
monitoring) are infrastructure controls and outside modelbom's scope.
