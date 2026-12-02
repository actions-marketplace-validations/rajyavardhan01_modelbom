# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.4] - 2026-12-02

### Fixed

- Correct ORCID iD in the citation and Zenodo metadata.

## [0.1.3] - 2026-12-01

### Added

- Zenodo metadata (`.zenodo.json`): each release is archived with a DOI linked to the source article(s).

## [0.1.2] - 2026-12-01

### Changed

- GitHub Action: inputs reach the shell only through environment variables.
- CI installs its tools from hash-pinned requirement files; GitHub Actions are pinned by commit; CodeQL scanning added.

## [0.1.1] - 2026-12-01

### Changed

- README uses absolute links, so the demo, badges and links also work on PyPI.
- Release workflow: re-running a release updates it instead of failing.
- OpenSSF Scorecard workflow uses `scorecard-action` v2.6.0.
- `examples/safe-app` pins current releases with no known advisories.

## [0.1.0] - 2026-11-30

### Added

- Notebook scanning neutralises IPython magics and multi-line shell escapes before parsing.
- Syntax warnings raised by scanned code are no longer printed.
- MB301 reports unpinned ranges in `pyproject.toml` as `info` (library metadata) and keeps
  `low` for requirements files.

- `modelbom scan` with text, JSON and SARIF 2.1.0 output, `--fail-on` thresholds and documented exit codes.
- Source-code rules MB100–MB110 for Python files and Jupyter notebooks (`ast`-based, alias-aware).
- Artifact inspection for pickle, PyTorch (zip, TorchScript, legacy), joblib (zlib/gzip/bz2/xz), NumPy, Keras (`.keras`, `.h5`), safetensors, GGUF, ONNX, model configs, chat templates and dataset files (MB201–MB208).
- Static pickle analysis with `pickletools.genops` and a stack model that resolves `GLOBAL`, `INST` and `STACK_GLOBAL` (including memoized operands).
- Dependency parsing for requirements files, `pyproject.toml`, `Pipfile` and lock files; pinning rule MB301; optional OSV.dev lookups (MB302/MB303).
- Dependency graph and attack-path engine with eight path rules; Mermaid, DOT and JSON export (`modelbom graph`).
- CycloneDX 1.6 AI-BOM output (`modelbom bom`).
- Inline (`# modelbom: ignore[...]`) and `.modelbomignore` suppressions, including rule-scoped globs.
- Composite GitHub Action and pre-commit hook.

[Unreleased]: https://github.com/rajyavardhan01/modelbom/compare/v0.1.4...HEAD
[0.1.4]: https://github.com/rajyavardhan01/modelbom/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/rajyavardhan01/modelbom/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/rajyavardhan01/modelbom/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/rajyavardhan01/modelbom/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/rajyavardhan01/modelbom/releases/tag/v0.1.0
