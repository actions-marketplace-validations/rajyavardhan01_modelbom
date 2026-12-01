# Contributing to modelbom

Thanks for helping make AI supply chains safer.

## Development setup

modelbom has no runtime dependencies, so you can run it and its tests straight from a checkout:

```bash
PYTHONPATH=src python -m modelbom scan examples/vulnerable-app
PYTHONPATH=src python -m unittest discover -s tests -t .
```

With a virtual environment you can also use `pip install -e .` and `pytest`. Linting uses
[ruff](https://docs.astral.sh/ruff/): `ruff check .`

## Ground rules

- **Never load what you scan.** Code in `src/` must not import or call pickle, dill, joblib,
  torch or any other deserializer. `tests/test_safety.py` enforces this.
- **Stay dependency-free.** New runtime dependencies are not accepted; use the standard library.
- **Keep test data benign and generated.** Build hostile artifacts in temporary directories at
  test time (see `tests/fixtures.py`). Do not commit binary malicious files.
- **New rules** need: an entry in `src/modelbom/rules.py` with description, remediation and
  standard references; positive and negative tests; and a regenerated `docs/rules.md`
  (`PYTHONPATH=src python -m modelbom rules --format markdown`).

## Pull request checklist

- [ ] Tests added or updated, and `python -m unittest` passes
- [ ] `ruff check .` passes
- [ ] `CHANGELOG.md` updated under *Unreleased*
- [ ] Docs updated (`README.md`, `docs/rules.md`, `docs/methodology.md`) where behavior changed

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
