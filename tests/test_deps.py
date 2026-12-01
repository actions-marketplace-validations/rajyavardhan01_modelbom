import tempfile
import unittest
import urllib.error
from pathlib import Path

from modelbom.deps import (
    OSV_BATCH_URL,
    collect_dependencies,
    is_manifest,
    osv_findings,
    parse_pyproject,
    parse_requirement,
    parse_requirements_text,
)
from modelbom.models import Dependency, Severity
from tests import fixtures


class RequirementParsingTests(unittest.TestCase):
    def test_parse_requirement(self) -> None:
        self.assertEqual(parse_requirement("torch==2.4.1"), ("torch", "==2.4.1", "2.4.1", True))
        self.assertEqual(parse_requirement("Torch_Vision >= 0.18"), ("torch-vision", ">= 0.18", None, False))
        self.assertEqual(parse_requirement("transformers[torch]===4.44.0 ; python_version>'3.9'")[2], "4.44.0")
        self.assertFalse(parse_requirement("numpy==1.*")[3])
        name, _, _, pinned = parse_requirement("pkg @ git+https://example.com/pkg.git@0123456789abcdef")
        self.assertEqual((name, pinned), ("pkg", True))
        self.assertFalse(parse_requirement("pkg @ git+https://example.com/pkg.git")[3])

    def test_requirements_text(self) -> None:
        text = (
            "# comment\n"
            "-r base.txt\n"
            "--index-url https://example.com/simple\n"
            "torch==2.4.1 --hash=sha256:abc\n"
            "transformers>=4.40  # modelbom: ignore[MB301]\n"
            "datasets \\\n"
            "    ~=2.19\n"
            "-e git+https://example.com/x.git@0123456789abcdef#egg=xlib\n"
        )
        deps, includes, comments = parse_requirements_text(text, "requirements.txt")
        self.assertEqual(includes, ["base.txt"])
        self.assertEqual([d.name for d in deps], ["torch", "transformers", "datasets", "xlib"])
        self.assertTrue(deps[0].pinned)
        self.assertEqual(deps[2].specifier, "~=2.19")
        self.assertEqual(deps[2].line, 6)
        self.assertIn("modelbom: ignore", comments[5])

    def test_pyproject(self) -> None:
        text = """
[project]
name = "demo"
dependencies = ["torch>=2.0", "numpy==1.26.4"]
[project.optional-dependencies]
rag = ["langchain-community"]
[dependency-groups]
dev = ["pytest"]
[tool.poetry.dependencies]
python = "^3.11"
transformers = "4.44.0"
accelerate = { version = "^0.30" }
"""
        deps = {d.name: d for d in parse_pyproject(text, "pyproject.toml")}
        self.assertEqual(set(deps), {"torch", "numpy", "langchain-community", "pytest", "transformers", "accelerate"})
        self.assertTrue(deps["transformers"].pinned)
        self.assertFalse(deps["accelerate"].pinned)
        self.assertEqual(deps["torch"].line, 4)

    def test_is_manifest(self) -> None:
        for rel in ["requirements.txt", "requirements-dev.txt", "dev-requirements.txt", "requirements/base.txt",
                    "pyproject.toml", "uv.lock", "poetry.lock", "Pipfile", "Pipfile.lock", "constraints.txt"]:
            self.assertTrue(is_manifest(rel), rel)
        self.assertFalse(is_manifest("notes.txt"))


class CollectTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_mb301_and_includes(self) -> None:
        fixtures.write(self.root, "requirements.txt", "-r base.in\ntorch>=2.0\nrequests>=2\nnumpy==1.26.4\n")
        fixtures.write(self.root, "base.in", "transformers\n")
        deps, findings = collect_dependencies(self.root, ["requirements.txt"])
        self.assertEqual({d.name for d in deps}, {"torch", "requests", "numpy", "transformers"})
        flagged = sorted(f.details["package"] for f in findings if f.rule_id == "MB301")
        self.assertEqual(flagged, ["torch", "transformers"])  # requests is not ML, numpy is pinned

    def test_lock_file_satisfies_pin(self) -> None:
        fixtures.write(self.root, "pyproject.toml", '[project]\nname="x"\ndependencies=["torch>=2"]\n')
        fixtures.write(
            self.root,
            "uv.lock",
            'version = 1\n[[package]]\nname = "x"\nversion = "0.1"\nsource = { editable = "." }\n'
            '[[package]]\nname = "torch"\nversion = "2.4.1"\n',
        )
        deps, findings = collect_dependencies(self.root, ["pyproject.toml", "uv.lock"])
        self.assertEqual([f for f in findings if f.rule_id == "MB301"], [])
        self.assertIn(("torch", "2.4.1", "locked"), {(d.name, d.version, d.kind) for d in deps})
        self.assertNotIn("x", {d.name for d in deps})

    def test_suppressed_requirement(self) -> None:
        fixtures.write(self.root, "requirements.txt", "torch>=2.0  # modelbom: ignore[MB301]\n")
        _, findings = collect_dependencies(self.root, ["requirements.txt"])
        self.assertTrue(findings[0].suppressed)

    def test_bad_manifest(self) -> None:
        fixtures.write(self.root, "pyproject.toml", "this is = = not toml")
        _, findings = collect_dependencies(self.root, ["pyproject.toml"])
        self.assertEqual([f.rule_id for f in findings], ["MB100"])


class OsvTests(unittest.TestCase):
    def dep(self, name: str, version: str | None) -> Dependency:
        return Dependency(name, f"=={version}" if version else "", version, bool(version), "requirements.txt", 1, True)

    def test_osv_findings(self) -> None:
        calls = []

        def fake(url, payload):
            calls.append(url)
            if url == OSV_BATCH_URL:
                self.assertEqual(payload["queries"][0]["package"], {"name": "torch", "ecosystem": "PyPI"})
                return {"results": [{"vulns": [{"id": "GHSA-test-0001"}]}, {}]}
            return {
                "id": "GHSA-test-0001",
                "summary": "example issue",
                "aliases": ["CVE-2099-0001"],
                "database_specific": {"severity": "MODERATE"},
                "affected": [
                    {"package": {"name": "torch"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.6.0"}]}]}
                ],
            }

        findings = osv_findings([self.dep("torch", "2.4.1"), self.dep("numpy", "1.26.4"), self.dep("x", None)], fake)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f.rule_id, f.severity), ("MB302", Severity.MEDIUM))
        self.assertIn("CVE-2099-0001", f.message)
        self.assertEqual(f.details["fixed"], ["2.6.0"])
        self.assertEqual(len(calls), 2)

    def test_osv_failure(self) -> None:
        def broken(url, payload):
            raise urllib.error.URLError("offline")

        findings = osv_findings([self.dep("torch", "2.4.1")], broken)
        self.assertEqual([f.rule_id for f in findings], ["MB303"])

    def test_nothing_pinned(self) -> None:
        self.assertEqual(osv_findings([self.dep("torch", None)], lambda u, p: self.fail("called")), [])


if __name__ == "__main__":
    unittest.main()
