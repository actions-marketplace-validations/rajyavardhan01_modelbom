import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from modelbom import __version__
from modelbom.cli import main
from tests import fixtures

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:  # argparse exits on usage errors
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_clean_directory_exits_zero(self) -> None:
        fixtures.write(self.root, "app.py", "print('hello')\n")
        code, out, _ = run("scan", str(self.root))
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_threshold(self) -> None:
        fixtures.write(self.root, "app.py", "import torch\ntorch.load('x.pt')\n")
        self.assertEqual(run("scan", str(self.root))[0], 1)
        self.assertEqual(run("scan", str(self.root), "--fail-on", "critical")[0], 0)
        self.assertEqual(run("scan", str(self.root), "--fail-on", "info")[0], 1)

    def test_inventory_never_fails(self) -> None:
        fixtures.write(self.root, "m.safetensors", fixtures.safetensors_bytes())
        self.assertEqual(run("scan", str(self.root), "--fail-on", "info")[0], 0)

    def test_usage_errors(self) -> None:
        self.assertEqual(run("scan", str(self.root / "missing"))[0], 2)
        self.assertEqual(run("scan", str(self.root), "--fail-on", "bogus")[0], 2)
        self.assertEqual(run()[0], 2)
        self.assertEqual(run("scan", str(self.root), "--max-bytes", "0")[0], 2)

    def test_formats_and_output_file(self) -> None:
        fixtures.write(self.root, "m.pkl", fixtures.MALICIOUS_P0)
        code, out, _ = run("scan", str(self.root), "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["summary"]["max_severity"], "critical")
        target = self.root / "out.sarif"
        code, out, _ = run("scan", str(self.root), "--format", "sarif", "-o", str(target))
        self.assertEqual(out, "")
        self.assertEqual(json.loads(target.read_text())["version"], "2.1.0")

    def test_bom_and_graph(self) -> None:
        fixtures.write(self.root, "m.safetensors", fixtures.safetensors_bytes())
        target = self.root / "aibom.cdx.json"
        self.assertEqual(run("bom", str(self.root), "-o", str(target))[0], 0)
        self.assertEqual(json.loads(target.read_text())["specVersion"], "1.6")
        for fmt, prefix in (("mermaid", "flowchart LR"), ("dot", "digraph"), ("json", "{")):
            code, out, _ = run("graph", str(self.root), "--format", fmt)
            self.assertEqual(code, 0)
            self.assertTrue(out.startswith(prefix), fmt)

    def test_exclude(self) -> None:
        fixtures.write(self.root, "vendor/m.pkl", fixtures.MALICIOUS_P0)
        self.assertEqual(run("scan", str(self.root), "--exclude", "vendor/")[0], 0)

    def test_rules_and_version(self) -> None:
        code, out, _ = run("rules")
        self.assertEqual(code, 0)
        self.assertIn("MB201", out)
        rules = json.loads(run("rules", "--format", "json")[1])
        self.assertTrue(any(r["id"] == "MB101" for r in rules))
        self.assertIn("| [MB101](#mb101) |", run("rules", "--format", "markdown")[1])
        self.assertEqual(run("version")[1].strip(), f"modelbom {__version__}")

    def test_examples(self) -> None:
        code, out, _ = run("scan", str(EXAMPLES / "vulnerable-app"), "--no-color")
        self.assertEqual(code, 1)
        self.assertIn("ATTACK PATHS", out)
        self.assertEqual(run("scan", str(EXAMPLES / "safe-app"))[0], 0)

    def test_single_file(self) -> None:
        path = fixtures.write(self.root, "one.py", "import pickle\npickle.loads(b)\n")
        self.assertEqual(run("scan", str(path))[0], 1)


if __name__ == "__main__":
    unittest.main()
