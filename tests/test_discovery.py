import os
import tempfile
import unittest
from pathlib import Path

from modelbom.discovery import iter_files, load_ignore, match_glob, parse_ignore_lines
from modelbom.scanner import scan
from tests import fixtures


class GlobTests(unittest.TestCase):
    def test_match_glob(self) -> None:
        self.assertTrue(match_glob("*.ckpt", "a/b/c.ckpt"))
        self.assertTrue(match_glob("data/", "data/raw/x.csv"))
        self.assertTrue(match_glob("raw/", "data/raw/x.csv"))
        self.assertTrue(match_glob("models/legacy/*.pkl", "models/legacy/a.pkl"))
        self.assertFalse(match_glob("models/legacy/*.pkl", "models/a.pkl"))
        self.assertTrue(match_glob("models/legacy", "models/legacy/a.pkl"))
        self.assertFalse(match_glob("", "x"))

    def test_parse_ignore(self) -> None:
        spec = parse_ignore_lines(["# comment", "data/  # raw data", "MB202:models/*.pkl", ""])
        self.assertEqual(spec.path_globs, ["data/"])
        self.assertEqual(spec.rule_globs, [("MB202", "models/*.pkl")])
        self.assertTrue(spec.suppresses("MB202", "models/a.pkl"))
        self.assertFalse(spec.suppresses("MB201", "models/a.pkl"))


class WalkTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_default_excludes_and_ignore_file(self) -> None:
        for rel in ["a.py", ".git/x.py", ".venv/lib/x.py", "node_modules/m.pkl", "data/raw/big.csv", "src/b.py"]:
            fixtures.write(self.root, rel, "x = 1\n")
        fixtures.write(self.root, ".modelbomignore", "data/\n")
        files = list(iter_files(self.root, load_ignore(self.root)))
        self.assertEqual(sorted(files), [".modelbomignore", "a.py", "src/b.py"])

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlinks_are_skipped(self) -> None:
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        fixtures.write(Path(outside.name), "secret.pkl", fixtures.MALICIOUS_P0)
        os.symlink(Path(outside.name) / "secret.pkl", self.root / "link.pkl")
        os.symlink(outside.name, self.root / "linkdir")
        self.assertEqual(list(iter_files(self.root, load_ignore(self.root))), [])

    def test_rule_scoped_suppression(self) -> None:
        fixtures.write(self.root, "models/custom.pkl", fixtures.custom_pickle())
        fixtures.write(self.root, ".modelbomignore", "MB202:models/*.pkl\n")
        result = scan(self.root)
        mb202 = [f for f in result.findings if f.rule_id == "MB202"]
        self.assertEqual(len(mb202), 1)
        self.assertTrue(mb202[0].suppressed)
        self.assertEqual(len(result.artifacts), 1)


if __name__ == "__main__":
    unittest.main()
