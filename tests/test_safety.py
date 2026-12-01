"""Guard rails on modelbom's own code: it must never load what it scans."""

import ast
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "modelbom"
_LOADER_MODULES = {"pickle", "_pickle", "cPickle", "dill", "cloudpickle", "marshal", "torch", "joblib", "shelve"}
_LOADER_ATTRS = {"load", "loads", "Unpickler", "open"}


class SelfSafetyTests(unittest.TestCase):
    def iter_trees(self):
        for path in sorted(SRC.rglob("*.py")):
            yield path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    def test_no_deserializer_imports(self) -> None:
        for path, tree in self.iter_trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    names = {(node.module or "").split(".")[0]}
                else:
                    continue
                self.assertFalse(names & _LOADER_MODULES, f"{path.name} imports {names & _LOADER_MODULES}")

    def test_no_loader_calls_or_eval(self) -> None:
        for path, tree in self.iter_trees():
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if isinstance(func, ast.Name):
                    self.assertNotIn(func.id, {"eval", "exec", "__import__"}, f"{path.name}:{node.lineno}")
                if (
                    isinstance(func, ast.Attribute)
                    and func.attr in _LOADER_ATTRS
                    and isinstance(func.value, ast.Name)
                    and func.value.id in _LOADER_MODULES
                ):
                    self.fail(f"{path.name}:{node.lineno} calls {func.value.id}.{func.attr}")


if __name__ == "__main__":
    unittest.main()
