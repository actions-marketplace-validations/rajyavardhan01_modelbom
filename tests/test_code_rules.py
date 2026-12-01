import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from modelbom.code_rules import scan_notebook_file, scan_python_source
from modelbom.models import Severity
from tests import fixtures


class CodeRuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def scan(self, source: str):
        return scan_python_source(textwrap.dedent(source), "app.py", self.root, self.root)

    def ids(self, source: str, *, include_suppressed: bool = False) -> list[str]:
        scan = self.scan(source)
        return sorted(f.rule_id for f in scan.findings if include_suppressed or not f.suppressed)

    # MB101
    def test_trust_remote_code(self) -> None:
        src = """
            from transformers import AutoModel
            m = AutoModel.from_pretrained("acme/model", revision="0123456789abcdef0123456789abcdef01234567", trust_remote_code=True)
        """
        self.assertEqual(self.ids(src), ["MB101"])
        self.assertEqual(self.ids('import x\nx.load(trust_remote_code=False)\n'), [])

    # MB102
    def test_unpinned_hub_model(self) -> None:
        scan = self.scan('from transformers import AutoTokenizer\nt = AutoTokenizer.from_pretrained("acme/tok")\n')
        self.assertEqual([f.rule_id for f in scan.findings], ["MB102"])
        self.assertEqual(scan.findings[0].severity, Severity.MEDIUM)
        self.assertEqual(scan.model_refs[0].name, "acme/tok")
        self.assertFalse(scan.model_refs[0].pinned)

    def test_pinned_and_branch_and_tag(self) -> None:
        sha = "0123456789abcdef0123456789abcdef01234567"
        self.assertEqual(self.ids(f'import transformers\ntransformers.AutoModel.from_pretrained("a/b", revision="{sha}")\n'), [])
        scan = self.scan('import transformers\ntransformers.AutoModel.from_pretrained("a/b", revision="main")\n')
        self.assertEqual(scan.findings[0].severity, Severity.MEDIUM)
        scan = self.scan('import transformers\ntransformers.AutoModel.from_pretrained("a/b", revision="v1.0")\n')
        self.assertEqual(scan.findings[0].severity, Severity.LOW)
        self.assertEqual(self.ids('import transformers\ntransformers.AutoModel.from_pretrained("a/b", revision=REV)\n'), [])

    def test_hub_variants(self) -> None:
        src = """
            from huggingface_hub import hf_hub_download, snapshot_download
            from datasets import load_dataset
            from sentence_transformers import SentenceTransformer
            from transformers import pipeline
            hf_hub_download(repo_id="acme/m", filename="model.safetensors")
            snapshot_download("acme/data", repo_type="dataset")
            load_dataset("acme/reviews")
            load_dataset("csv", data_files="x.csv")
            SentenceTransformer("acme/embedder")
            pipeline("text-classification", model="acme/clf")
        """
        scan = self.scan(src)
        self.assertEqual([f.rule_id for f in scan.findings], ["MB102"] * 5)
        kinds = {r.name: r.kind for r in scan.model_refs}
        self.assertEqual(kinds["acme/data"], "dataset")
        self.assertEqual(kinds["acme/reviews"], "dataset")

    def test_local_paths_are_not_hub_ids(self) -> None:
        (self.root / "outputs" / "final").mkdir(parents=True)
        src = """
            from transformers import AutoModel
            AutoModel.from_pretrained("./checkpoints/best")
            AutoModel.from_pretrained("/models/llm")
            AutoModel.from_pretrained("outputs/final")
            AutoModel.from_pretrained("output")
            AutoModel.from_pretrained(model_dir)
        """
        self.assertEqual(self.ids(src), [])
        self.assertEqual(self.ids('from transformers import AutoModel\nAutoModel.from_pretrained("gpt2")\n'), ["MB102"])

    def test_langchain_embeddings_revision(self) -> None:
        unpinned = 'from langchain_community.embeddings import HuggingFaceEmbeddings\nHuggingFaceEmbeddings(model_name="acme/e")\n'
        self.assertEqual(self.ids(unpinned), ["MB102"])
        pinned = (
            "from langchain_community.embeddings import HuggingFaceEmbeddings\n"
            'HuggingFaceEmbeddings(model_name="acme/e", model_kwargs={"revision": "0123456789abcdef0123456789abcdef01234567"})\n'
        )
        self.assertEqual(self.ids(pinned), [])

    # MB103
    def test_torch_load(self) -> None:
        self.assertEqual(self.ids('import torch\ntorch.load("x.pt")\n'), ["MB103"])
        self.assertEqual(self.ids('import torch as t\nt.load("x.pt", weights_only=False)\n'), ["MB103"])
        self.assertEqual(self.ids('from torch import load\nload("x.pt")\n'), ["MB103"])
        self.assertEqual(self.ids('import torch\ntorch.load("x.pt", weights_only=True)\n'), [])
        self.assertEqual(self.ids('import torch\ntorch.load("x.pt", weights_only=flag)\n'), [])

    # MB104
    def test_unsafe_deserialization(self) -> None:
        for src in [
            "import pickle\npickle.load(f)\n",
            "import pickle as p\np.loads(b)\n",
            "from pickle import loads\nloads(b)\n",
            "import dill\ndill.load(f)\n",
            "import joblib\njoblib.load('m.joblib')\n",
            "import pandas as pd\npd.read_pickle('df.pkl')\n",
            "import numpy as np\nnp.load('a.npy', allow_pickle=True)\n",
            "import shelve\nshelve.open('db')\n",
            "import pickle\npickle.Unpickler(f).load()\n",
        ]:
            self.assertIn("MB104", self.ids(src), src)
        self.assertEqual(self.ids("import numpy as np\nnp.load('a.npy')\n"), [])
        self.assertEqual(self.ids("import json\njson.load(f)\n"), [])

    # MB105
    def test_keras_safe_mode(self) -> None:
        self.assertEqual(self.ids("import keras\nkeras.models.load_model('m.keras', safe_mode=False)\n"), ["MB105"])
        self.assertEqual(self.ids("import tensorflow as tf\ntf.keras.models.load_model('m.keras', safe_mode=False)\n"), ["MB105"])
        self.assertEqual(self.ids("import keras\nkeras.config.enable_unsafe_deserialization()\n"), ["MB105"])
        self.assertEqual(self.ids("import keras\nkeras.models.load_model('m.keras')\n"), [])

    # MB106
    def test_yaml(self) -> None:
        self.assertEqual(self.ids("import yaml\nyaml.load(f)\n"), ["MB106"])
        self.assertEqual(self.ids("import yaml\nyaml.load(f, Loader=yaml.Loader)\n"), ["MB106"])
        self.assertEqual(self.ids("import yaml\nyaml.unsafe_load(f)\n"), ["MB106"])
        scan = self.scan("import yaml\nyaml.full_load(f)\n")
        self.assertEqual(scan.findings[0].severity, Severity.LOW)
        self.assertEqual(self.ids("import yaml\nyaml.load(f, Loader=yaml.SafeLoader)\n"), [])
        self.assertEqual(self.ids("import yaml\nyaml.safe_load(f)\n"), [])

    # MB107
    def test_unverified_download(self) -> None:
        self.assertEqual(self.ids("import requests\nrequests.get('https://cdn.example.com/m/model.safetensors')\n"), ["MB107"])
        self.assertEqual(self.ids("import urllib.request\nurllib.request.urlretrieve('https://x.example.com/w.bin?x=1', 'w.bin')\n"), ["MB107"])
        self.assertEqual(self.ids("import requests\nrequests.get('https://api.example.com/v1/items')\n"), [])
        self.assertEqual(self.ids("import torch\ntorch.hub.download_url_to_file('https://x.example.com/a.pt', 'a.pt')\n"), ["MB107"])
        self.assertEqual(self.ids("import torch\ntorch.hub.download_url_to_file('https://x.example.com/a.pt', 'a.pt', hash_prefix='abc')\n"), [])
        self.assertEqual(self.ids("import torch\ntorch.hub.load_state_dict_from_url('https://x.example.com/a.pt')\n"), ["MB107"])
        self.assertEqual(self.ids("import torch\ntorch.hub.load_state_dict_from_url('https://x.example.com/a.pt', check_hash=True)\n"), [])

    # MB108
    def test_torch_hub_load(self) -> None:
        scan = self.scan("import torch\ntorch.hub.load('acme/vision', 'resnet')\n")
        self.assertEqual([(f.rule_id, f.severity) for f in scan.findings], [("MB108", Severity.HIGH)])
        scan = self.scan("import torch\ntorch.hub.load('acme/vision:v2', 'resnet')\n")
        self.assertEqual([(f.rule_id, f.severity) for f in scan.findings], [("MB108", Severity.MEDIUM)])
        sha = "0123456789abcdef0123456789abcdef01234567"
        self.assertEqual(self.ids(f"import torch\ntorch.hub.load('acme/vision:{sha}', 'resnet')\n"), [])
        self.assertEqual(self.ids("import torch\ntorch.hub.load('./local', 'm', source='local')\n"), [])

    # MB109 / MB110
    def test_vector_store_and_safetensors(self) -> None:
        self.assertEqual(self.ids("from langchain_community.vectorstores import FAISS\nFAISS.load_local('i', e, allow_dangerous_deserialization=True)\n"), ["MB109"])
        self.assertEqual(self.ids("from langchain_community.vectorstores import FAISS\nFAISS.load_local('i', e)\n"), [])
        src = 'from transformers import AutoModel\nAutoModel.from_pretrained("a/b", revision="0123456789abcdef0123456789abcdef01234567", use_safetensors=False)\n'
        self.assertEqual(self.ids(src), ["MB110"])

    def test_suppression(self) -> None:
        src = "import torch\ntorch.load('x.pt')  # modelbom: ignore[MB103]\n"
        self.assertEqual(self.ids(src), [])
        self.assertEqual(self.ids(src, include_suppressed=True), ["MB103"])
        self.assertEqual(self.ids("import torch\ntorch.load('x.pt')  # modelbom: ignore\n"), [])
        self.assertEqual(self.ids("import torch\ntorch.load('x.pt')  # modelbom: ignore[MB104]\n"), ["MB103"])
        multi = """
            import torch
            torch.load(
                "x.pt",  # modelbom: ignore[MB103]
            )
        """
        self.assertEqual(self.ids(multi), [])

    def test_syntax_error(self) -> None:
        scan = self.scan("def broken(:\n")
        self.assertEqual([f.rule_id for f in scan.findings], ["MB100"])

    def test_load_sites_and_literals(self) -> None:
        scan = self.scan("import torch\ntorch.load('weights/a.pt')\nPATH = 'data/x.parquet'\n")
        site = scan.code_file.load_sites[0]
        self.assertEqual((site.call, site.rule_id, site.literals), ("torch.load", "MB103", ["weights/a.pt"]))
        self.assertIn(("data/x.parquet", 3), scan.code_file.literals)
        self.assertEqual(scan.code_file.imports, {"torch"})

    def test_notebook(self) -> None:
        nb = {
            "cells": [
                {"cell_type": "markdown", "source": ["# title"]},
                {"cell_type": "code", "source": ["import torch\n", "%matplotlib inline\n"]},
                {"cell_type": "code", "source": "state = torch.load('m.pt')\n!pip install x\n"},
                {"cell_type": "code", "source": "%%bash\necho hi\n"},
            ],
            "metadata": {},
            "nbformat": 4,
            "nbformat_minor": 5,
        }
        path = fixtures.write(self.root, "nb.ipynb", json.dumps(nb))
        scan = scan_notebook_file(path, "nb.ipynb", self.root)
        self.assertEqual([f.rule_id for f in scan.findings], ["MB103"])
        f = scan.findings[0]
        self.assertIsNone(f.line)
        self.assertEqual((f.details["cell"], f.details["cell_line"]), (3, 1))
        self.assertIn("cell 3", f.location)


if __name__ == "__main__":
    unittest.main()


class NotebookCleaningTests(unittest.TestCase):
    def test_shell_escape_with_continuations_and_indented_magic(self):
        from modelbom.code_rules import _clean_cell, _parse

        cell = (
            "!curl http://localhost/v1 \\\n"
            "  -H 'a: b' \\\n"
            "  -d '{}'\n"
            "if True:\n"
            "    %timeit x = 1\n"
            "import torch\n"
        )
        cleaned = _clean_cell(cell)
        _parse(cleaned)  # must not raise
        self.assertEqual(len(cleaned.splitlines()), len(cell.splitlines()))
        self.assertIn("import torch", cleaned)

    def test_scanned_code_warnings_are_silenced(self):
        import contextlib
        import io

        from modelbom.code_rules import _parse

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            _parse('x = "\\?"\n', "w.py")
        self.assertEqual(err.getvalue(), "")
