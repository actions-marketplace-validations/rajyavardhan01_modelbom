import json
import tempfile
import unittest
from pathlib import Path

from modelbom.graph import build_graph, build_links, to_dot, to_json, to_mermaid
from modelbom.scanner import scan
from tests import fixtures


class GraphAndPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def kinds(self, result) -> list[str]:
        return sorted(p.kind for p in result.attack_paths)

    def test_remote_code_on_load(self) -> None:
        fixtures.write(
            self.root,
            "train.py",
            "from transformers import AutoModel\n"
            "AutoModel.from_pretrained('acme/m', trust_remote_code=True)\n"
            "AutoModel.from_pretrained('acme/other')\n",
        )
        result = scan(self.root)
        self.assertEqual(self.kinds(result), ["remote-code-on-load"])
        path = result.attack_paths[0]
        self.assertEqual(path.id, "AP-1")
        self.assertEqual(path.severity.label, "critical")
        self.assertEqual([s.rule_id for s in path.steps], ["MB102", "MB101"])
        self.assertEqual(path.nodes, ["hf:acme/m@unpinned", "file:train.py"])

    def test_pinned_trust_remote_code_has_no_path(self) -> None:
        sha = "0123456789abcdef0123456789abcdef01234567"
        fixtures.write(
            self.root,
            "train.py",
            f"from transformers import AutoModel\nAutoModel.from_pretrained('acme/m', revision='{sha}', trust_remote_code=True)\n",
        )
        self.assertEqual(scan(self.root).attack_paths, [])

    def test_malicious_artifact_loaded(self) -> None:
        fixtures.write(self.root, "models/evil.pkl", fixtures.MALICIOUS_P4)
        fixtures.write(self.root, "app/serve.py", "import pickle\nwith open('../models/evil.pkl','rb') as f:\n    m = pickle.load(f)\n")
        result = scan(self.root)
        self.assertEqual(self.kinds(result), ["malicious-artifact-loaded"])
        self.assertEqual(result.attack_paths[0].severity.label, "critical")
        links = build_links(result)
        self.assertEqual([(lk.source, lk.target, lk.label) for lk in links], [("app/serve.py", "models/evil.pkl", "references")])

    def test_artifact_referenced_by_load_call(self) -> None:
        fixtures.write(self.root, "w/model.pt", fixtures.torch_zip(fixtures.MALICIOUS_P0))
        fixtures.write(self.root, "run.py", "import torch\nm = torch.load('w/model.pt', weights_only=True)\n")
        result = scan(self.root)
        links = build_links(result)
        self.assertEqual(links[0].label, "loads")
        self.assertEqual(self.kinds(result), ["malicious-artifact-loaded"])

    def test_unverified_download_and_dataset_and_index(self) -> None:
        fixtures.write(
            self.root,
            "dl.py",
            "import urllib.request, torch\n"
            "urllib.request.urlretrieve('https://example.com/w.pt', 'w.pt')\n"
            "torch.load('w.pt')\n",
        )
        fixtures.write(self.root, "data.py", "from datasets import load_dataset\nload_dataset('acme/reviews')\n")
        fixtures.write(
            self.root,
            "rag.py",
            "from langchain_community.vectorstores import FAISS\nFAISS.load_local('i', e, allow_dangerous_deserialization=True)\n",
        )
        fixtures.write(self.root, "hub.py", "import torch\ntorch.hub.load('acme/repo', 'm')\n")
        fixtures.write(
            self.root,
            "fetch.py",
            "from huggingface_hub import hf_hub_download\nimport torch\n"
            "p = hf_hub_download('acme/ckpt', 'model.bin')\ntorch.load(p)\n",
        )
        result = scan(self.root)
        self.assertEqual(
            self.kinds(result),
            [
                "dataset-poisoning",
                "poisoned-vector-index",
                "remote-hub-code",
                "unverified-download-deserialized",
                "upstream-file-swap-deserialized",
            ],
        )

    def test_suppressed_findings_do_not_form_paths(self) -> None:
        fixtures.write(self.root, "data.py", "from datasets import load_dataset\nload_dataset('acme/reviews')  # modelbom: ignore\n")
        self.assertEqual(scan(self.root).attack_paths, [])

    def test_vulnerable_dependency_imported(self) -> None:
        fixtures.write(self.root, "requirements.txt", "torch==2.4.1\n")
        fixtures.write(self.root, "app.py", "import torch\n")

        def fake(url, payload):
            if payload is not None:
                return {"results": [{"vulns": [{"id": "GHSA-x"}]}]}
            return {"id": "GHSA-x", "database_specific": {"severity": "HIGH"}}

        result = scan(self.root, online=True, http_json=fake)
        self.assertEqual(self.kinds(result), ["vulnerable-dependency-imported"])
        self.assertIn("(1 advisory)", result.attack_paths[0].title)

    def test_exports(self) -> None:
        fixtures.write(self.root, "models/evil.pkl", fixtures.MALICIOUS_P4)
        fixtures.write(self.root, "requirements.txt", "torch>=2\n")
        fixtures.write(
            self.root,
            "serve.py",
            'import pickle, torch\nfrom transformers import AutoModel\npickle.load(open("models/evil.pkl", "rb"))\n'
            'AutoModel.from_pretrained("acme/m", trust_remote_code=True)\n',
        )
        result = scan(self.root)
        graph = build_graph(result)
        self.assertIn("artifact:models/evil.pkl", graph.nodes)
        self.assertEqual(graph.nodes["artifact:models/evil.pkl"]["risk"], "critical")
        self.assertIn(("file:serve.py", "pkg:torch", "imports"), graph.edges)
        mermaid = to_mermaid(graph, result.attack_paths)
        self.assertTrue(mermaid.startswith("flowchart LR"))
        self.assertIn("-.->|AP-1|", mermaid)
        self.assertIn("class ", mermaid)
        dot = to_dot(graph, result.attack_paths)
        self.assertTrue(dot.startswith("digraph modelbom {"))
        self.assertIn('label="AP-1"', dot)
        payload = json.loads(to_json(graph, result.attack_paths))
        self.assertEqual(len(payload["attack_paths"]), len(result.attack_paths))
        self.assertTrue(any(e["label"] == "declares" for e in payload["edges"]))


if __name__ == "__main__":
    unittest.main()
