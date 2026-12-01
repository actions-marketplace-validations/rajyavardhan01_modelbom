import json
import tempfile
import unittest
from pathlib import Path

from modelbom.report import render_text, to_cyclonedx, to_dict, to_sarif
from modelbom.rules import all_rules
from modelbom.scanner import scan
from tests import fixtures


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        fixtures.write(root, "models/evil.pkl", fixtures.MALICIOUS_P4)
        fixtures.write(root, "models/model.safetensors", fixtures.safetensors_bytes())
        fixtures.write(root, "data/train.parquet", b"PAR1")
        fixtures.write(root, "requirements.txt", "torch>=2.0\nnumpy==1.26.4\n")
        fixtures.write(root, "uv.lock", '[[package]]\nname = "numpy"\nversion = "1.26.4"\n')
        fixtures.write(
            root,
            "train.py",
            "import torch\nfrom transformers import AutoModel\n"
            "AutoModel.from_pretrained('acme/m', trust_remote_code=True)\n"
            "torch.load('x.pt')  # modelbom: ignore[MB103]\n",
        )
        cls.result = scan(root)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_json(self) -> None:
        data = json.loads(json.dumps(to_dict(self.result), default=str))
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["tool"]["name"], "modelbom")
        self.assertEqual(data["summary"]["max_severity"], "critical")
        self.assertEqual(data["summary"]["suppressed"], 1)
        self.assertEqual(len(data["artifacts"]), 3)
        rule_ids = {f["rule_id"] for f in data["findings"]}
        self.assertTrue({"MB201", "MB101", "MB102", "MB301", "MB206"} <= rule_ids)
        self.assertTrue(all("fingerprint" in f and "references" in f for f in data["findings"]))

    def test_sarif(self) -> None:
        sarif = to_sarif(self.result)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertNotIn("MB206", rule_ids)
        results = run["results"]
        self.assertNotIn("MB206", {r["ruleId"] for r in results})
        by_rule = {r["ruleId"]: r for r in results}
        self.assertEqual(by_rule["MB201"]["level"], "error")
        self.assertEqual(by_rule["MB102"]["level"], "warning")
        self.assertEqual(by_rule["MB301"]["level"], "note")
        self.assertEqual(by_rule["MB103"]["suppressions"][0]["kind"], "inSource")
        for r in results:
            self.assertEqual(rule_ids[r["ruleIndex"]], r["ruleId"])
            self.assertIn("modelbom/v1", r["partialFingerprints"])
        self.assertEqual(by_rule["MB101"]["locations"][0]["physicalLocation"]["region"]["startLine"], 3)

    def test_cyclonedx(self) -> None:
        bom = to_cyclonedx(self.result, serial="urn:uuid:00000000-0000-4000-8000-000000000000", timestamp="2026-01-01T00:00:00Z")
        self.assertEqual((bom["bomFormat"], bom["specVersion"], bom["version"]), ("CycloneDX", "1.6", 1))
        refs = [c["bom-ref"] for c in bom["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        types = {c["bom-ref"]: c["type"] for c in bom["components"]}
        self.assertEqual(types["artifact:models/evil.pkl"], "machine-learning-model")
        self.assertEqual(types["artifact:data/train.parquet"], "data")
        self.assertEqual(types["hf:acme/m@unpinned"], "machine-learning-model")
        self.assertIn("pkg:pypi/numpy@1.26.4", refs)
        self.assertIn("pkg:pypi/torch", refs)
        evil = next(c for c in bom["components"] if c["bom-ref"] == "artifact:models/evil.pkl")
        self.assertEqual(evil["hashes"][0]["alg"], "SHA-256")
        self.assertEqual(len(evil["hashes"][0]["content"]), 64)
        dep_refs = set(bom["dependencies"][0]["dependsOn"])
        self.assertEqual(dep_refs, set(refs))
        affected = {a["ref"] for v in bom["vulnerabilities"] for a in v["affects"]}
        self.assertTrue(affected <= set(refs))
        self.assertIn("artifact:models/evil.pkl", affected)
        mb201 = next(v for v in bom["vulnerabilities"] if v["id"] == "MB201")
        self.assertEqual(mb201["ratings"][0]["severity"], "critical")
        self.assertEqual(mb201["cwes"], [502])

    def test_text(self) -> None:
        text = render_text(self.result)
        self.assertIn("CRITICAL", text)
        self.assertIn("MB201", text)
        self.assertIn("ATTACK PATHS", text)
        self.assertIn("1 suppressed", text)
        self.assertNotIn("MB206", text)
        self.assertNotIn("\033[", text)
        self.assertIn("MB206", render_text(self.result, verbose=True))
        self.assertIn("\033[", render_text(self.result, color=True))


class RuleCatalogTests(unittest.TestCase):
    def test_rule_ids_unique_and_documented(self) -> None:
        rules = all_rules()
        self.assertEqual(len({r.id for r in rules}), len(rules))
        for r in rules:
            self.assertTrue(r.title and r.description and r.remediation, r.id)
            for ref in r.owasp_llm:
                self.assertRegex(ref, r"^LLM(0[1-9]|10):2025$")
            for ref in r.owasp_agentic:
                self.assertRegex(ref, r"^ASI(0[1-9]|10):2026$")
            for ref in r.cwe:
                self.assertRegex(ref, r"^CWE-\d+$")
            for ref in r.atlas:
                self.assertRegex(ref, r"^AML\.T\d{4}(\.\d{3})?$")


if __name__ == "__main__":
    unittest.main()
