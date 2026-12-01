import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from modelbom.artifacts import ArtifactOptions, inspect_artifact, is_candidate
from tests import fixtures


def rules(findings):
    return sorted(f.rule_id for f in findings)


class ArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.opts = ArtifactOptions()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def inspect(self, rel: str, content: bytes | str, opts: ArtifactOptions | None = None):
        path = fixtures.write(self.root, rel, content)
        return inspect_artifact(path, rel, opts or self.opts)

    def test_malicious_pickle(self) -> None:
        artifact, findings = self.inspect("model.pkl", fixtures.MALICIOUS_P4)
        self.assertEqual(rules(findings), ["MB201"])
        self.assertEqual(artifact.serialization, "pickle")
        self.assertEqual(artifact.details["dangerous_imports"], ["os.system"])
        self.assertEqual(
            artifact.sha256, hashlib.sha256(fixtures.MALICIOUS_P4).hexdigest()
        )

    def test_benign_pickle_gets_format_note(self) -> None:
        artifact, findings = self.inspect("enc.pkl", fixtures.ordered_dict_pickle())
        self.assertEqual(rules(findings), ["MB203"])

    def test_unknown_import(self) -> None:
        _, findings = self.inspect("custom.pickle", fixtures.custom_pickle())
        self.assertEqual(rules(findings), ["MB202"])

    def test_torch_zip_malicious(self) -> None:
        artifact, findings = self.inspect("pytorch_model.bin", fixtures.torch_zip(fixtures.MALICIOUS_P0))
        self.assertEqual(artifact.format, "pytorch-zip")
        self.assertEqual(rules(findings), ["MB201"])
        self.assertEqual(findings[0].details["member"], "archive/data.pkl")

    def test_torch_zip_benign(self) -> None:
        artifact, findings = self.inspect("model.pt", fixtures.torch_zip(fixtures.BENIGN_TORCH_P2))
        self.assertEqual(rules(findings), ["MB203"])
        self.assertEqual(artifact.details["members"], 3)

    def test_legacy_torch(self) -> None:
        data = fixtures.benign_pickle(2) + fixtures.MALICIOUS_P4 + b"\x00" * 64
        artifact, findings = self.inspect("old.pth", data)
        self.assertEqual(artifact.format, "pytorch-legacy")
        self.assertIn("MB201", rules(findings))

    def test_bin_that_is_not_a_model(self) -> None:
        artifact, findings = self.inspect("firmware.bin", b"\x7fELF" + b"\x00" * 32)
        self.assertIsNone(artifact)
        self.assertEqual(findings, [])

    def test_keras_lambda(self) -> None:
        _, findings = self.inspect("m.keras", fixtures.keras_zip(with_lambda=True))
        self.assertEqual(rules(findings), ["MB204"])
        artifact, findings = self.inspect("ok.keras", fixtures.keras_zip(with_lambda=False))
        self.assertEqual(rules(findings), ["MB206"])
        self.assertEqual(artifact.details["keras_version"], "3.8.0")

    def test_h5_lambda(self) -> None:
        _, findings = self.inspect("m.h5", fixtures.hdf5_with_lambda())
        self.assertEqual(rules(findings), ["MB204"])

    def test_safetensors(self) -> None:
        artifact, findings = self.inspect("model.safetensors", fixtures.safetensors_bytes())
        self.assertEqual(rules(findings), ["MB206"])
        self.assertEqual(artifact.details["tensors"], 2)
        self.assertEqual(artifact.details["parameters"], 6)
        self.assertEqual(artifact.details["metadata"], {"format": "pt"})
        self.assertEqual(artifact.serialization, "safe")

    def test_safetensors_truncated(self) -> None:
        _, findings = self.inspect("bad.safetensors", fixtures.safetensors_bytes(truncate=True))
        self.assertEqual(rules(findings), ["MB205"])
        _, findings = self.inspect("junk.safetensors", b"\xff" * 16)
        self.assertEqual(rules(findings), ["MB205"])

    def test_npy_object_dtype(self) -> None:
        _, findings = self.inspect("arr.npy", fixtures.npy_bytes("|O", fixtures.MALICIOUS_P4))
        self.assertEqual(rules(findings), ["MB201"])
        artifact, findings = self.inspect("ok.npy", fixtures.npy_bytes("<f4", b"\x00" * 4))
        self.assertEqual(rules(findings), ["MB206"])
        self.assertEqual(artifact.details["dtype"], "<f4")

    def test_gguf_template(self) -> None:
        artifact, findings = self.inspect(
            "m.gguf", fixtures.gguf_bytes("{{ messages.__class__.__mro__ }}")
        )
        self.assertEqual(rules(findings), ["MB207"])
        self.assertEqual(artifact.details["general"], {"general.architecture": "llama"})
        _, findings = self.inspect("ok.gguf", fixtures.gguf_bytes("{% for m in messages %}{{ m.content }}{% endfor %}"))
        self.assertEqual(rules(findings), ["MB206"])
        _, findings = self.inspect("bad.gguf", b"GGUF\x03\x00\x00\x00\x01")
        self.assertEqual(rules(findings), ["MB205"])

    def test_tokenizer_config_template(self) -> None:
        cfg = {"chat_template": [{"name": "default", "template": "{{ x|attr('__globals__') }}"}]}
        _, findings = self.inspect("tokenizer_config.json", json.dumps(cfg))
        self.assertEqual(rules(findings), ["MB207"])

    def test_hf_config_auto_map(self) -> None:
        cfg = {"model_type": "custom", "auto_map": {"AutoModel": "modeling_custom.CustomModel"}}
        artifact, findings = self.inspect("model/config.json", json.dumps(cfg))
        self.assertEqual(rules(findings), ["MB208"])
        self.assertEqual(artifact.kind, "config")

    def test_unrelated_config_json_ignored(self) -> None:
        artifact, findings = self.inspect("app/config.json", json.dumps({"port": 8080}))
        self.assertIsNone(artifact)
        self.assertEqual(findings, [])

    def test_joblib_compressed(self) -> None:
        _, findings = self.inspect("model.joblib", fixtures.zlib_joblib(fixtures.MALICIOUS_P4))
        self.assertEqual(rules(findings), ["MB201"])
        _, findings = self.inspect("lz.joblib", b"\x04\x22\x4d\x18" + b"\x00" * 16)
        self.assertEqual(rules(findings), ["MB205"])

    def test_size_limit(self) -> None:
        data = fixtures.benign_pickle(4) * 1
        big = data[:-1] + b"." + b"\x00" * 100
        _, findings = self.inspect("big.pkl", big, ArtifactOptions(max_bytes=8))
        self.assertIn("MB205", rules(findings))

    def test_dataset_and_onnx_inventory(self) -> None:
        artifact, findings = self.inspect("data/train.parquet", b"PAR1")
        self.assertEqual((artifact.kind, artifact.format), ("data", "parquet"))
        self.assertEqual(rules(findings), ["MB206"])
        artifact, _ = self.inspect("model.onnx", b"\x08\x07")
        self.assertEqual((artifact.kind, artifact.format), ("model", "onnx"))

    def test_no_hash(self) -> None:
        artifact, _ = self.inspect("x.pkl", fixtures.benign_pickle(), ArtifactOptions(hash_files=False))
        self.assertIsNone(artifact.sha256)

    def test_corrupt_zip(self) -> None:
        _, findings = self.inspect("broken.pt", b"PK\x03\x04" + b"\x00" * 20)
        self.assertEqual(rules(findings), ["MB205"])

    def test_is_candidate(self) -> None:
        self.assertTrue(is_candidate("a/b/model.safetensors"))
        self.assertTrue(is_candidate("tokenizer_config.json"))
        self.assertFalse(is_candidate("main.py"))


if __name__ == "__main__":
    unittest.main()
