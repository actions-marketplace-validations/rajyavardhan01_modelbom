import unittest

from modelbom.models import Severity
from modelbom.pickle_scan import analyze_pickle, classify, looks_like_pickle
from tests import fixtures


class ClassifyTests(unittest.TestCase):
    def test_dangerous(self) -> None:
        for module, name in [
            ("os", "system"),
            ("posix", "system"),
            ("subprocess", "Popen"),
            ("builtins", "eval"),
            ("__builtin__", "exec"),
            ("socket", "create_connection"),
            ("torch", "load"),
            ("torch.hub", "load"),
            ("pickle", "loads"),
            ("operator", "attrgetter"),
        ]:
            sev, _ = classify(module, name)
            self.assertEqual(sev, Severity.CRITICAL, f"{module}.{name}")

    def test_allowlisted(self) -> None:
        for module, name in [
            ("collections", "OrderedDict"),
            ("torch._utils", "_rebuild_tensor_v2"),
            ("torch", "FloatStorage"),
            ("numpy.core.multiarray", "_reconstruct"),
            ("builtins", "set"),
            ("datetime", "datetime"),
        ]:
            sev, _ = classify(module, name)
            self.assertIsNone(sev, f"{module}.{name}")

    def test_framework_and_unknown(self) -> None:
        self.assertEqual(classify("sklearn.linear_model", "LogisticRegression")[0], Severity.LOW)
        self.assertEqual(classify("_codecs", "encode")[0], Severity.LOW)
        self.assertEqual(classify("mypackage.models", "Thing")[0], Severity.MEDIUM)
        self.assertEqual(classify("functools", "partial")[0], Severity.MEDIUM)


class AnalyzeTests(unittest.TestCase):
    def test_protocol0_global(self) -> None:
        report = analyze_pickle(fixtures.MALICIOUS_P0)
        self.assertEqual([i.qualname for i in report.dangerous], ["os.system"])
        self.assertEqual(report.pickles, 1)
        self.assertGreaterEqual(report.calls, 1)

    def test_protocol4_stack_global_with_memo(self) -> None:
        report = analyze_pickle(fixtures.MALICIOUS_P4)
        self.assertEqual([i.qualname for i in report.dangerous], ["os.system"])
        self.assertEqual(report.protocol, 4)

    def test_builtins_eval(self) -> None:
        self.assertEqual([i.qualname for i in analyze_pickle(fixtures.EVAL_P4).dangerous], ["builtins.eval"])
        self.assertEqual(
            [i.qualname for i in analyze_pickle(fixtures.BUILTIN_P2).dangerous], ["__builtin__.exec"]
        )

    def test_benign(self) -> None:
        for data in (fixtures.benign_pickle(2), fixtures.benign_pickle(4), fixtures.benign_pickle(5)):
            report = analyze_pickle(data)
            self.assertEqual(report.imports, [])
            self.assertIsNone(report.error)

    def test_ordered_dict_allowlisted(self) -> None:
        for proto in (2, 4):
            report = analyze_pickle(fixtures.ordered_dict_pickle(proto))
            self.assertEqual([i.qualname for i in report.imports], ["collections.OrderedDict"])
            self.assertEqual(report.dangerous + report.unknown, [])

    def test_torch_state_dict(self) -> None:
        report = analyze_pickle(fixtures.BENIGN_TORCH_P2)
        self.assertEqual(report.dangerous + report.unknown, [])
        self.assertEqual(len(report.imports), 2)

    def test_unknown_class(self) -> None:
        report = analyze_pickle(fixtures.custom_pickle())
        self.assertEqual(len(report.unknown), 1)
        self.assertTrue(report.unknown[0].qualname.endswith("Custom"))

    def test_dynamic_stack_global(self) -> None:
        report = analyze_pickle(fixtures.DYNAMIC_P4)
        self.assertEqual(len(report.unknown), 1)
        self.assertEqual(report.unknown[0].module, "<dynamic>")

    def test_concatenated_pickles(self) -> None:
        report = analyze_pickle(fixtures.benign_pickle(2) + fixtures.MALICIOUS_P4)
        self.assertEqual(report.pickles, 2)
        self.assertEqual([i.qualname for i in report.dangerous], ["os.system"])

    def test_trailing_raw_data_is_ignored(self) -> None:
        report = analyze_pickle(fixtures.benign_pickle(2) + b"cos\nsystem\n" + b"\x00" * 32)
        self.assertEqual(report.pickles, 1)
        self.assertEqual(report.dangerous, [])

    def test_truncated_malicious_pickle_still_reported(self) -> None:
        report = analyze_pickle(fixtures.MALICIOUS_P0[:-1])
        self.assertEqual(report.pickles, 0)
        self.assertIsNotNone(report.error)
        self.assertEqual([i.qualname for i in report.dangerous], ["os.system"])

    def test_garbage(self) -> None:
        report = analyze_pickle(b"this is not a pickle")
        self.assertEqual(report.pickles, 0)
        self.assertIsNotNone(report.error)

    def test_looks_like_pickle(self) -> None:
        self.assertTrue(looks_like_pickle(b"\x80\x04"))
        self.assertFalse(looks_like_pickle(b"PK"))


if __name__ == "__main__":
    unittest.main()
