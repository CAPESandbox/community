"""Run with CAPEv2 on PYTHONPATH. Load signatures from this checkout."""

import runpy
import unittest
from pathlib import Path

SIGNATURES = Path(__file__).resolve().parents[1] / "modules" / "signatures"


def signature(path, name):
    return runpy.run_path(str(SIGNATURES / path))[name]


SimilarityMatch = signature("all/code_similarity.py", "SimilarityMatch")
SigmaEvents = signature("all/sigma_events.py", "SigmaEvents")
BinaryTriggeredYARA = signature("all/binary_yara.py", "BinaryTriggeredYARA")
RegistryCredentialStoreAccess = signature("windows/credential_dumping.py", "RegistryCredentialStoreAccess")


class SignatureInputTests(unittest.TestCase):
    def test_similarity_without_match(self):
        for section in (None, {}, {"by_sha256": "invalid"}, {"by_sha256": {"a": [{"family": "test", "similarity": 49}]}}):
            with self.subTest(section=section):
                self.assertFalse(SimilarityMatch({"similarity": section}).run())

    def test_similarity_deduplication_and_reset(self):
        match = {"family": "test", "similarity": 50}
        sig = SimilarityMatch({"similarity": {"by_sha256": {"a": [match, match]}}})
        self.assertTrue(sig.run())
        self.assertEqual(len(sig.data), 1)
        sig.results = {}
        self.assertFalse(sig.run())
        self.assertEqual(sig.data, [])

    def test_sigma_null_statistics(self):
        detection = {"level": "high", "title": "fixture"}
        sig = SigmaEvents({"sigma": {"detections": [detection], "statistics": None}})
        self.assertTrue(sig.run())
        self.assertEqual(sig.severity, 4)

    def test_null_sigma(self):
        self.assertFalse(SigmaEvents({"sigma": None}).run())

    def test_sigma_detection(self):
        detection = {"level": "high", "title": "test", "mitre_techniques": ["T1000"]}
        sig = SigmaEvents({"sigma": {"detections": [detection]}})
        self.assertTrue(sig.run())
        self.assertEqual((sig.severity, sig.ttps), (4, ["T1000"]))

    def test_missing_yara(self):
        for report in ({}, {"target": None}, {"target": {"file": None}}, {"target": {"file": {"yara": None}}}):
            with self.subTest(report=report):
                self.assertFalse(BinaryTriggeredYARA(report).run())

    def test_yara_detection(self):
        sig = BinaryTriggeredYARA({"target": {"file": {"yara": [{"name": "fixture"}]}}})
        self.assertTrue(sig.run())
        self.assertEqual(sig.data, [{"Binary triggered YARA rule": "fixture"}])

    def test_yara_partial_records(self):
        for entries in (({"name": "fixture"},), [None, {}, {"name": "fixture"}, {"name": None}]):
            with self.subTest(entries=entries):
                sig = BinaryTriggeredYARA({"target": {"file": {"yara": entries}}})
                self.assertTrue(sig.run())
                self.assertEqual(sig.data, [{"Binary triggered YARA rule": "fixture"}])
        self.assertFalse(BinaryTriggeredYARA({"target": {"file": {"yara": [None, {}]}}}).run())

    def test_registry_result_without_target(self):
        for match in ("fixture", None):
            with self.subTest(match=match):
                sig = RegistryCredentialStoreAccess({})
                sig.check_key = lambda **kwargs: match
                self.assertEqual(sig.run(), bool(match))
                self.assertEqual(sig.severity, 3)

    def test_registry_pdf_severity(self):
        sig = RegistryCredentialStoreAccess({"target": {"file": {"type": "PDF document"}}})
        sig.check_key = lambda **kwargs: "fixture"
        self.assertTrue(sig.run())
        self.assertEqual(sig.severity, 1)


if __name__ == "__main__":
    unittest.main()
