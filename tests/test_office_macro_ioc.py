"""Run with CAPEv2 on PYTHONPATH, using the signature from this checkout."""

import runpy
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "modules/signatures/windows/office_macro_suspicious.py"
OfficeMacroIOC = runpy.run_path(str(MODULE))["OfficeMacroIOC"]


class OfficeMacroIOCTests(unittest.TestCase):
    def test_collects_file_indicators_once_in_order(self):
        rows = [("URL", "https://example.org/"), ["Domain", "example.org"]]
        office = {"Macro": {"Analysis": {"IOCs": rows}}}
        sig = OfficeMacroIOC({"target": {"category": "file", "file": {"office": office}}})
        self.assertTrue(sig.run())
        self.assertEqual(sig.data, [{"URL": "https://example.org/"}, {"Domain": "example.org"}])

    def test_ignores_missing_empty_and_non_file_evidence(self):
        office = {"Macro": {"Analysis": {"IOCs": [("Domain", "example.org")]}}}
        for target in (
            {},
            {"file": {"office": {"Macro": {"Analysis": {"IOCs": []}}}}},
            {"office": office},
            {"category": "url", "file": {"office": office}},
            {"category": "pcap", "file": {"office": office}},
        ):
            with self.subTest(target=target):
                sig = OfficeMacroIOC({"target": target})
                self.assertFalse(sig.run())
                self.assertEqual(sig.data, [])


if __name__ == "__main__":
    unittest.main()
