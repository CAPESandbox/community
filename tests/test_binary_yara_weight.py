"""Run with CAPEv2 on PYTHONPATH, using the signature from this checkout."""

import runpy
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "modules/signatures/all/binary_yara.py"
BinaryTriggeredYARA = runpy.run_path(str(MODULE))["BinaryTriggeredYARA"]


class BinaryYaraWeightTests(unittest.TestCase):
    def test_weight_threshold_and_evidence(self):
        for count in (0, 1, 2, 3, 4, 5):
            with self.subTest(count=count):
                hits = [{"name": f"rule_{i}"} for i in range(count)]
                sig = BinaryTriggeredYARA({"target": {"file": {"yara": hits}}})
                self.assertEqual(sig.run(), count > 0)
                self.assertEqual(sig.weight, 3 if count > 3 else 1)
                self.assertEqual(sig.severity, 3)
                self.assertEqual(sig.data, [{"Binary triggered YARA rule": hit["name"]} for hit in hits])
                if count > 1:
                    self.assertEqual(sig.description, "Binary file triggered multiple YARA rules")


if __name__ == "__main__":
    unittest.main()
