import os
import unittest
from pathlib import Path

import octologopus
from octologopus.detector import detect
from octologopus.sampler import sample_file
from octologopus.signatures import load_signatures

SIG_DIR = Path(octologopus.__file__).parent / "signatures"
SAMPLE = os.environ.get("OCTOLOGOPUS_ZEEK_SAMPLE")


@unittest.skipUnless(SAMPLE, "set OCTOLOGOPUS_ZEEK_SAMPLE to a real Zeek log to run")
class RealZeekTests(unittest.TestCase):
    def test_real_zeek_log_is_identified_as_network(self):
        path = Path(SAMPLE)
        self.assertTrue(path.is_file(), f"sample not found: {path}")
        sample = sample_file(path)
        self.assertTrue(sample.windows, "sampler produced no windows")
        result = detect(load_signatures(SIG_DIR), sample.windows, warnings=sample.warnings)
        self.assertEqual(result.family, "network", result.warnings)
        self.assertEqual(result.product, "zeek")


if __name__ == "__main__":
    unittest.main()