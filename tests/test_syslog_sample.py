import os
import unittest
from pathlib import Path

import octologopus
from octologopus.detector import detect
from octologopus.sampler import sample_file
from octologopus.signatures import load_signatures

SIG_DIR = Path(octologopus.__file__).parent / "signatures"
SAMPLE = os.environ.get("OCTOLOGOPUS_SYSLOG_SAMPLE")


@unittest.skipUnless(SAMPLE, "set OCTOLOGOPUS_SYSLOG_SAMPLE to a real syslog file to run")
class RealSyslogTests(unittest.TestCase):
    def test_real_syslog_is_identified_as_linux(self):
        path = Path(SAMPLE)
        self.assertTrue(path.is_file(), f"sample not found: {path}")
        sample = sample_file(path)
        self.assertTrue(sample.windows, "sampler produced no windows")
        result = detect(load_signatures(SIG_DIR), sample.windows, warnings=sample.warnings)
        self.assertEqual(result.family, "linux", result.warnings)
        self.assertEqual(result.product, "syslog")


if __name__ == "__main__":
    unittest.main()