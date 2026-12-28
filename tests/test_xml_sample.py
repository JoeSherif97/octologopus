import os
import unittest
from pathlib import Path

import octologopus
from octologopus.detector import detect
from octologopus.sampler import sample_file
from octologopus.signatures import load_signatures

SIG_DIR = Path(octologopus.__file__).parent / "signatures"
SAMPLE = os.environ.get("OCTOLOGOPUS_XML_SAMPLE")


@unittest.skipUnless(SAMPLE, "set OCTOLOGOPUS_XML_SAMPLE to a real EVTX XML export to run")
class RealXmlTests(unittest.TestCase):
    def test_real_xml_export_is_identified_as_windows_evtx_xml(self):
        path = Path(SAMPLE)
        self.assertTrue(path.is_file(), f"sample not found: {path}")
        sample = sample_file(path)
        result = detect(load_signatures(SIG_DIR), sample.windows, warnings=sample.warnings)
        self.assertEqual(result.family, "windows", result.warnings)
        self.assertEqual(result.product, "evtx_xml")


if __name__ == "__main__":
    unittest.main()