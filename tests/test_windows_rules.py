import unittest
from pathlib import Path

import octologopus
from octologopus.detector import detect
from octologopus.manifest import verify_manifest
from octologopus.result import UNKNOWN
from octologopus.signatures import load_signatures

SIG_DIR = Path(octologopus.__file__).parent / "signatures"


class WindowsRulesTests(unittest.TestCase):
    def test_windows_rules_are_loaded(self):
        sigs = load_signatures(SIG_DIR)
        ids = sorted(s.id for s in sigs)
        self.assertTrue({"windows.evtx.binary", "windows.evtx.xml"} <= set(ids))

    def test_committed_manifest_verifies(self):
        self.assertEqual(verify_manifest(SIG_DIR), len(list(SIG_DIR.glob('*.yaml'))))

    def test_binary_evtx_start_is_identified(self):
        windows = {"start": b"ElfFile\x00\x01\x02rest of header"}
        result = detect(load_signatures(SIG_DIR), windows)
        self.assertEqual(result.family, "windows")
        self.assertEqual(result.product, "evtx")
        self.assertEqual(result.confidence, 1.0)

    def test_xml_export_is_identified(self):
        xml = (
            b'<?xml version="1.0" encoding="utf-8"?>\n'
            b'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        )
        result = detect(load_signatures(SIG_DIR), {"start": xml})
        self.assertEqual(result.family, "windows")
        self.assertEqual(result.product, "evtx_xml")

    def test_plain_text_is_not_windows(self):
        result = detect(load_signatures(SIG_DIR), {"start": b"Jan 1 host sshd[1]: ok\n"})
        self.assertEqual(result.family, UNKNOWN)


if __name__ == "__main__":
    unittest.main()