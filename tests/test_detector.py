import unittest

from octologopus.detector import detect
from octologopus.result import UNKNOWN
from octologopus.signatures import Signature

MAGIC_ELF = {"type": "magic", "offset": 0, "value": "ElfFile"}
MAGIC_NOPE = {"type": "magic", "offset": 0, "value": "NOPE"}
ELF_DATA = {"start": b"ElfFile\x00\x01rest"}


def sig(sig_id, family, product, checks, weight=1.0, record=None):
    return Signature(
        id=sig_id,
        family=family,
        product=product,
        weight=weight,
        checks=checks,
        record=record,
    )


class DetectTests(unittest.TestCase):
    def test_clear_match_returns_family_and_product(self):
        result = detect([sig("win.evtx", "windows", "evtx", [MAGIC_ELF])], ELF_DATA)
        self.assertEqual(result.family, "windows")
        self.assertEqual(result.product, "evtx")
        self.assertEqual(result.confidence, 1.0)
        self.assertTrue(any("(start window)" in e for e in result.evidence))

    def test_weak_match_below_threshold_is_unknown(self):
        checks = [MAGIC_ELF, MAGIC_NOPE]
        result = detect([sig("win.evtx", "windows", "evtx", checks)], ELF_DATA)
        self.assertEqual(result.family, UNKNOWN)
        self.assertEqual(result.confidence, 0.5)
        self.assertTrue(any("below threshold" in w for w in result.warnings))

    def test_tie_between_candidates_is_unknown(self):
        data = {"start": b"abc\nxyz"}
        a = sig("a", "linux", "syslog", [{"type": "magic", "offset": 0, "value": "abc"}])
        b = sig("b", "network", "zeek", [{"type": "magic", "offset": 4, "value": "xyz"}])
        result = detect([a, b], data)
        self.assertEqual(result.family, UNKNOWN)
        self.assertTrue(any("tie" in w for w in result.warnings))

    def test_no_samples_is_unknown_with_warning(self):
        result = detect([sig("win.evtx", "windows", "evtx", [MAGIC_ELF])], {})
        self.assertEqual(result.family, UNKNOWN)
        self.assertIn("no samples to test", result.warnings)

    def test_no_signatures_is_unknown_with_warning(self):
        result = detect([], ELF_DATA)
        self.assertEqual(result.family, UNKNOWN)
        self.assertIn("no signatures loaded", result.warnings)

    def test_candidate_confidence_is_weighted_average(self):
        strong = sig("s1", "windows", "evtx", [MAGIC_ELF], weight=1.0)
        weak = sig("s2", "windows", "evtx", [MAGIC_NOPE], weight=3.0)
        result = detect([strong, weak], ELF_DATA)
        self.assertEqual(result.confidence, 0.25)
        self.assertEqual(result.family, UNKNOWN)

    def test_threshold_is_configurable(self):
        checks = [MAGIC_ELF, MAGIC_NOPE]
        result = detect(
            [sig("win.evtx", "windows", "evtx", checks)], ELF_DATA, threshold=0.5
        )
        self.assertEqual(result.family, "windows")
        self.assertEqual(result.confidence, 0.5)

    def test_missing_checks_are_reported(self):
        checks = [MAGIC_ELF, MAGIC_NOPE]
        result = detect(
            [sig("win.evtx", "windows", "evtx", checks)], ELF_DATA, threshold=0.5
        )
        self.assertTrue(any("not found" in m for m in result.missing))

    def test_match_in_any_window_counts(self):
        data = {"start": b"junk", "end": b"ElfFile\x00"}
        result = detect([sig("win.evtx", "windows", "evtx", [MAGIC_ELF])], data)
        self.assertEqual(result.family, "windows")
        self.assertTrue(any("(end window)" in e for e in result.evidence))

    def test_invalid_threshold_raises(self):
        with self.assertRaises(ValueError):
            detect([sig("win.evtx", "windows", "evtx", [MAGIC_ELF])], ELF_DATA, threshold=0)


if __name__ == "__main__":
    unittest.main()