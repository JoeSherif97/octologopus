import unittest

from octologopus.detector import detect, score_signature
from octologopus.result import UNKNOWN
from octologopus.signatures import Signature

ELF = b"ElfFile\x00\x01"


def sig(checks):
    return Signature(id="t", family="windows", product="evtx", weight=1.0, checks=checks)


SCOPED_MAGIC = {"type": "magic", "offset": 0, "value": "ElfFile", "window": "start"}
UNSCOPED_MAGIC = {"type": "magic", "offset": 0, "value": "ElfFile"}


class WindowScopeTests(unittest.TestCase):
    def test_scoped_check_matches_its_own_window(self):
        data = {"start": ELF, "middle": b"junk", "end": b"junk"}
        result = detect([sig([SCOPED_MAGIC])], data)
        self.assertEqual(result.family, "windows")
        self.assertTrue(any("(start window)" in e for e in result.evidence))

    def test_scoped_check_ignores_match_in_other_window(self):
        data = {"start": b"junk", "middle": ELF, "end": b"junk"}
        result = detect([sig([SCOPED_MAGIC])], data)
        self.assertEqual(result.family, UNKNOWN)
        self.assertEqual(result.confidence, 0.0)

    def test_scoped_check_falls_back_to_full_for_small_files(self):
        data = {"full": ELF}
        result = detect([sig([SCOPED_MAGIC])], data)
        self.assertEqual(result.family, "windows")
        self.assertTrue(any("(full window)" in e for e in result.evidence))

    def test_scoped_check_without_its_window_is_reported_missing(self):
        scored = score_signature(sig([SCOPED_MAGIC]), {"middle": b"junk"})
        self.assertEqual(scored.fraction, 0.0)
        self.assertTrue(any("not available" in m for m in scored.missing))

    def test_unscoped_check_still_matches_any_window(self):
        data = {"start": b"junk", "middle": ELF, "end": b"junk"}
        result = detect([sig([UNSCOPED_MAGIC])], data)
        self.assertEqual(result.family, "windows")

    def test_unknown_window_name_raises(self):
        bad = {"type": "magic", "offset": 0, "value": "ElfFile", "window": "tail"}
        with self.assertRaises(ValueError):
            score_signature(sig([bad]), {"start": ELF})


if __name__ == "__main__":
    unittest.main()