import unittest

import fetch_corpus as fc

HASH = "a" * 64
OTHER = "b" * 64
PENDING_ROW = "| demo | linux/syslog | demo.log | https://example.org/demo.log | pending | free |"
PINNED_ROW = (
    "| other | linux/syslog | other.log | https://example.org/other.log | "
    + OTHER
    + " | free |"
)


class PinTests(unittest.TestCase):
    def test_pending_row_gets_the_hash_and_other_pending_rows_stay(self):
        text = PENDING_ROW + "\n" + PENDING_ROW.replace("demo", "second") + "\n"
        out = fc.pin_rows(text, {"demo": HASH})
        self.assertIn(f"| demo | linux/syslog | demo.log | https://example.org/demo.log | {HASH} | free |", out)
        self.assertIn("| second |", out)
        self.assertEqual(out.count("pending"), 1)

    def test_pinned_row_is_untouched(self):
        text = PINNED_ROW + "\n"
        self.assertEqual(fc.pin_rows(text, {"other": HASH}), text)

    def test_line_endings_are_kept(self):
        text = PENDING_ROW + "\r\n# note\r\n"
        out = fc.pin_rows(text, {"demo": HASH})
        self.assertTrue(out.endswith("# note\r\n"))
        self.assertIn(HASH, out)


if __name__ == "__main__":
    unittest.main()