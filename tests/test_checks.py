import unittest

from octologopus.checks import CHECK_TYPES, run_check
from octologopus.signatures import KNOWN_CHECK_TYPES


class MagicCheckTests(unittest.TestCase):
    def test_matches_at_offset_zero(self):
        r = run_check({"type": "magic", "offset": 0, "value": "ElfFile"}, b"ElfFile\x00\x01")
        self.assertTrue(r.matched)

    def test_matches_at_offset(self):
        r = run_check({"type": "magic", "offset": 2, "value": "ElfFile"}, b"XXElfFile")
        self.assertTrue(r.matched)

    def test_absent_is_not_a_match(self):
        r = run_check({"type": "magic", "offset": 0, "value": "ElfFile"}, b"plain text")
        self.assertFalse(r.matched)

    def test_data_shorter_than_value_is_not_a_match(self):
        r = run_check({"type": "magic", "offset": 0, "value": "ElfFile"}, b"El")
        self.assertFalse(r.matched)


class LineRegexCheckTests(unittest.TestCase):
    DATA = b"alpha 1\nbeta 2\ngamma\n"

    def test_meets_ratio(self):
        r = run_check({"type": "line_regex", "pattern": r"\d", "min_ratio": 0.5}, self.DATA)
        self.assertTrue(r.matched)

    def test_below_ratio(self):
        r = run_check({"type": "line_regex", "pattern": r"\d", "min_ratio": 0.9}, self.DATA)
        self.assertFalse(r.matched)

    def test_no_lines_is_not_a_match(self):
        r = run_check({"type": "line_regex", "pattern": r"\d"}, b"")
        self.assertFalse(r.matched)
        self.assertIn("no lines", r.detail)


class HeaderLineCheckTests(unittest.TestCase):
    def test_header_found(self):
        data = b"#separator \\x09\n#fields\tts\tuid\n"
        r = run_check({"type": "header_line", "prefix": "#fields"}, data)
        self.assertTrue(r.matched)

    def test_header_absent(self):
        r = run_check({"type": "header_line", "prefix": "#fields"}, b"no header here\n")
        self.assertFalse(r.matched)


class FieldNamesCheckTests(unittest.TestCase):
    DATA = b"#fields\tts\tuid\tid.orig_h\n1\t2\t3\t4\n"

    def test_all_names_present(self):
        check = {"type": "field_names", "line_prefix": "#fields", "names": ["ts", "uid"]}
        self.assertTrue(run_check(check, self.DATA).matched)

    def test_one_name_missing_is_reported(self):
        check = {"type": "field_names", "line_prefix": "#fields", "names": ["ts", "ssl"]}
        r = run_check(check, self.DATA)
        self.assertFalse(r.matched)
        self.assertIn("ssl", r.detail)

    def test_no_prefix_line_is_not_a_match(self):
        check = {"type": "field_names", "line_prefix": "#fields", "names": ["ts"]}
        r = run_check(check, b"1\t2\t3\n")
        self.assertFalse(r.matched)


class DelimiterCheckTests(unittest.TestCase):
    DATA = b"a\tb\tc\nd\te\tf\ng\n"

    def test_meets_ratio(self):
        check = {"type": "delimiter", "character": "\t", "min_fields": 3, "min_ratio": 0.5}
        self.assertTrue(run_check(check, self.DATA).matched)

    def test_below_ratio(self):
        check = {"type": "delimiter", "character": "\t", "min_fields": 3, "min_ratio": 0.9}
        self.assertFalse(run_check(check, self.DATA).matched)


class RegistryTests(unittest.TestCase):
    def test_unknown_check_type_raises(self):
        with self.assertRaises(ValueError):
            run_check({"type": "telepathy"}, b"x")

    def test_registry_matches_loader_known_types(self):
        self.assertEqual(set(CHECK_TYPES), set(KNOWN_CHECK_TYPES))


if __name__ == "__main__":
    unittest.main()