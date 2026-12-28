import unittest

from octologopus.detector import detect
from octologopus.signatures import Signature

NETWORK = Signature(
    id="network.zeek.tsv", family="network", product="zeek", weight=1.0,
    checks=[
        {"type": "header_line", "prefix": "#separator \\x09"},
        {"type": "header_line", "prefix": "#fields"},
        {"type": "header_line", "prefix": "#types"},
        {"type": "field_names", "line_prefix": "#fields", "separator": "\t",
         "names": ["ts", "uid", "id.orig_h", "id.resp_h"]},
    ],
)
LINUX = Signature(
    id="linux.syslog", family="linux", product="syslog", weight=1.0,
    checks=[{"type": "line_regex",
             "pattern": r"^[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \S+ \S+:\s",
             "min_ratio": 0.8}],
)
SIGS = [NETWORK, LINUX]

ZEEK_HEADER = (
    b"#separator \\x09\n"
    b"#set_separator\t,\n"
    b"#empty_field\t(empty)\n"
    b"#unset_field\t-\n"
    b"#path\tconn\n"
    b"#fields\tts\tuid\tid.orig_h\tid.resp_h\n"
    b"#types\ttime\tstring\taddr\taddr\n"
)
ZEEK_ROWS = b"1700000000.0\tCabc1\t10.0.0.5\t10.0.0.9\n" * 8
SYSLOG_LINES = "".join(
    f"Jun 14 15:16:0{i} combo sshd[{1000 + i}]: session opened\n" for i in range(8)
).encode()


def mixed_mentions(result, family):
    return [w for w in result.warnings if w.startswith("mixed formats") and family in w]


class MixedFormatTests(unittest.TestCase):
    def test_zeek_header_with_syslog_lines_warns_about_linux(self):
        result = detect(SIGS, {"start": ZEEK_HEADER + SYSLOG_LINES})
        self.assertEqual(result.family, "network")
        self.assertEqual(len(mixed_mentions(result, "linux/syslog")), 1)

    def test_pure_zeek_has_no_mixed_warning(self):
        result = detect(SIGS, {"start": ZEEK_HEADER + ZEEK_ROWS})
        self.assertEqual(result.family, "network")
        self.assertEqual(mixed_mentions(result, "linux"), [])

    def test_pure_syslog_has_no_mixed_warning(self):
        result = detect(SIGS, {"start": SYSLOG_LINES})
        self.assertEqual(result.family, "linux")
        self.assertEqual(mixed_mentions(result, "network"), [])

    def test_mixed_threshold_is_respected(self):
        result = detect(SIGS, {"start": ZEEK_HEADER + SYSLOG_LINES}, mixed_threshold=0.9)
        self.assertEqual(result.family, "network")
        self.assertEqual(mixed_mentions(result, "linux"), [])

    def test_invalid_mixed_threshold_raises(self):
        with self.assertRaises(ValueError):
            detect(SIGS, {"start": SYSLOG_LINES}, mixed_threshold=0)


if __name__ == "__main__":
    unittest.main()