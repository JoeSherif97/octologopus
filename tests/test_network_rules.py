import unittest
from pathlib import Path

import octologopus
from octologopus.detector import detect
from octologopus.result import UNKNOWN
from octologopus.signatures import load_signatures

SIG_DIR = Path(octologopus.__file__).parent / "signatures"

ZEEK = (
    b"#separator \\x09\n"
    b"#set_separator\t,\n"
    b"#empty_field\t(empty)\n"
    b"#unset_field\t-\n"
    b"#path\tconn\n"
    b"#open\t2026-01-01-00-00-00\n"
    b"#fields\tts\tuid\tid.orig_h\tid.resp_h\n"
    b"#types\ttime\tstring\taddr\taddr\n"
    b"1700000000.000000\tCabc1\t10.0.0.5\t10.0.0.9\n"
    b"1700000001.000000\tCabc2\t10.0.0.6\t10.0.0.9\n"
)


class NetworkRulesTests(unittest.TestCase):
    def test_zeek_conn_log_is_identified(self):
        result = detect(load_signatures(SIG_DIR), {"start": ZEEK})
        self.assertEqual(result.family, "network")
        self.assertEqual(result.product, "zeek")
        self.assertEqual(result.confidence, 1.0)

    def test_missing_one_field_still_identified_with_lower_confidence(self):
        partial = ZEEK.replace(b"#fields\tts\tuid\tid.orig_h\tid.resp_h", b"#fields\tts\tuid\tid.orig_h", 1)
        result = detect(load_signatures(SIG_DIR), {"start": partial})
        self.assertEqual(result.family, "network")
        self.assertEqual(result.confidence, 0.75)

    def test_syslog_is_not_network(self):
        syslog = b"Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure\n"
        result = detect(load_signatures(SIG_DIR), {"start": syslog})
        self.assertNotEqual(result.family, "network")

    def test_evtx_bytes_are_not_network(self):
        result = detect(load_signatures(SIG_DIR), {"start": b"ElfFile\x00\x01\x02rest"})
        self.assertNotEqual(result.family, "network")

    def test_plain_text_is_unknown(self):
        result = detect(load_signatures(SIG_DIR), {"start": b"hello world\nnothing here\n"})
        self.assertEqual(result.family, UNKNOWN)


if __name__ == "__main__":
    unittest.main()