import unittest
from pathlib import Path

import octologopus
from octologopus.detector import detect
from octologopus.result import UNKNOWN
from octologopus.signatures import load_signatures

SIG_DIR = Path(octologopus.__file__).parent / "signatures"

SYSLOG = (
    b"Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; logname=\n"
    b"Jun 14 15:16:02 combo su(pam_unix)[21416]: session opened for user root\n"
    b"Jun 14 15:16:03 combo kernel: usb 1-1: new high-speed USB device\n"
    b"Jun 14 15:16:04 combo sshd(pam_unix)[19940]: session closed for user root\n"
    b"Jun 14 15:16:05 combo cron[2201]: (root) CMD (run-parts /etc/cron.hourly)\n"
)


class LinuxRulesTests(unittest.TestCase):
    def test_syslog_is_identified(self):
        result = detect(load_signatures(SIG_DIR), {"start": SYSLOG})
        self.assertEqual(result.family, "linux")
        self.assertEqual(result.product, "syslog")
        self.assertEqual(result.confidence, 1.0)

    def test_evtx_bytes_are_not_linux(self):
        result = detect(load_signatures(SIG_DIR), {"start": b"ElfFile\x00\x01\x02rest"})
        self.assertNotEqual(result.family, "linux")

    def test_zeek_header_is_not_linux(self):
        zeek = b"#separator \\x09\n#fields\tts\tuid\n1\tCabc\n"
        result = detect(load_signatures(SIG_DIR), {"start": zeek})
        self.assertNotEqual(result.family, "linux")

    def test_mostly_non_syslog_text_is_unknown(self):
        mixed = (
            b"Jun 14 15:16:01 combo sshd[1]: ok\n"
            b"this line is not syslog\n"
            b"nor is this one\n"
            b"or this\n"
            b"or this\n"
        )
        result = detect(load_signatures(SIG_DIR), {"start": mixed})
        self.assertEqual(result.family, UNKNOWN)

    def test_partial_first_line_in_a_window_is_tolerated(self):
        cut = b"ne sshd(pam_unix)[19939]: half a line at the window edge\n" + SYSLOG
        result = detect(load_signatures(SIG_DIR), {"middle": cut})
        self.assertEqual(result.family, "linux")


if __name__ == "__main__":
    unittest.main()