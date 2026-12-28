import contextlib
import gzip
import io
import json
import tempfile
import unittest
from pathlib import Path

from octologopus.cli import main

SYSLOG = (
    b"Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure\n"
    b"Jun 14 15:16:02 combo su(pam_unix)[21416]: session opened for user root\n"
    b"Jun 14 15:16:03 combo kernel: usb 1-1: new high-speed USB device\n"
    b"Jun 14 15:16:04 combo sshd(pam_unix)[19940]: session closed for user root\n"
)
ZEEK = (
    b"#separator \\x09\n"
    b"#fields\tts\tuid\tid.orig_h\tid.resp_h\n"
    b"#types\ttime\tstring\taddr\taddr\n"
    b"1700000000.000000\tCabc1\t10.0.0.5\t10.0.0.9\n"
)


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliDetectionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _file(self, name, data):
        p = self.dir / name
        p.write_bytes(data)
        return p

    def test_syslog_file_is_identified(self):
        code, out, _ = run([str(self._file("auth.log", SYSLOG))])
        self.assertEqual(code, 0)
        self.assertIn("family=linux product=syslog", out)

    def test_zeek_file_is_identified(self):
        code, out, _ = run([str(self._file("conn.log", ZEEK))])
        self.assertEqual(code, 0)
        self.assertIn("family=network product=zeek", out)

    def test_gzip_gives_same_answer_as_plain(self):
        plain = self._file("auth.log", SYSLOG)
        zipped = self.dir / "auth.log.gz"
        with gzip.open(zipped, "wb") as fh:
            fh.write(SYSLOG)
        _, out_plain, _ = run([str(plain)])
        _, out_zipped, _ = run([str(zipped)])
        self.assertIn("family=linux product=syslog", out_zipped)
        self.assertEqual(
            out_plain.split(" file=")[0], out_zipped.split(" file=")[0]
        )

    def test_empty_file_is_unknown_with_warning(self):
        code, out, _ = run([str(self._file("empty.log", b""))])
        self.assertEqual(code, 0)
        self.assertIn("family=unknown", out)
        self.assertIn("warning: file is empty", out)

    def test_tiny_file_is_read_in_full_and_identified(self):
        line = b"Jun 14 15:16:01 combo sshd(pam_unix)[19939]: ok\n"
        code, out, _ = run([str(self._file("tiny.log", line))])
        self.assertEqual(code, 0)
        self.assertIn("family=linux product=syslog", out)
        self.assertIn("read in full", out)

    def test_json_output_is_valid_and_names_the_file(self):
        p = self._file("auth.log", SYSLOG)
        code, out, _ = run(["--json", str(p)])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["family"], "linux")
        self.assertEqual(data["product"], "syslog")
        self.assertEqual(data["file"], str(p))

    def test_verbose_shows_evidence(self):
        code, out, _ = run(["--verbose", str(self._file("auth.log", SYSLOG))])
        self.assertEqual(code, 0)
        self.assertIn("evidence:", out)

    def test_mixed_file_prints_mixed_format_warning(self):
        mixed = ZEEK + SYSLOG
        code, out, _ = run([str(self._file("mixed.log", mixed))])
        self.assertEqual(code, 0)
        self.assertIn("family=network", out)
        self.assertIn("warning: mixed formats", out)


if __name__ == "__main__":
    unittest.main()