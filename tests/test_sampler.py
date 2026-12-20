import gzip
import tempfile
import unittest
from pathlib import Path

from octologopus.sampler import sample_file

PATTERN = bytes(i % 251 for i in range(100_000))


class SamplerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_empty_file_has_no_windows_and_a_warning(self):
        p = self.dir / "empty.log"
        p.write_bytes(b"")
        s = sample_file(p)
        self.assertEqual(s.size, 0)
        self.assertEqual(s.windows, {})
        self.assertTrue(any("empty" in w for w in s.warnings))

    def test_small_file_is_read_in_full(self):
        data = b"line one\nline two\n"
        p = self.dir / "small.log"
        p.write_bytes(data)
        s = sample_file(p)
        self.assertEqual(s.windows, {"full": data})
        self.assertTrue(s.warnings)

    def test_large_file_gives_exact_start_middle_end(self):
        p = self.dir / "large.bin"
        p.write_bytes(PATTERN)
        w = 4096
        s = sample_file(p, window=w)
        middle = (len(PATTERN) - w) // 2
        self.assertEqual(s.size, len(PATTERN))
        self.assertEqual(s.windows["start"], PATTERN[:w])
        self.assertEqual(s.windows["middle"], PATTERN[middle:middle + w])
        self.assertEqual(s.windows["end"], PATTERN[-w:])
        self.assertEqual(s.warnings, [])

    def test_gzip_gives_same_windows_as_plain(self):
        plain = self.dir / "plain.log"
        plain.write_bytes(PATTERN)
        zipped = self.dir / "plain.log.gz"
        with gzip.open(zipped, "wb") as fh:
            fh.write(PATTERN)
        a = sample_file(plain, window=4096)
        b = sample_file(zipped, window=4096)
        self.assertFalse(a.compressed)
        self.assertTrue(b.compressed)
        self.assertEqual(a.windows, b.windows)
        self.assertEqual(a.size, b.size)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            sample_file(self.dir / "nope.log")

    def test_non_positive_window_raises(self):
        p = self.dir / "x.log"
        p.write_bytes(b"abc")
        with self.assertRaises(ValueError):
            sample_file(p, window=0)


if __name__ == "__main__":
    unittest.main()