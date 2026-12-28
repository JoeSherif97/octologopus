import hashlib
import tempfile
import unittest
from pathlib import Path

import fetch_corpus as fc

CONTENT = b"Jun 14 15:16:01 combo sshd[1]: hello\n"
GOOD = hashlib.sha256(CONTENT).hexdigest()
ROW = (
    "| id | label | filename | url | sha256 | license |\n"
    "|---|---|---|---|---|---|\n"
    "| demo | linux/syslog | demo.log | https://example.org/demo.log | {sha} | free for research |\n"
)


def source(sha="pending"):
    return fc.Source(
        id="demo",
        label="linux/syslog",
        filename="demo.log",
        url="https://example.org/demo.log",
        sha256=sha,
        license="free",
    )


class Counter:
    def __init__(self, data):
        self.data = data
        self.calls = 0

    def __call__(self, url):
        self.calls += 1
        return self.data


class ParseTests(unittest.TestCase):
    def test_valid_row_is_parsed(self):
        rows = fc.parse_sources(ROW.format(sha="pending"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].id, "demo")
        self.assertEqual(rows[0].label, "linux/syslog")
        self.assertFalse(rows[0].pinned)

    def test_wrong_column_count_is_rejected(self):
        with self.assertRaises(fc.SourcesError):
            fc.parse_sources("| demo | linux/syslog | demo.log |\n")

    def test_bad_sha256_is_rejected(self):
        with self.assertRaises(fc.SourcesError) as cm:
            fc.parse_sources(ROW.format(sha="not-a-hash"))
        self.assertIn("sha256", str(cm.exception))

    def test_label_escaping_the_corpus_is_rejected(self):
        with self.assertRaises(fc.SourcesError):
            fc.parse_sources(ROW.format(sha="pending").replace("linux/syslog", "../escape"))

    def test_non_https_url_is_rejected(self):
        with self.assertRaises(fc.SourcesError):
            fc.parse_sources(ROW.format(sha="pending").replace("https://", "http://"))

    def test_file_with_no_sources_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SOURCES.md"
            path.write_text("# nothing listed\n", encoding="utf-8")
            with self.assertRaises(fc.SourcesError) as cm:
                fc.load_sources(path)
            self.assertIn("no sources listed", str(cm.exception))

    def test_duplicate_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SOURCES.md"
            path.write_text(
                ROW.format(sha="pending") + ROW.format(sha="pending"), encoding="utf-8"
            )
            with self.assertRaises(fc.SourcesError) as cm:
                fc.load_sources(path)
            self.assertIn("duplicate", str(cm.exception))

    def test_committed_sources_file_parses(self):
        rows = fc.load_sources()
        self.assertTrue(rows)


class FetchTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "corpus"
        self.dest = self.root / "linux/syslog/demo.log"

    def tearDown(self):
        self._tmp.cleanup()

    def test_pending_source_is_downloaded_and_hash_reported(self):
        out = fc.fetch_one(source("pending"), self.root, Counter(CONTENT))
        self.assertEqual(out.status, "unpinned")
        self.assertEqual(out.computed, GOOD)
        self.assertTrue(self.dest.is_file())

    def test_pinned_source_is_downloaded_then_skipped(self):
        first = Counter(CONTENT)
        self.assertEqual(fc.fetch_one(source(GOOD), self.root, first).status, "downloaded")
        second = Counter(CONTENT)
        self.assertEqual(fc.fetch_one(source(GOOD), self.root, second).status, "present")
        self.assertEqual(second.calls, 0)

    def test_checksum_mismatch_is_an_error_and_leaves_no_file(self):
        out = fc.fetch_one(source("0" * 64), self.root, Counter(CONTENT))
        self.assertEqual(out.status, "error")
        self.assertIn("mismatch", out.message)
        self.assertFalse(self.dest.exists())
        self.assertFalse(self.dest.with_name("demo.log.part").exists())

    def test_present_file_with_wrong_content_is_downloaded_again(self):
        self.dest.parent.mkdir(parents=True)
        self.dest.write_bytes(b"stale content")
        out = fc.fetch_one(source(GOOD), self.root, Counter(CONTENT))
        self.assertEqual(out.status, "downloaded")
        self.assertEqual(self.dest.read_bytes(), CONTENT)

    def test_download_failure_is_reported_not_raised(self):
        def broken(url):
            raise OSError("no route to host")

        out = fc.fetch_one(source(GOOD), self.root, broken)
        self.assertEqual(out.status, "error")
        self.assertIn("no route", out.message)


if __name__ == "__main__":
    unittest.main()