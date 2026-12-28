import os
import tempfile
import unittest
from pathlib import Path

import corpus_harness as ch

SYSLOG = (
    b"Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure\n"
    b"Jun 14 15:16:02 combo su(pam_unix)[21416]: session opened for user root\n"
    b"Jun 14 15:16:03 combo kernel: usb 1-1: new high-speed USB device\n"
)


class SyntheticCorpusTests(unittest.TestCase):
    """Always run. They use a temporary corpus, never the real one."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "corpus"
        (self.root / "linux" / "syslog").mkdir(parents=True)
        (self.root / "windows" / "evtx").mkdir(parents=True)
        self.good = self.root / "linux" / "syslog" / "auth.log"
        self.good.write_bytes(SYSLOG)
        self.mislabeled = self.root / "windows" / "evtx" / "fake.log"
        self.mislabeled.write_bytes(SYSLOG)
        (self.root / "SOURCES.md").write_text("# sources\n", encoding="utf-8")
        (self.root / "linux" / "syslog" / "partial.log.part").write_bytes(b"x")
        (self.root / "README.md").write_text("outside any label\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def test_discover_finds_only_labeled_samples(self):
        names = {p.name for p in ch.discover(self.root)}
        self.assertEqual(names, {"auth.log", "fake.log"})

    def test_missing_root_has_no_files(self):
        self.assertEqual(ch.discover(Path(self._tmp.name) / "nope"), [])

    def test_label_is_the_folder_path(self):
        self.assertEqual(ch.label_for(self.good, self.root), "linux/syslog")

    def test_correctly_labeled_sample_is_family_ok(self):
        case = ch.evaluate(self.good, self.root)
        self.assertTrue(case.family_ok)
        self.assertTrue(case.product_ok)
        self.assertFalse(case.confident_wrong)

    def test_mislabeled_sample_is_confident_wrong(self):
        case = ch.evaluate(self.mislabeled, self.root)
        self.assertFalse(case.family_ok)
        self.assertEqual(case.family, "linux")
        self.assertTrue(case.confident_wrong)

    def test_summary_counts_per_label(self):
        table = ch.summarize(ch.evaluate_all(self.root))
        self.assertEqual(table["linux/syslog"]["family_ok"], 1)
        self.assertEqual(table["windows/evtx"]["confident_wrong"], 1)


ENABLED = os.environ.get("OCTOLOGOPUS_RUN_CORPUS") == "1"


@unittest.skipUnless(ENABLED, "set OCTOLOGOPUS_RUN_CORPUS=1 to evaluate the real tests/corpus")
class RealCorpusTests(unittest.TestCase):
    def test_corpus_has_files(self):
        self.assertTrue(ch.discover(), "no corpus files found; run tests\\fetch_corpus.py first")

    def test_no_confident_wrong_family(self):
        wrong = [c for c in ch.evaluate_all() if c.confident_wrong]
        self.assertFalse(
            wrong,
            "\n".join(f"{c.path}: expected {c.expected_family}, got {c.family}" for c in wrong),
        )


if __name__ == "__main__":
    unittest.main()