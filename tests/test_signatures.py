import tempfile
import textwrap
import unittest
from pathlib import Path

from octologopus.manifest import write_manifest
from octologopus.signatures import SignatureError, load_signatures

VALID_ENTRY = textwrap.dedent("""\
    - id: test.evtx.magic
      family: windows
      product: evtx
      checks:
        - type: magic
          offset: 0
          value: "ElfFile"
      weight: 1.0
    """)


class SignatureLoaderTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _load(self):
        if any(self.dir.glob('*.yaml')):
            write_manifest(self.dir)
        return load_signatures(self.dir)

    def _write(self, name, text):
        (self.dir / name).write_text(text, encoding="utf-8")

    def test_loads_valid_entry(self):
        self._write("windows.yaml", VALID_ENTRY)
        (sig,) = self._load()
        self.assertEqual(sig.id, "test.evtx.magic")
        self.assertEqual(sig.family, "windows")
        self.assertEqual(sig.product, "evtx")
        self.assertEqual(sig.weight, 1.0)
        self.assertEqual(len(sig.checks), 1)
        self.assertIsNone(sig.record)
        self.assertEqual(sig.source, "windows.yaml")

    def test_record_is_kept_when_given(self):
        self._write("w.yaml", VALID_ENTRY + "  record: sysmon.1\n")
        (sig,) = self._load()
        self.assertEqual(sig.record, "sysmon.1")

    def test_missing_directory_fails(self):
        with self.assertRaises(SignatureError):
            load_signatures(self.dir / "nope")

    def test_empty_directory_fails(self):
        with self.assertRaises(SignatureError) as cm:
            self._load()
        self.assertIn("no signature files", str(cm.exception))

    def test_empty_file_fails(self):
        self._write("empty.yaml", "")
        with self.assertRaises(SignatureError) as cm:
            self._load()
        self.assertIn("empty.yaml", str(cm.exception))

    def test_top_level_must_be_a_list(self):
        self._write("bad.yaml", "id: x\nfamily: windows\n")
        with self.assertRaises(SignatureError) as cm:
            self._load()
        self.assertIn("list of entries", str(cm.exception))

    def test_invalid_yaml_fails(self):
        self._write("broken.yaml", "- id: [unclosed\n")
        with self.assertRaises(SignatureError) as cm:
            self._load()
        self.assertIn("broken.yaml", str(cm.exception))

    def test_missing_required_key_names_file_and_entry(self):
        text = VALID_ENTRY.replace("  weight: 1.0\n", "")
        self._write("w.yaml", text)
        with self.assertRaises(SignatureError) as cm:
            self._load()
        self.assertIn("w.yaml", str(cm.exception))
        self.assertIn("weight", str(cm.exception))

    def test_unknown_check_type_fails(self):
        self._write("w.yaml", VALID_ENTRY.replace("type: magic", "type: telepathy"))
        with self.assertRaises(SignatureError) as cm:
            self._load()
        self.assertIn("telepathy", str(cm.exception))

    def test_non_positive_weight_fails(self):
        self._write("w.yaml", VALID_ENTRY.replace("weight: 1.0", "weight: 0"))
        with self.assertRaises(SignatureError):
            self._load()

    def test_boolean_weight_is_rejected(self):
        self._write("w.yaml", VALID_ENTRY.replace("weight: 1.0", "weight: true"))
        with self.assertRaises(SignatureError):
            self._load()

    def test_typo_in_key_name_is_rejected(self):
        self._write("w.yaml", VALID_ENTRY.replace("weight:", "wieght:"))
        with self.assertRaises(SignatureError) as cm:
            self._load()
        self.assertIn("unknown key", str(cm.exception))

    def test_empty_checks_list_fails(self):
        text = textwrap.dedent("""\
            - id: test.empty
              family: windows
              product: evtx
              checks: []
              weight: 1.0
            """)
        self._write("w.yaml", text)
        with self.assertRaises(SignatureError):
            self._load()

    def test_duplicate_id_across_files_fails(self):
        self._write("a.yaml", VALID_ENTRY)
        self._write("b.yaml", VALID_ENTRY)
        with self.assertRaises(SignatureError) as cm:
            self._load()
        self.assertIn("duplicate id", str(cm.exception))

    def test_files_are_loaded_in_name_order(self):
        self._write("b.yaml", VALID_ENTRY.replace("test.evtx.magic", "second"))
        self._write("a.yaml", VALID_ENTRY.replace("test.evtx.magic", "first"))
        ids = [s.id for s in self._load()]
        self.assertEqual(ids, ["first", "second"])


if __name__ == "__main__":
    unittest.main()