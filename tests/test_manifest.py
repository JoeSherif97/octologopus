import tempfile
import textwrap
import unittest
from pathlib import Path

from octologopus.manifest import (
    MANIFEST_NAME,
    ManifestError,
    read_manifest,
    verify_manifest,
    write_manifest,
)
from octologopus.signatures import load_signatures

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


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        (self.dir / "windows.yaml").write_text(VALID_ENTRY, encoding="utf-8")
        (self.dir / "linux.yaml").write_text("- id: x\n", encoding="utf-8")
        write_manifest(self.dir)

    def tearDown(self):
        self._tmp.cleanup()

    def test_unchanged_copy_passes(self):
        self.assertEqual(verify_manifest(self.dir), 2)

    def test_one_changed_byte_fails_and_names_the_file(self):
        target = self.dir / "windows.yaml"
        target.write_text(VALID_ENTRY.replace("1.0", "2.0"), encoding="utf-8")
        with self.assertRaises(ManifestError) as cm:
            verify_manifest(self.dir)
        self.assertIn("windows.yaml", str(cm.exception))
        self.assertIn("content changed", str(cm.exception))

    def test_unlisted_yaml_file_fails(self):
        (self.dir / "network.yaml").write_text("- id: y\n", encoding="utf-8")
        with self.assertRaises(ManifestError) as cm:
            verify_manifest(self.dir)
        self.assertIn("network.yaml", str(cm.exception))
        self.assertIn("not in the manifest", str(cm.exception))

    def test_deleted_listed_file_fails(self):
        (self.dir / "linux.yaml").unlink()
        with self.assertRaises(ManifestError) as cm:
            verify_manifest(self.dir)
        self.assertIn("linux.yaml", str(cm.exception))
        self.assertIn("missing", str(cm.exception))

    def test_regenerating_after_review_passes_again(self):
        (self.dir / "windows.yaml").write_text(VALID_ENTRY.replace("1.0", "2.0"), encoding="utf-8")
        with self.assertRaises(ManifestError):
            verify_manifest(self.dir)
        write_manifest(self.dir)
        self.assertEqual(verify_manifest(self.dir), 2)

    def test_write_without_signature_files_fails(self):
        empty = Path(tempfile.mkdtemp())
        try:
            with self.assertRaises(ManifestError):
                write_manifest(empty)
        finally:
            (empty / MANIFEST_NAME).unlink(missing_ok=True)
            empty.rmdir()

    def test_missing_manifest_fails(self):
        (self.dir / MANIFEST_NAME).unlink()
        with self.assertRaises(ManifestError) as cm:
            verify_manifest(self.dir)
        self.assertIn("manifest missing", str(cm.exception))

    def test_malformed_manifest_line_fails(self):
        (self.dir / MANIFEST_NAME).write_text("not-a-hash windows.yaml\n", encoding="utf-8")
        with self.assertRaises(ManifestError) as cm:
            read_manifest(self.dir)
        self.assertIn("malformed", str(cm.exception))

    def test_loader_refuses_tampered_rules(self):
        (self.dir / "linux.yaml").unlink()
        write_manifest(self.dir)
        (self.dir / "windows.yaml").write_text(VALID_ENTRY.replace("1.0", "9.9"), encoding="utf-8")
        with self.assertRaises(ManifestError):
            load_signatures(self.dir)


if __name__ == "__main__":
    unittest.main()