import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from octologopus import __version__
from octologopus.cli import main


class CliTests(unittest.TestCase):
    def test_version_flag_exits_zero(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as cm:
            main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn(__version__, out.getvalue())

    def test_no_argument_exits_two(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            main([])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("path is required", err.getvalue())

    def test_existing_file_prints_placeholder(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sample.log"
            target.write_text("hello\n", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main([str(target)])
        self.assertEqual(code, 0)
        self.assertIn("family=unknown", out.getvalue())

    def test_missing_file_returns_one(self):
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(err):
            code = main([str(Path(tmp) / "nope.log")])
        self.assertEqual(code, 1)
        self.assertIn("not a file", err.getvalue())


if __name__ == "__main__":
    unittest.main()