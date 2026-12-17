"""safefs.scratch_dir: a temporary folder that a sandboxed app can write into.

Python 3.13+ on Windows gives a folder made by ``tempfile.mkdtemp`` (mode 0o700) an owner-only access list.
In the Windows sandbox of DeepSeek Harness the process then cannot write inside it, and every quick check
failed with a PermissionError (⚪ for the whole list, the 0.3.4 test).
"""
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib import safefs  # noqa: E402


class ScratchDirTest(unittest.TestCase):
    def test_gives_a_writable_folder_and_removes_it(self):
        with safefs.scratch_dir("uas-test-") as d:
            self.assertTrue(os.path.isdir(d))
            self.assertTrue(os.path.basename(d).startswith("uas-test-"))
            Path(d, "sub").mkdir()
            Path(d, "sub", "f.txt").write_bytes(b"x")
        self.assertFalse(os.path.exists(d))

    def test_removed_after_an_error_too(self):
        with self.assertRaises(ValueError):
            with safefs.scratch_dir("uas-test-") as d:
                Path(d, "f.txt").write_bytes(b"x")
                raise ValueError("boom")
        self.assertFalse(os.path.exists(d))

    def test_never_uses_mkdtemp(self):
        with mock.patch.object(tempfile, "mkdtemp", side_effect=AssertionError("mkdtemp used")):
            with safefs.scratch_dir("uas-test-") as d:
                self.assertTrue(os.path.isdir(d))

    def test_two_folders_never_share_a_name(self):
        with safefs.scratch_dir("uas-test-") as a, safefs.scratch_dir("uas-test-") as b:
            self.assertNotEqual(a, b)

    def test_windows_folder_gets_no_owner_only_mode(self):
        made = []
        real = os.mkdir

        def record(path, *args, **kwargs):
            made.append((args, kwargs))
            real(path)

        with mock.patch.object(safefs, "WINDOWS", True), mock.patch.object(safefs.os, "mkdir", record):
            with safefs.scratch_dir("uas-test-"):
                pass
        self.assertEqual(made, [((), {})])

    def test_elsewhere_the_folder_is_private(self):
        made = []
        real = os.mkdir

        def record(path, *args, **kwargs):
            made.append((args, kwargs))
            real(path)

        with mock.patch.object(safefs, "WINDOWS", False), mock.patch.object(safefs.os, "mkdir", record):
            with safefs.scratch_dir("uas-test-"):
                pass
        self.assertEqual(made, [((0o700,), {})])


class NoMkdtempInPluginTest(unittest.TestCase):
    def test_plugin_code_makes_temporary_folders_only_through_scratch_dir(self):
        lib = Path(safefs.__file__).resolve().parent
        bad = [str(p.relative_to(lib)) for p in lib.rglob("*.py") if p.name != "safefs.py"
               and re.search(r"\b(mkdtemp|TemporaryDirectory)\b", p.read_text(encoding="utf-8"))]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
