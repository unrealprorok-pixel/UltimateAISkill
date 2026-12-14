import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS, run_cli, run_cli_raw


class CliTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)

    def test_doctor_reports_python_and_home(self):
        code, out = run_cli("doctor", env={"UAS_HOME": str(self.tmp)})
        self.assertEqual(code, 0)
        self.assertTrue(out["ok"])
        self.assertEqual(out["uas_home"], str(self.tmp))
        self.assertRegex(out["python"], r"^3\.\d+")

    def test_doctor_names_its_own_version(self):
        # the DeepSeek Harness test: asked which version is installed, the agent searched the files for it
        sys.path.insert(0, str(SCRIPTS))
        from uaslib import __version__
        _code, out = run_cli("doctor", env={"UAS_HOME": str(self.tmp)})
        self.assertEqual(out["version"], __version__)

    def test_output_is_utf8_even_with_cp1251_console(self):
        code, raw = run_cli_raw("doctor", "--echo", "Привет 🟢", env={"PYTHONIOENCODING": "cp1251"})
        self.assertIn("Привет 🟢", raw.decode("utf-8"))

    def test_unknown_command_returns_error_json(self):
        code, out = run_cli("nope")
        self.assertEqual(code, 1)
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"]["code"], "usage")

    def test_no_command_returns_usage_error(self):
        code, out = run_cli()
        self.assertEqual(code, 1)
        self.assertEqual(out["error"]["code"], "usage")


if __name__ == "__main__":
    unittest.main()
