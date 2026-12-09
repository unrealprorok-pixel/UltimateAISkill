"""Owner decision 2026-12-08 (after the tests on three computers): a Python that is too old says so in JSON instead
of a traceback, and a small script finds a Python that fits (the one Codex keeps for itself included) before
anything is installed."""
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS, UAS

FIND_SH = SCRIPTS / "find_python.sh"
FIND_CMD = SCRIPTS / "find_python.cmd"
CODEX_PY = (".cache", "codex-runtimes", "codex-primary-runtime", "dependencies", "python")

_OLD = ("import runpy, sys\n"
        "script = sys.argv[1]\n"
        "sys.version_info = (3, 9, 6, 'final', 0)\n"
        "sys.argv = [script, 'doctor']\n"
        "runpy.run_path(script, run_name='__main__')\n")


class OldPythonTest(unittest.TestCase):
    def test_an_old_python_gets_a_json_error_not_a_traceback(self):
        # macOS test: Apple's python3 3.9.6 ran doctor and crashed in uaslib with a TypeError
        proc = subprocess.run([sys.executable, "-I", "-c", _OLD, str(UAS)], capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        out = json.loads(proc.stdout.decode("utf-8"))
        self.assertIs(out["ok"], False)
        self.assertEqual(out["error"]["code"], "python_too_old")
        self.assertEqual(out["error"]["python"], "3.9.6")
        self.assertIn("3.10", out["error"]["message"])
        self.assertIn("find_python", out["error"]["message"])

    def test_the_version_is_checked_before_any_module_of_the_tool_is_imported(self):
        text = UAS.read_text("utf-8")
        self.assertLess(text.index("python_too_old"), text.index("from uaslib"))

    def test_the_entry_point_still_parses_on_old_pythons(self):
        # the check can only run if the old Python can read the file at all
        ast.parse(UAS.read_text("utf-8"), feature_version=(3, 6))


def _fake_python(path: Path, version: str, log: Path) -> None:
    """A stand-in for a Python: logs its arguments, answers --version, and leaves a mark when run bare."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(("#!/bin/sh\n"
                      "echo \"$*\" >> '%s'\n"
                      "if [ \"$#\" -eq 0 ]; then echo bare >> '%s'; exit 0; fi\n"
                      "[ \"$1\" = --version ] && echo 'Python %s'\n" % (log, log, version)).encode())
    path.chmod(0o755)


CODEX_TAIL = "/" + "/".join(CODEX_PY) + "/bin/python3"


@unittest.skipIf(shutil.which("sh") is None, "needs a POSIX shell (Git Bash on Windows)")
class FindPythonShellTest(unittest.TestCase):
    def run_finder(self, home: Path, bin_dir: Path):
        if os.name == "nt":  # Git Bash: its own tools (uname, cygpath) next to the stand-ins, nothing else
            tools = os.path.dirname(shutil.which("uname") or shutil.which("sh"))
            env = {"HOME": str(home), "PATH": os.pathsep.join([str(bin_dir), tools]),
                   "SYSTEMROOT": os.environ.get("SYSTEMROOT", "C:\\Windows")}
        else:  # only uname of the system: the machine's own Python (/usr/bin/python on Linux runners) stays out
            tools = Path(home).parent / "tools"
            tools.mkdir(exist_ok=True)
            os.symlink(shutil.which("uname"), tools / "uname")
            env = {"HOME": str(home), "PATH": "%s:%s" % (bin_dir, tools), "LC_ALL": "C"}
        proc = subprocess.run([shutil.which("sh"), str(FIND_SH)], capture_output=True, env=env, timeout=60)
        return proc.returncode, proc.stdout.decode("utf-8").splitlines()

    def test_an_old_python_on_path_is_told_apart_and_codex_python_is_found(self):
        # macOS Codex test: python3 was Apple's 3.9.6, the Codex app had its own 3.12
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            log = tmp / "calls.log"
            _fake_python(tmp / "bin" / "python3", "3.9.6", log)
            _fake_python(tmp.joinpath("home", *CODEX_PY, "bin", "python3"), "3.12.16", log)
            code, lines = self.run_finder(tmp / "home", tmp / "bin")
        self.assertEqual(code, 0, lines)
        self.assertIn("TOO_OLD 3.9.6 path python3", lines)
        found = [line for line in lines if line.startswith("FOUND ")]
        self.assertTrue(found[0].startswith("FOUND 3.12.16 codex /"), found)
        self.assertTrue(found[0].endswith(CODEX_TAIL), found)

    def test_a_python_on_path_that_fits_is_given_by_its_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            _fake_python(tmp / "bin" / "python3", "3.13.1", tmp / "calls.log")
            code, lines = self.run_finder(tmp / "home", tmp / "bin")
        self.assertEqual(code, 0)
        self.assertEqual(lines[0], "FOUND 3.13.1 path python3")

    def test_a_python_on_path_comes_before_the_one_of_codex(self):
        # by name on PATH first, so the usual permission rules for "python ... uas.py" still match
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            _fake_python(tmp / "bin" / "python", "3.12.3", tmp / "calls.log")
            _fake_python(tmp.joinpath("home", *CODEX_PY, "bin", "python3"), "3.12.16", tmp / "calls.log")
            code, lines = self.run_finder(tmp / "home", tmp / "bin")
        self.assertEqual(code, 0)
        self.assertEqual(lines[0], "FOUND 3.12.3 path python")
        self.assertTrue(lines[1].startswith("FOUND 3.12.16 codex /"), lines)

    def test_every_python_is_only_asked_for_its_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            log = tmp / "calls.log"
            _fake_python(tmp / "bin" / "python3", "3.9.6", log)
            _fake_python(tmp / "bin" / "python", "3.11.2", log)
            _fake_python(tmp.joinpath("home", *CODEX_PY, "bin", "python3"), "3.12.16", log)
            self.run_finder(tmp / "home", tmp / "bin")
            calls = log.read_text().splitlines()
        self.assertEqual(len(calls), 3, calls)
        self.assertEqual(set(calls), {"--version"})

    def test_a_program_that_is_no_python_gives_no_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            stub = tmp / "bin" / "python3"
            stub.parent.mkdir(parents=True)
            stub.write_bytes(b"#!/bin/sh\necho 'Python was not found; run without arguments to install'\nexit 9009\n")
            stub.chmod(0o755)
            code, lines = self.run_finder(tmp / "home", tmp / "bin")
        self.assertFalse([line for line in lines if line.endswith(" python3")], lines)


@unittest.skipUnless(os.name == "nt", "Windows command script test")
class FindPythonCmdTest(unittest.TestCase):
    def run_finder(self, env_extra):
        env = dict(os.environ)
        env.update(env_extra)
        proc = subprocess.run(["cmd.exe", "/d", "/c", str(FIND_CMD)], capture_output=True, env=env, timeout=120)
        return proc.returncode, proc.stdout.decode("utf-8", "replace").splitlines()

    def test_an_old_python_on_path_is_told_apart(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "python.cmd"
            stub.write_bytes(b"@echo Python 3.9.6\r\n")
            env = {"PATH": tmp + os.pathsep + os.environ.get("PATH", ""), "USERPROFILE": tmp, "LOCALAPPDATA": tmp}
            _code, lines = self.run_finder(env)
        self.assertIn("TOO_OLD 3.9.6 path python", lines)

    def test_codex_python_is_found(self):
        # a copy of a virtual environment's python.exe stands in for the Python the Codex app keeps for itself
        with tempfile.TemporaryDirectory() as tmp:
            venv = Path(tmp) / "venv"
            subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True, timeout=120)
            codex = Path(tmp).joinpath(*CODEX_PY)
            codex.mkdir(parents=True)
            shutil.copy2(venv / "Scripts" / "python.exe", codex / "python.exe")
            shutil.copy2(venv / "pyvenv.cfg", codex / "pyvenv.cfg")
            _code, lines = self.run_finder({"USERPROFILE": tmp, "LOCALAPPDATA": tmp})
        version = "%d.%d.%d" % sys.version_info[:3]
        self.assertIn("FOUND %s codex %s" % (version, codex / "python.exe"), lines)

    def test_the_script_never_runs_a_python_without_arguments(self):
        text = FIND_CMD.read_text("utf-8")
        self.assertIn("--version", text)
        for line in text.splitlines():
            low = line.lower()
            if "call " in low and "call :" not in low:  # a program is started only to ask its version
                self.assertIn("--version", line)

    def test_the_script_has_windows_line_ends(self):
        self.assertNotIn(b"\n", FIND_CMD.read_bytes().replace(b"\r\n", b""))


if __name__ == "__main__":
    unittest.main()
