"""The sign-in to GitHub that the agent offers (owner decision 2026-12-13): `sign-in`, `sign-out` and what `doctor`
says about it. Nothing here starts the real GitHub CLI, opens a browser or uses the network."""
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS, FakeHttp, load_cli, run_cli_inproc

sys.path.insert(0, str(SCRIPTS))
from uaslib import github_login as login, http as uhttp, procrun  # noqa: E402
from uaslib.http import HttpError  # noqa: E402

EXE = "gh.exe" if os.name == "nt" else "gh"
SIGNED_IN = "github.com:\n    git_protocol: https\n    users:\n        someone:\n    user: someone\n"
# A stand-in for `gh auth login --web`: the code at once, the end of the sign-in a moment later.
FAKE_GH = """import os, sys, time
out = os.environ["FAKE_GH_OUT"]
open(out + ".args", "w").write(repr(sys.argv[1:]) + repr(sorted(k for k in os.environ if "TOKEN" in k)))
print("! One-time code (12AB-34CD) copied to clipboard", file=sys.stderr, flush=True)
time.sleep(%s)
print("Logged in", file=sys.stderr, flush=True)
open(out, "w").write("done")
"""


def zip_of(name, data=b"MZ program"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("LICENSE", "x")
        z.writestr(name, data)
    return buf.getvalue()


def tar_of(name, data=b"ELF program"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class _Base(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.home, self.config = self.tmp / "uas", self.tmp / "gh-config"
        self.config.mkdir()
        clean = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN")}
        clean.update(UAS_HOME=str(self.home), GH_CONFIG_DIR=str(self.config), PATH="")
        for patch in (mock.patch.dict(os.environ, clean, clear=True),
                      mock.patch.object(procrun, "_gh_folders", lambda: [self.home / "tools" / "gh"]),
                      mock.patch.object(login, "open_page", lambda url: self.opened.append(url) or True)):
            patch.start()
            self.addCleanup(patch.stop)
        self.opened = []
        self.cli = load_cli()

    def put_gh(self):
        exe = self.home / "tools" / "gh" / EXE
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"MZ")
        exe.chmod(0o755)
        return str(exe)

    def sign(self, text=SIGNED_IN):
        (self.config / "hosts.yml").write_text(text, encoding="utf-8")


class StateTest(_Base):
    def test_a_program_that_is_not_signed_in_is_not_a_sign_in(self):
        # 0.3.2 said "gh" as soon as the program was there, and nobody was offered the sign-in that was missing
        self.assertEqual(uhttp.github_token_source(), "none")
        self.put_gh()
        self.assertEqual(uhttp.github_token_source(), "none")
        self.sign()
        self.assertEqual(uhttp.github_token_source(), "gh")
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x"}):
            self.assertEqual(uhttp.github_token_source(), "env")

    def test_a_sign_in_without_the_program_gives_no_token(self):
        self.sign()
        self.assertEqual(uhttp.github_token_source(), "none")

    def test_only_a_user_of_github_com_counts(self):
        self.put_gh()
        for text in ("", "{}\n", "github.com:\n", "ghe.example.com:\n    user: someone\n", "# github.com:\n    user: x\n",
                     "github.com:\n    git_protocol: https\nghe.example.com:\n    user: someone\n", "\x00\xff"):
            with self.subTest(text=text):
                self.sign(text)
                self.assertFalse(login.signed_in())
        for text in (SIGNED_IN, SIGNED_IN.replace("\n", "\r\n"), "github.com:\n    oauth_token: x\n    user: someone\n",
                     "ghe.example.com:\n    user: other\n" + SIGNED_IN):
            with self.subTest(text=text):
                self.sign(text)
                self.assertTrue(login.signed_in())

    def test_the_folder_where_github_cli_keeps_its_settings(self):
        with mock.patch.dict(os.environ, {"GH_CONFIG_DIR": "", "XDG_CONFIG_HOME": str(self.tmp / "xdg")}):
            self.assertEqual(login.config_dir(), self.tmp / "xdg" / "gh")
        with mock.patch.dict(os.environ, {"GH_CONFIG_DIR": "", "XDG_CONFIG_HOME": "", "AppData": str(self.tmp / "ad")}):
            want = self.tmp / "ad" / "GitHub CLI" if os.name == "nt" else Path.home() / ".config" / "gh"
            self.assertEqual(login.config_dir(), want)

    def test_the_offer_is_made_until_there_is_a_sign_in_or_a_no(self):
        now = datetime(2026, 12, 13, tzinfo=timezone.utc)
        self.assertTrue(login.offer(now))
        login.later(now)
        self.assertFalse(login.offer(now + timedelta(days=29)))
        self.assertTrue(login.offer(now + timedelta(days=31)))
        self.assertTrue(login.offer(now - timedelta(days=1)))  # a clock set back: not silent for ever
        self.put_gh()
        self.sign()
        self.assertFalse(login.offer(now + timedelta(days=31)))

    def test_a_damaged_note_about_a_no_is_no_note(self):
        self.home.mkdir()
        for text in ("", "[]", "{}", '{"later": 5}', '{"later": "soon"}', "\x00"):
            (self.home / "sign-in.json").write_text(text, encoding="utf-8")
            self.assertTrue(login.offer(datetime(2026, 12, 13, tzinfo=timezone.utc)), text)

    def test_no_offer_where_the_program_cannot_be_had(self):
        with mock.patch.object(login, "build", lambda: None):
            self.assertFalse(login.offer())
            self.put_gh()
            self.assertTrue(login.offer())

    def test_doctor_tells_the_agent_to_offer_and_runs_nothing(self):
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("ran")):
            code, out = run_cli_inproc(self.cli, ["doctor"])
            self.assertEqual((code, out["github_token"], out["offer_sign_in"]), (0, "none", True), out)
            self.put_gh()
            self.sign()
            _code, out = run_cli_inproc(self.cli, ["doctor"])
        self.assertEqual((out["github_token"], out["offer_sign_in"]), ("gh", False))
        self.assertNotIn("someone", json.dumps(out))  # the account is nobody's business


class DownloadTest(_Base):
    def test_every_build_is_pinned(self):
        self.assertEqual(set(login.BUILDS), {(s, a) for s in ("windows", "darwin", "linux") for a in ("amd64", "arm64")})
        for (system, _arch), (name, digest, member) in login.BUILDS.items():
            self.assertRegex(digest, r"\A[0-9a-f]{64}\Z")
            self.assertIn(login.VERSION, name)
            self.assertTrue(member.endswith("bin/gh.exe" if system == "windows" else "/bin/gh"), member)
        self.assertEqual(login.DOWNLOADS, "https://github.com/cli/cli/releases/download/v%s/" % login.VERSION)

    def test_the_system_and_processor(self):
        for machine, arch in (("AMD64", "amd64"), ("x86_64", "amd64"), ("arm64", "arm64"), ("aarch64", "arm64")):
            for system, name in (("Windows", "windows"), ("Darwin", "darwin"), ("Linux", "linux")):
                with mock.patch.object(login.platform, "system", lambda s=system: s), \
                        mock.patch.object(login.platform, "machine", lambda m=machine: m):
                    self.assertEqual(login.build(), login.BUILDS[name, arch])
        with mock.patch.object(login.platform, "machine", lambda: "riscv64"):
            self.assertIsNone(login.build())

    def fetch(self, name, data, digest=None, member=None):
        spec = (name, digest or hashlib.sha256(data).hexdigest(), member)
        http = FakeHttp({login.DOWNLOADS + name: data})
        with mock.patch.object(login, "build", lambda: spec):
            return login.download(http), http

    def test_the_program_alone_is_taken_out_of_the_archive(self):
        for name, data, member in (("a.zip", zip_of("x/bin/gh"), "x/bin/gh"), ("a.tar.gz", tar_of("x/bin/gh"), "x/bin/gh")):
            with self.subTest(name=name):
                path, http = self.fetch(name, data, member=member)
                self.assertEqual(path, str(self.home / "tools" / "gh" / EXE))
                self.assertIn(b"program", Path(path).read_bytes())
                self.assertTrue(os.access(path, os.X_OK))
                self.assertEqual([p.name for p in Path(path).parent.iterdir()], [EXE])
                self.assertEqual(uhttp._gh_program(), path)  # and is found from now on
                self.assertTrue(http.redirects[login.DOWNLOADS + name])  # GitHub serves the file from another host

    def test_another_file_than_the_pinned_one_is_never_written(self):
        with self.assertRaises(login.SignInError) as cm:
            self.fetch("a.zip", zip_of("bin/gh.exe"), digest="0" * 64, member="bin/gh.exe")
        self.assertEqual(cm.exception.code, "sign_in_failed")
        self.assertFalse((self.home / "tools").exists())

    def test_an_archive_without_the_program(self):
        with self.assertRaises(login.SignInError):
            self.fetch("a.zip", zip_of("bin/other"), member="bin/gh.exe")
        self.assertIsNone(uhttp._gh_program())


class SignInTest(_Base):
    def fake(self, seconds="0.1", text=FAKE_GH):
        script = self.tmp / "fake_gh.py"
        script.write_text(text % seconds if "%s" in text else text, encoding="utf-8")
        os.environ["FAKE_GH_OUT"] = str(self.tmp / "out")
        return [sys.executable, str(script)]

    def test_the_code_is_returned_while_github_cli_goes_on(self):
        os.environ.update(GITHUB_TOKEN="", GH_TOKEN="")
        self.home.mkdir()
        self.assertEqual(login.start(self.fake("1")), "12AB-34CD")
        self.assertFalse((self.tmp / "out").exists())
        said = (self.tmp / "out.args").read_text()
        self.assertIn("['auth', 'login', '--hostname', 'github.com', '--git-protocol', 'https', '--web']", said)
        self.assertNotIn("GITHUB_TOKEN", said)  # with either variable set it refuses to sign in
        self.assertNotIn("GH_TOKEN", said)
        self.wait_for(self.tmp / "out")

    def wait_for(self, path, seconds=15):
        end = time.monotonic() + seconds
        while not path.exists() and time.monotonic() < end:
            time.sleep(0.05)
        self.assertTrue(path.exists(), path)

    def test_it_outlives_the_command_that_started_it(self):
        # the agent's command ends at once; the user needs a minute in the browser
        self.home.mkdir()
        code = ("import sys; sys.path.insert(0, %r); from uaslib import github_login as g; print(g.start(%r))"
                % (str(SCRIPTS), self.fake("2")))
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.stdout.strip(), "12AB-34CD", done.stderr)
        self.assertFalse((self.tmp / "out").exists())  # and nothing waited for it
        self.wait_for(self.tmp / "out")

    def test_a_github_cli_that_gives_no_code(self):
        self.home.mkdir()
        cases = ((self.fake(text="import sys; sys.exit('no \\x1b[31mnetwork')"), "no"), ([str(self.tmp / "missing")], ""))
        for argv, words in cases:
            with self.assertRaises(login.SignInError) as cm:
                login.start(argv)
            self.assertEqual(cm.exception.code, "sign_in_failed")
            self.assertIn(words, str(cm.exception))
            self.assertNotIn("\x1b", str(cm.exception))
        with self.assertRaises(login.SignInError):
            login.start(self.fake(text="import time; time.sleep(30)"), seconds=1)

    def test_the_command(self):
        gh = self.put_gh()
        with mock.patch.object(login, "start", return_value="12AB-34CD") as start:
            code, out = run_cli_inproc(self.cli, ["sign-in"])
        self.assertEqual(code, 0, out)
        self.assertEqual({k: out[k] for k in ("signed_in", "code", "url", "minutes", "page_opened")},
                         {"signed_in": False, "code": "12AB-34CD", "url": "https://github.com/login/device",
                          "minutes": 15, "page_opened": True})
        start.assert_called_once_with([gh])
        self.assertEqual(self.opened, ["https://github.com/login/device"])

    def test_the_command_fetches_the_program_when_there_is_none(self):
        with mock.patch.object(login, "download", return_value="/own/gh") as download, \
                mock.patch.object(login, "start", return_value="12AB-34CD") as start:
            code, out = run_cli_inproc(self.cli, ["sign-in"])
        self.assertEqual((code, out["code"]), (0, "12AB-34CD"), out)
        self.assertEqual(download.call_count, 1)
        start.assert_called_once_with(["/own/gh"])

    def test_the_command_when_it_cannot_be_done(self):
        with mock.patch.object(login, "build", lambda: None):
            code, out = run_cli_inproc(self.cli, ["sign-in"])
        self.assertEqual((code, out["error"]["code"]), (1, "sign_in_unavailable"))
        with mock.patch.object(login, "download", side_effect=HttpError("down", 503)):
            code, out = run_cli_inproc(self.cli, ["sign-in"])
        self.assertEqual((code, out["error"]["code"]), (1, "network"))
        self.assertEqual(self.opened, [])

    def test_already_signed_in(self):
        self.put_gh()
        self.sign()
        with mock.patch.object(login, "start", side_effect=AssertionError("started")):
            code, out = run_cli_inproc(self.cli, ["sign-in"])
        self.assertEqual((code, out["signed_in"], out["github_token"]), (0, True, "gh"))

    def test_waiting_for_the_user(self):
        self.put_gh()
        naps = []

        def nap(seconds):
            naps.append(seconds)
            if len(naps) == 3:
                self.sign()
        with mock.patch.object(login.time, "sleep", nap):
            code, out = run_cli_inproc(self.cli, ["sign-in", "--wait"])
        self.assertEqual((code, out["signed_in"], len(naps)), (0, True, 3))
        (self.config / "hosts.yml").unlink()
        clock = iter(range(0, 10000, 30))
        with mock.patch.object(login.time, "sleep", lambda s: None), \
                mock.patch.object(login.time, "monotonic", lambda: next(clock)):
            code, out = run_cli_inproc(self.cli, ["sign-in", "--wait"])
        self.assertEqual((code, out["signed_in"]), (0, False))
        self.assertLess(login.WAIT_SECONDS, 110)  # an app stops a command after two minutes

    def test_a_no_is_remembered(self):
        code, out = run_cli_inproc(self.cli, ["sign-in", "--later"])
        self.assertEqual((code, out["offer_sign_in"]), (0, False), out)
        self.assertFalse(run_cli_inproc(self.cli, ["doctor"])[1]["offer_sign_in"])
        code, out = run_cli_inproc(self.cli, ["sign-in", "--later", "--wait"])
        self.assertEqual((code, out["error"]["code"]), (1, "usage"))

    def test_signing_out(self):
        code, out = run_cli_inproc(self.cli, ["sign-out"])
        self.assertEqual((code, out["signed_out"], out["was_signed_in"]), (0, True, False))
        gh = self.put_gh()
        self.sign()
        calls = []

        def run(argv, **kw):
            calls.append((argv, kw))
            (self.config / "hosts.yml").write_text("{}\n")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        with mock.patch.object(login.subprocess, "run", run):
            code, out = run_cli_inproc(self.cli, ["sign-out"])
        self.assertEqual((code, out["signed_out"], out["was_signed_in"], out["github_token"]), (0, True, True, "none"))
        self.assertEqual(calls[0][0], [gh, "auth", "logout", "--hostname", "github.com"])
        self.assertIn("https://github.com/settings/applications", out["message"])

    def test_signing_out_that_fails(self):
        self.put_gh()
        self.sign()
        with mock.patch.object(login.subprocess, "run",
                               lambda argv, **kw: subprocess.CompletedProcess(argv, 1, b"", b"two accounts")):
            code, out = run_cli_inproc(self.cli, ["sign-out"])
        self.assertEqual((code, out["error"]["code"]), (1, "sign_out_failed"))
        self.assertIn("two accounts", out["error"]["message"])


if __name__ == "__main__":
    unittest.main()
