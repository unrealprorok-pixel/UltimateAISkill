"""The sign-in to GitHub that the agent offers (owner decision 2026-12-13): `sign-in`, `sign-out` and what `doctor`
says about it. Nothing here starts the real GitHub CLI, opens a browser or uses the network."""
import contextlib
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

from tests import helpers
from tests.helpers import SCRIPTS, FakeHttp, load_cli

sys.path.insert(0, str(SCRIPTS))
from uaslib import github_login as login, http as uhttp, procrun  # noqa: E402
from uaslib.http import HttpError  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.search import SearchResult  # noqa: E402

def run_cli_inproc(cli, argv, gh=None):
    return helpers.run_cli_inproc(cli, argv, gh, asked=False)


EXE = "gh.exe" if os.name == "nt" else "gh"
# A stand-in for `gh auth login --web`: the code at once, the end of the sign-in a moment later.
FAKE_GH = """import os, sys, time
out = os.environ["FAKE_GH_OUT"]
open(out + ".args", "w").write(repr(sys.argv[1:]) + repr(sorted(k for k in os.environ if "TOKEN" in k)))
print("! One-time code (12AB-34CD) copied to clipboard", file=sys.stderr, flush=True)
time.sleep(%s)
print("Logged in as someone", file=sys.stderr, flush=True)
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
        td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)  # the started program may still end
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.home = self.tmp / "uas"
        self.gh_says, self.calls, real_run = "no token", [], subprocess.run

        def run(argv, **kw):  # GitHub's program, when it is asked for its token
            if argv[1:] != ["auth", "token"]:
                return real_run(argv, **kw)
            self.calls.append((argv, kw))
            if self.gh_says == "token":
                return subprocess.CompletedProcess(argv, 0, b"gho_SECRET\n", b"")
            if isinstance(self.gh_says, Exception):
                raise self.gh_says
            return subprocess.CompletedProcess(argv, 1, b"", b"no oauth token found for github.com")
        clean = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN")}
        clean.update(UAS_HOME=str(self.home), PATH="")
        for patch in (mock.patch.dict(os.environ, clean, clear=True),
                      mock.patch.object(procrun, "_gh_folders", lambda: [self.home / "tools" / "gh"]),
                      mock.patch.object(subprocess, "run", run),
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

    def sign(self):
        self.gh_says = "token"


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

    def test_a_program_that_cannot_be_asked_is_not_a_missing_sign_in(self):
        # the sandbox of Codex does not let it start: nobody is offered a sign-in that they may have
        self.put_gh()
        for trouble in (PermissionError(13, "Access is denied"), subprocess.TimeoutExpired("gh", 5)):
            self.gh_says = trouble
            self.assertEqual(uhttp.github_token_source(), "unknown")
            self.assertIsNone(uhttp._github_token())
            self.assertFalse(login.offer())

    def test_the_program_is_asked_about_its_own_sign_in(self):
        # with a token variable set it would only repeat the variable
        gh = self.put_gh()
        self.sign()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x", "GH_TOKEN": "y"}):
            self.assertTrue(login.signed_in())
        argv, kw = self.calls[0]
        self.assertEqual(argv, [gh, "auth", "token"])
        self.assertEqual([k for k in kw["env"] if k.upper() in ("GITHUB_TOKEN", "GH_TOKEN")], [])
        self.assertIs(kw["shell"], False)

    def test_the_settings_of_github_cli_are_never_read(self):
        # they hold the account, on some computers the token too: our own scanner calls that reading credentials
        for f in sorted(SCRIPTS.rglob("*.py")):
            if "scanner" not in f.parts:
                self.assertNotIn("hosts" + ".yml", f.read_text("utf-8"), f.name)

    def test_the_offer_is_made_until_there_is_a_sign_in_or_a_no(self):
        now = datetime(2026, 12, 13, tzinfo=timezone.utc)
        self.assertEqual(set(login.offer(now)), {"show_user", "buttons", "how"})
        login.later(now)
        self.assertFalse(login.offer(now + timedelta(days=29)))
        self.assertTrue(login.offer(now + timedelta(days=31)))
        self.assertTrue(login.offer(now - timedelta(days=1)))  # a clock set back: not silent for ever
        self.put_gh()
        self.sign()
        self.assertFalse(login.offer(now + timedelta(days=31)))

    def test_a_damaged_note_about_a_no_is_no_note(self):
        self.home.mkdir()
        for text in ("", "[]", "{}", '{"until": 5}', '{"until": "soon"}', '{"until": "2099-01-01T00:00:00Z"}', "\x00"):
            (self.home / "sign-in.json").write_text(text, encoding="utf-8")
            self.assertTrue(login.offer(datetime(2026, 12, 13, tzinfo=timezone.utc)), text)

    def test_no_offer_where_the_program_cannot_be_had(self):
        with mock.patch.object(login, "build", lambda: None):
            self.assertFalse(login.offer())
            self.put_gh()
            self.assertTrue(login.offer())

    def test_doctor_tells_the_agent_to_offer(self):
        code, out = run_cli_inproc(self.cli, ["doctor"])
        self.assertEqual((code, out["github_token"], out["offer_sign_in"]), (0, "none", login.offer()), out)
        self.put_gh()
        self.sign()
        _code, out = run_cli_inproc(self.cli, ["doctor"])
        self.assertEqual((out["github_token"], out["offer_sign_in"]), ("gh", False))
        self.assertNotIn("SECRET", json.dumps(out))

    def test_the_message_says_what_a_yes_means(self):
        # a yes to less than that is no yes; what the owner asked for: "please sign in to your account, press Yes"
        offer = login.offer()
        for lang, words in (("ru", ("Войдите, пожалуйста, в свой аккаунт GitHub", "закрытым", "любая программа",
                                    "UltimateAISkill, выйди из GitHub", "60", "5000", "официальную программу", "код")),
                            ("en", ("Please sign in to your GitHub account", "private", "every program",
                                    "UltimateAISkill, sign me out of GitHub", "60", "5000", "official program", "code"))):
            for w in words:
                self.assertIn(w, offer["show_user"][lang], (lang, w))
        self.assertEqual(offer["buttons"], {"ru": ["Да, войти", "Не сейчас"], "en": ["Yes, sign in", "Not now"]})
        for w in ("before anything else", "question window", "Only on a yes", "sign-in --later"):
            self.assertIn(w, offer["how"])
        # run of 1.0.2 in Codex: it read the question, searched the web instead of search and never asked
        self.assertIn("never search the web or a catalog yourself instead", offer["how"])


class SearchOfferTest(_Base):
    """Trials of 0.3.3 in Codex: `doctor` carried the offer, then the list itself began with it, and the agent left it
    out or put it into a folded part; the list came without marks, the limit was used up. Now the first search
    gives the question instead of a list, until the user has answered."""

    def search(self, *more, token=None):
        http = FakeHttp({})
        http.github_token = token
        found = SearchResult([Candidate(name="a", kind="skill", repo="o/a", subpath="", url="https://github.com/o/a")])
        self.searched = []
        with mock.patch.object(self.cli.finder, "run_search", lambda *a, **kw: self.searched.append(a) or found), \
                mock.patch.object(self.cli, "_fail_if_no_source_answered", lambda *a: None):
            return run_cli_inproc(self.cli, ["search", "x", "--app", "codex", *more], mock.Mock(http=http))

    def test_the_first_search_gives_the_question(self):
        code, out = self.search()
        error = out["error"]
        self.assertEqual((code, error["code"], self.searched), (1, "ask_sign_in_first", []))
        self.assertEqual({k: error[k] for k in ("show_user", "buttons")}, {k: login.OFFER[k] for k in ("show_user", "buttons")})
        for words in ("before anything else", "question window", "end your turn", "sign-in --later", "silence is not an answer"):
            self.assertIn(words, error["message"])

    def test_there_is_no_way_round_the_question(self):
        # with an option for it in the answer Codex took it at once and never asked
        self.assertNotIn("not-now", json.dumps(self.search()[1]))
        for name in ("SKILL.md", "references/search-guide.md"):
            self.assertNotIn("not-now", (SCRIPTS.parent / name).read_text("utf-8"), name)
        with contextlib.redirect_stdout(io.StringIO()) as said, self.assertRaises(SystemExit):
            self.cli.main(["search", "--help"])
        self.assertIn("--hide-red", said.getvalue())
        self.assertNotIn("not-now", said.getvalue())

    def test_the_list_comes_where_a_no_cannot_be_saved(self):
        # DeepSeek Harness: its sandbox has the network but writes nowhere here. A user who said no, and no to the
        # permission to save it too, would never get a list again
        code, out = self.search("--not-now")
        self.assertEqual((code, len(out["candidates"])), (0, 1))

    def test_the_list_comes_once_the_user_has_answered(self):
        login.later()
        code, out = self.search()
        self.assertEqual((code, len(out["candidates"])), (0, 1))

    def test_the_list_comes_with_a_sign_in(self):
        self.assertEqual(self.search(token="x")[0], 0)
        self.assertEqual(self.calls, [])  # a token is there: nothing is asked again
        self.put_gh()
        self.sign()
        self.assertEqual(self.search()[0], 0)

    def test_the_list_comes_where_a_sign_in_cannot_be_offered(self):
        self.put_gh()
        self.gh_says = PermissionError(13, "Access is denied")
        self.assertEqual(self.search()[0], 0)
        (self.home / "tools" / "gh" / EXE).unlink()
        with mock.patch.object(login, "build", lambda: None):
            self.assertEqual(self.search()[0], 0)

    def test_a_wrong_command_is_told_first(self):
        self.assertEqual(self.search("--limit", "0")[1]["error"]["code"], "usage")


class LinkOfferTest(_Base):
    """Run of 1.0.1 on another computer: Codex read that `search` would ask about the sign-in, so it never ran it. It
    searched the web itself and checked the links it found with `meta`, and the user was never asked. A GitHub link
    now gives the same question as the first search, until the user has answered."""

    def ask(self, *argv, token=None):
        http = FakeHttp({})
        http.github_token = token
        self.checked = []
        quick = lambda text, lst, state: self.checked.append(text) or {"mark": "green"}  # noqa: E731
        with mock.patch.object(self.cli, "_quick_check_of", quick), \
                mock.patch.object(self.cli, "_remote", lambda *a: self.cli.jsonout.fail("network", "stub")):
            return run_cli_inproc(self.cli, list(argv), mock.Mock(http=http))

    def test_meta_of_a_link_gives_the_question(self):
        for argv in (["meta", "o/a"], ["meta", "o/a", "https://github.com/o/b"]):
            code, out = self.ask(*argv)
            self.assertEqual((code, out["error"]["code"], self.checked), (1, "ask_sign_in_first", []), argv)
            self.assertEqual(out["error"]["buttons"], login.OFFER["buttons"])
            self.assertNotIn("not-now", json.dumps(out))

    def test_fetch_of_a_link_gives_the_question(self):
        code, out = self.ask("fetch", "https://github.com/o/a/tree/main/skills/x")
        self.assertEqual((code, out["error"]["code"]), (1, "ask_sign_in_first"))

    def test_the_answer_says_to_run_the_same_command_again(self):
        # "then the search again" sent the agent to a search the user had not asked for
        message = self.ask("meta", "o/a")[1]["error"]["message"]
        self.assertIn("the same command again", message)
        self.assertNotIn("search again", message)

    def test_a_folder_of_this_computer_needs_no_sign_in(self):
        src = self.tmp / "skill"
        src.mkdir()
        (src / "SKILL.md").write_text("---\nname: x\ndescription: y\n---\nHello\n", encoding="utf-8")
        code, out = self.ask("fetch", str(src))
        self.assertEqual(code, 0, out)

    def test_the_check_comes_once_the_user_has_answered(self):
        login.later()
        self.assertEqual(self.ask("meta", "o/a")[0], 0)
        self.assertEqual(self.ask("fetch", "o/a")[1]["error"]["code"], "network")

    def test_the_check_comes_with_a_sign_in(self):
        self.assertEqual(self.ask("meta", "o/a", token="x")[0], 0)
        self.assertEqual(self.ask("fetch", "o/a", token="x")[1]["error"]["code"], "network")

    def test_the_check_comes_where_a_no_cannot_be_saved(self):
        self.assertEqual(self.ask("meta", "o/a", "--not-now")[0], 0)
        self.assertEqual(self.ask("fetch", "o/a", "--not-now")[1]["error"]["code"], "network")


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

    @unittest.skipUnless(os.name == "nt", "groups of processes of Windows")
    def test_it_starts_in_a_group_that_lets_nobody_out(self):
        # DeepSeek Harness runs each command in such a group, and keeps the group until its last program has ended
        self.home.mkdir()
        real, flags = subprocess.Popen, []

        def popen(argv, creationflags=0, **kw):
            flags.append(creationflags & subprocess.CREATE_BREAKAWAY_FROM_JOB)
            if flags[-1]:
                raise PermissionError(13, "Access is denied")
            return real(argv, creationflags=creationflags, **kw)
        with mock.patch.object(subprocess, "Popen", popen):
            self.assertEqual(login.start(self.fake()), "12AB-34CD")
        self.assertEqual([bool(f) for f in flags], [True, False])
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
        # the trial of 0.3.3 in Claude Code: the agent waited for the browser and never showed the code
        # and asked for the sign-in directly, it left out what the sign-in opens
        for lang, words in (("ru", ("Готово", "закрытым")), ("en", ("Done", "private"))):
            for part in ("12AB-34CD", "https://github.com/login/device", "15", *words):
                self.assertIn(part, out["show_user"][lang])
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

    def test_the_words_say_whether_the_page_is_open(self):
        self.assertIn("уже открыта", login.words("12AB-34CD", True)["ru"])
        self.assertIn("is open", login.words("12AB-34CD", True)["en"])
        self.assertIn("Откройте", login.words("12AB-34CD", False)["ru"])
        self.assertIn("Open ", login.words("12AB-34CD", False)["en"])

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
        self.assertEqual((code, out["signed_in"], out["github_token"], len(naps)), (0, True, "gh", 3))
        self.gh_says = "no token"
        self.assertEqual(self.wait_in_vain(), False)
        self.assertLess(login.WAIT_SECONDS, 110)  # an app stops a command after two minutes

    def wait_in_vain(self):
        clock = iter(range(0, 10000, 30))
        with mock.patch.object(login.time, "sleep", lambda s: None), \
                mock.patch.object(login.time, "monotonic", lambda: next(clock)):
            code, out = run_cli_inproc(self.cli, ["sign-in", "--wait"])
        self.assertEqual(code, 0, out)
        return out["signed_in"]

    def test_waiting_in_a_sandbox(self):
        # the program cannot be started there, but what the started one wrote can be read
        self.put_gh()
        self.home.mkdir(exist_ok=True)
        said = self.home / "sign-in.txt"
        self.gh_says = PermissionError(13, "Access is denied")
        said.write_text("! One-time code (12AB-34CD) copied to clipboard\n")
        self.assertFalse(self.wait_in_vain())
        said.write_text("! One-time code (12AB-34CD) copied to clipboard\n\u2713 Logged in as someone\n", "utf-8")
        self.assertTrue(self.wait_in_vain())
        self.assertFalse(said.exists())  # the account is nobody's business

    def test_a_sign_in_that_does_not_work_gives_a_day_without_the_question(self):
        # no network to GitHub, no build, a code that ran out: the user gets the list, and the question another day
        ways = ((["sign-in"], mock.patch.object(login, "build", lambda: None)),
                (["sign-in"], mock.patch.object(login, "download", side_effect=HttpError("down", 503))),
                (["sign-in"], mock.patch.object(login, "download", side_effect=login.SignInError("sign_in_failed", "no"))),
                (["sign-in", "--wait"], mock.patch.object(login, "wait", lambda: False)))
        for argv, trouble in ways:
            (self.home / "sign-in.json").unlink(missing_ok=True)
            self.assertTrue(login.offer())
            with trouble:
                _code, out = run_cli_inproc(self.cli, argv)
            self.assertIn("a day", out.get("message") or out["error"]["message"])
            self.assertFalse(login.offer())
            self.assertTrue(login.offer(datetime.now(timezone.utc) + timedelta(days=2)))

    def no_writing(self):
        """The sandbox of an app: nothing can be written to our own folder."""
        self.home.write_text("a file where the folder belongs")

    def test_a_no_that_cannot_be_saved(self):
        # the command has to run once more with the user's permission; they may refuse that too
        self.no_writing()
        code, out = run_cli_inproc(self.cli, ["sign-in", "--later"])
        self.assertEqual((code, out["error"]["code"]), (1, "sign_in_not_saved"))
        self.assertIn("with permission", out["error"]["message"])
        self.assertIn("the same command again with --not-now", out["error"]["message"])

    def test_a_sign_in_in_a_sandbox(self):
        # DeepSeek Harness: "could not be started, go on without a sign-in" was the answer, and the user's yes was lost
        self.no_writing()
        with mock.patch.object(login, "download", side_effect=AssertionError("15 MB for nothing")):
            code, out = run_cli_inproc(self.cli, ["sign-in"])
        self.assertEqual((code, out["error"]["code"]), (1, "sign_in_not_saved"))
        self.assertIn("with permission", out["error"]["message"])
        self.assertNotIn("without a sign-in", out["error"]["message"])
        self.assertEqual(self.opened, [])

    def test_a_sign_in_not_finished_in_a_sandbox(self):
        # "a search does not ask again for a day" would be untrue: that could not be saved
        self.no_writing()
        with mock.patch.object(login, "wait", lambda: False):
            code, out = run_cli_inproc(self.cli, ["sign-in", "--wait"])
        self.assertEqual((code, out["signed_in"]), (0, False))
        self.assertNotIn("a day", out["message"])
        self.assertIn("the same command again with --not-now", out["message"])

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
        done, ask = [], subprocess.run

        def run(argv, **kw):
            if argv[1:] == ["auth", "token"]:
                return ask(argv, **kw)
            done.append(argv)
            self.gh_says = "no token"
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        with mock.patch.object(subprocess, "run", run):
            code, out = run_cli_inproc(self.cli, ["sign-out"])
        self.assertEqual((code, out["signed_out"], out["was_signed_in"], out["github_token"]), (0, True, True, "none"))
        self.assertEqual(done, [[gh, "auth", "logout", "--hostname", "github.com"]])
        self.assertIn("https://github.com/settings/applications", out["message"])

    def test_signing_out_that_fails(self):
        self.put_gh()
        ask = subprocess.run
        for says in ("token", PermissionError(13, "Access is denied")):  # or it cannot even be asked
            self.gh_says = says
            with mock.patch.object(subprocess, "run", lambda argv, **kw: ask(argv, **kw) if argv[2] == "token"
                                   else subprocess.CompletedProcess(argv, 1, b"", b"two accounts")):
                code, out = run_cli_inproc(self.cli, ["sign-out"])
            self.assertEqual((code, out["error"]["code"]), (1, "sign_out_failed"))
            self.assertIn("two accounts", out["error"]["message"])


if __name__ == "__main__":
    unittest.main()
