"""The sign-in to GitHub that the agent offers (owner decision 2026-12-13), done by GitHub's own program.

Without a sign-in GitHub answers 60 requests an hour, with one 5000.  ``sign-in`` runs only after the user's yes.
It uses the GitHub CLI of this computer; when there is none it downloads GitHub's official build into our own folder
(``tools/gh``: no administrator, nothing on PATH), and only the exact file whose checksum is written here.  The
program asks GitHub for a one-time code, the user enters it in the browser, and the program keeps the token in the
system's credential store: we never see the password, and the token only as ``Http`` uses it.

The program waits for the browser much longer than a command of an agent may run, so it is started on its own and
goes on after our command has ended; ``sign-in --wait`` then looks whether it has finished.  Whether somebody is
signed in we ask the program, and never read its settings file, which holds the account.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import http
from .paths import uas_home

VERSION = "2.106.1"
DOWNLOADS = "https://github.com/cli/cli/releases/download/v%s/" % VERSION
# (system, processor) -> file, its SHA-256 from the release's own checksums file, the program inside it
BUILDS = {
    ("windows", "amd64"): ("gh_2.106.1_windows_amd64.zip",
                           "13a7ffb0aee8d0a172a6749916dd6d7b6b5013d4c3b08ef0533c6be769f61425", "bin/gh.exe"),
    ("windows", "arm64"): ("gh_2.106.1_windows_arm64.zip",
                           "b52787c41fe94a0b38b33c703e24214fc74b05181f9f64d3c628e720e6867396", "bin/gh.exe"),
    ("darwin", "amd64"): ("gh_2.106.1_macOS_amd64.zip",
                          "58e9120d5a62718d5e9f467478e58177fe27a5764c421181742bcd10d961a5ba",
                          "gh_2.106.1_macOS_amd64/bin/gh"),
    ("darwin", "arm64"): ("gh_2.106.1_macOS_arm64.zip",
                          "629e8b6ea3d0e915091e65ef6477515c839885eba7c188383dc8773702c746d1",
                          "gh_2.106.1_macOS_arm64/bin/gh"),
    ("linux", "amd64"): ("gh_2.106.1_linux_amd64.tar.gz",
                         "1bbab1a7006c882dcfb729ea48dd592958b0a681b38da26692018f941955266d",
                         "gh_2.106.1_linux_amd64/bin/gh"),
    ("linux", "arm64"): ("gh_2.106.1_linux_arm64.tar.gz",
                         "b661012cb007e5bb27ddc95946c1a4280d266f93af0c99cae7623b7480b72024",
                         "gh_2.106.1_linux_arm64/bin/gh"),
}
MAX_DOWNLOAD = 40_000_000
URL = "https://github.com/login/device"
APPLICATIONS = "https://github.com/settings/applications"  # where the user takes the access back for good
CODE_MINUTES = 15  # GitHub's one-time code
CODE_SECONDS = 25  # for the program to give the code
WAIT_SECONDS = 90  # `sign-in --wait`: the apps stop a command after two minutes
AGAIN = timedelta(days=30)  # after a "not now"
TOMORROW = timedelta(days=1)  # after a sign-in that did not work
# the question and its buttons, ready to show. `search` gives it in place of the first list: agents that had to look
# it up in a document, or found it above the list, left it out or hid it in a folded part
OFFER = {
    "show_user": {
        "ru": "Войдите, пожалуйста, в свой аккаунт GitHub. Тогда поиск и проверки будут полными: 5000 запросов в час "
              "вместо 60. Если согласны, я возьму официальную программу GitHub, открою страницу входа и дам короткий "
              "код, это около минуты. Важно: вход даст этой программе доступ ко всем вашим репозиториям, в том числе "
              "закрытым, и пользоваться им сможет любая программа, запущенная под вашим именем. Выйти можно в любой "
              "момент: скажите «UltimateAISkill, выйди из GitHub».",
        "en": "Please sign in to your GitHub account. Searches and checks will then be complete: 5000 requests an hour "
              "instead of 60. If you agree, I will use GitHub's official program, open the sign-in page and give you a "
              "short code; it takes about a minute. Important: the sign-in gives that program access to all your "
              "repositories, private ones too, and every program started under your name can use it. You can undo it at "
              "any time: say \"UltimateAISkill, sign me out of GitHub\"."},
    "buttons": {"ru": ["Да, войти", "Не сейчас"], "en": ["Yes, sign in", "Not now"]},
    "how": "Nobody is signed in to GitHub, and the user has not been asked yet. Ask them now, before anything else: show "
           "show_user, whole, with its buttons, in your app's question window; without such a window make it your whole "
           "reply and end your turn: silence is not an answer, so do not wait a while and go on, and never search the "
           "web or a catalog yourself instead: that skips the user's choice and this plugin's checks. Only on a yes run "
           "sign-in. On a no run sign-in --later, then the same command again.",
}
WITHOUT = "Go on without a sign-in: no command asks again for a day"
NOT_NOW = "the same command again with --not-now"  # where the answer cannot be saved. Said there only: agents
# take a way they know of
_LOGIN = ("auth", "login", "--hostname", "github.com", "--git-protocol", "https", "--web")
_DONE = "Logged in as "  # its last line, after the token is saved
_CODE = re.compile(r"\b[0-9A-Z]{4}-[0-9A-Z]{4}\b")
_ESCAPES = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class SignInError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


# ---- is somebody signed in --------------------------------------------------------------------------
def signed_in() -> bool:
    """Whether the GitHub CLI has a sign-in of its own."""
    return http.ask_gh()[0] == "gh"


def _note() -> Path:
    return uas_home() / "sign-in.json"


def later(now: "datetime | None" = None, pause: timedelta = AGAIN) -> None:
    """The user said "not now": no question for a month."""
    until = (now or datetime.now(timezone.utc)) + pause
    uas_home().mkdir(parents=True, exist_ok=True)
    _note().write_bytes(json.dumps({"until": until.strftime("%Y-%m-%dT%H:%M:%SZ")}).encode("utf-8"))


def did_not_work() -> str:
    """The sign-in failed or was not finished: the user gets the list, and the question another day. Returns how the
    agent goes on."""
    try:
        later(pause=TOMORROW)
    except OSError:
        return "Go on without a sign-in: " + NOT_NOW
    return WITHOUT


def offer(now: "datetime | None" = None) -> "dict | bool":
    """What the agent shows the user to offer the sign-in; False when there is one already (or it cannot be told),
    when it cannot be done here, and for a month after a "not now"."""
    if http.github_token_source() != "none" or (http._gh_program() is None and build() is None):
        return False
    now = now or datetime.now(timezone.utc)
    try:
        said = json.loads(_note().read_text("utf-8"))["until"]
        until = datetime.strptime(said, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (OSError, ValueError, KeyError, TypeError):
        return OFFER
    return False if timedelta(0) < until - now <= AGAIN else OFFER  # a clock set back: not silent for ever


# ---- the program --------------------------------------------------------------------------------------
def build() -> "tuple | None":
    """GitHub's build for this computer: (file, SHA-256, the program in it); None where we know of none."""
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine().lower())
    return BUILDS.get((platform.system().lower(), arch))


def own_folder() -> Path:
    return uas_home() / "tools" / "gh"


def _program_of(name: str, data: bytes, member: str) -> bytes:
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return z.read(member)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        fh = t.extractfile(member)
        if fh is None:
            raise KeyError(member)
        return fh.read()


def download(client) -> str:
    """GitHub's official build in our own folder; returns the path of the program. A file with another checksum than
    the one written here is thrown away unread."""
    spec = build()
    if spec is None:
        raise SignInError("sign_in_unavailable", "GitHub has no build of its program for this computer; the user "
                          "can install GitHub CLI from cli.github.com")
    name, digest, member = spec
    data = client.get_bytes(DOWNLOADS + name, use_cache=False, max_bytes=MAX_DOWNLOAD)
    if hashlib.sha256(data).hexdigest() != digest:
        raise SignInError("sign_in_failed", "The download of GitHub CLI is not the file that GitHub published; it "
                          "was thrown away")
    try:
        program = _program_of(name, data, member)
    except (KeyError, zipfile.BadZipFile, tarfile.TarError, OSError) as e:
        raise SignInError("sign_in_failed", "The download of GitHub CLI could not be unpacked: %s"
                          % type(e).__name__) from None
    path = own_folder() / ("gh.exe" if os.name == "nt" else "gh")
    part = path.with_name(path.name + ".part")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        part.write_bytes(program)
        part.chmod(0o755)
        os.replace(part, path)
    except OSError as e:
        raise SignInError("sign_in_failed", "GitHub CLI could not be saved in %s: %s"
                          % (path.parent, e.strerror or type(e).__name__)) from None
    return str(path)


def _plain(text: str) -> str:
    text = " ".join(_ESCAPES.sub("", text).split())
    return "".join(c for c in text if c.isprintable())[-300:]


# ---- signing in and out --------------------------------------------------------------------------------
def _launch(argv: list, log):
    kw = {"stdin": subprocess.DEVNULL, "stdout": log, "stderr": log, "env": http.gh_environment(), "shell": False}
    if os.name != "nt":
        return subprocess.Popen(argv, start_new_session=True, **kw)
    # no window of its own; out of the app's group of processes, which is stopped when the command ends
    flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    try:
        return subprocess.Popen(argv, creationflags=flags | subprocess.CREATE_BREAKAWAY_FROM_JOB, **kw)
    except PermissionError:  # the group does not let it out
        return subprocess.Popen(argv, creationflags=flags, **kw)


def _said() -> Path:
    return uas_home() / "sign-in.txt"


def can_write() -> None:
    """OSError where nothing can be written to our own folder: in an app's sandbox GitHub's program is not even
    fetched, the command has to run again with the user's permission."""
    uas_home().mkdir(parents=True, exist_ok=True)
    _said().write_bytes(b"")


def _finished() -> bool:
    """Whether the sign-in is done: the program is asked; where it cannot be started, what the one that ``start``
    started has written."""
    state = http.ask_gh()[0]
    if state == "unknown":
        try:
            return _DONE in _said().read_bytes().decode("utf-8", errors="replace")
        except OSError:
            return False
    return state == "gh"


def start(program: list, seconds: float = CODE_SECONDS) -> str:
    """Start the sign-in and return its one-time code; the program itself goes on and waits for the browser. It
    writes into a file: a pipe would end with our command."""
    path = _said()
    try:
        uas_home().mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as log:
            proc = _launch([*program, *_LOGIN], log)
    except OSError as e:
        raise SignInError("sign_in_failed", "GitHub CLI could not be started: %s" % (e.strerror or type(e).__name__)) \
            from None
    end = time.monotonic() + seconds
    while True:
        ended = proc.poll() is not None
        said = path.read_bytes().decode("utf-8", errors="replace")
        code = _CODE.search(said)
        if code:
            proc.returncode = 0  # it goes on without us: no warning that it still runs
            return code.group(0)
        if ended or time.monotonic() >= end:
            break
        time.sleep(0.2)
    if not ended:
        proc.kill()
        proc.wait()
    raise SignInError("sign_in_failed", "GitHub CLI gave no one-time code%s" % (": " + _plain(said) if said else ""))


def words(code: str, page_opened: bool) -> dict:
    """What the user must see now, in both languages: without the code they cannot sign in."""
    ru = "Страница GitHub уже открыта в вашем браузере: %s" if page_opened else "Откройте в браузере: %s"
    en = "The GitHub page is open in your browser: %s" if page_opened else "Open this page in your browser: %s"
    return {"ru": "Код для входа в GitHub: %s. %s. Введите код, нажмите Authorize, потом вернитесь сюда и выберите "
                  "«Готово». Вход даст программе GitHub CLI доступ ко всем вашим репозиториям, в том числе закрытым. "
                  "Код действует %d минут." % (code, ru % URL, CODE_MINUTES),
            "en": "Your GitHub sign-in code: %s. %s. Enter the code, press Authorize, then come back here and choose "
                  "\"Done\". The sign-in gives the program GitHub CLI access to all your repositories, private ones too. "
                  "The code is good for %d minutes." % (code, en % URL, CODE_MINUTES)}


def wait(seconds: float = WAIT_SECONDS) -> bool:
    """Whether the user has finished in the browser, looked at every two seconds for up to ``seconds``."""
    end = time.monotonic() + seconds
    while not _finished():
        if time.monotonic() >= end:
            return False
        time.sleep(2)
    try:
        _said().unlink()  # it names the account
    except OSError:
        pass
    return True


def open_page(url: str) -> bool:
    """The page in the user's own browser (Windows and macOS); a failure only means that they open it themselves."""
    try:
        if os.name == "nt":
            os.startfile(url)
        elif sys.platform == "darwin":
            subprocess.run(["/usr/bin/open", url], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=10, check=True)
        else:
            return False
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def sign_out(program: str) -> None:
    try:
        done = subprocess.run([program, "auth", "logout", "--hostname", "github.com"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=http.gh_environment(), timeout=30)
        said, failed = (done.stdout or b"") + (done.stderr or b""), done.returncode != 0
    except (OSError, subprocess.SubprocessError) as e:
        said, failed = type(e).__name__.encode(), True
    if failed:
        raise SignInError("sign_out_failed", "GitHub CLI did not sign out: %s" % _plain(said.decode("utf-8", "replace")))
