"""Install ledger ``<uas_home>/installed.json`` (spec 8): what UltimateAISkill installed, and where.

Only a folder recorded here is ever replaced or removed, so the file is checked every time it is
read: a file that cannot be read, has the wrong shape, or records a path that is not the skill's
own folder in the skills folder of its app and scope -- compared with every link resolved, since the
app and skills folders may be the user's own links (ruling R25a) -- or, for a plugin, not its folder
in the local marketplace (ruling R26.4), is ``ledger_corrupt``: it is reported and never
overwritten.  Writes are atomic (a temporary file in the same folder, then ``os.replace``, tried again
for a moment when a reader holds the file open on Windows).

Parallel runs (issue #21): an install or a removal holds the ledger's lock (``Ledger.locked``) from the
first read to the last write, so two of them never interleave and lose each other's entries. The lock
is the operating system's lock on ``<ledger>.lock`` (``msvcrt.locking`` on Windows, ``fcntl.flock``
elsewhere): the system frees it when its process ends, so a run that died never leaves it taken, and a
second run waits at most ``LOCK_WAIT_SECONDS`` before it is refused with ``ledger_busy``. Where the
file system has no locks, the ledger works as before, without one.
"""
import contextlib
import errno
import functools
import json
import os
import re
import secrets
import threading
import time
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
from pathlib import Path

from . import apps, official, safefs
from .models import Verdict
from .paths import uas_home, user_home
from .safefs import is_link, resolved, same_path

VERSION = 1
_MAX_BYTES = 10 * 1024 * 1024  # a ledger of real installs is a few kilobytes
SCOPES = ("user", "project")
_NAME_RE = re.compile(r"[a-z0-9-]{1,64}")  # fullmatch: a trailing newline does not slip through
_HASH_RE = re.compile(r"[0-9a-f]{64}")
# DOS device names: such a folder cannot be created on Windows, so the name is refused everywhere
_RESERVED = {"con", "prn", "aux", "nul"} | {"%s%d" % (p, i) for p in ("com", "lpt") for i in range(1, 10)}
_TARGET_KEYS = {"app", "scope", "path", "real_path", "installed_at"}
_VERDICTS = {v.value for v in Verdict}
# Plugins (Task 15): one checked copy in the local marketplace, used by every app installed from it
LOCAL_MARKETPLACE = "ultimateaiskill-local"  # its name in both apps; a constant (ruling R26.2)
# manual_pending: the user was given the install commands; removal_pending: its removal failed or
# could not run, so the app may still have it (an uninstall retries it)
PLUGIN_STATUSES = ("installed", "manual_pending", "removal_pending")
_PLUGIN_TARGET_KEYS = {"app", "scope", "project_dir", "marketplace", "path", "real_path", "status", "installed_at"}
LOCK_WAIT_SECONDS = 60.0  # a plugin install runs the apps' own commands while it holds the lock
_LOCK_POLL_SECONDS = 0.1
# a lock someone else holds: EACCES (Windows, some POSIX), EAGAIN / EWOULDBLOCK, EDEADLK (Windows' EDEADLOCK)
_BUSY = {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK, errno.EDEADLK}
# (lock file, thread) -> [its open file or None, depth]: the lock is re-entrant within one thread for every
# Ledger of the same file (a second Ledger object does not wait for the first); other threads, and other
# processes, wait for it
_HOLDERS: dict = {}


class InstallError(Exception):
    """A refused install or uninstall; the CLI reports ``code`` with exit code 3, and ``extra`` (plain
    strings) next to the message."""

    def __init__(self, code: str, message: str, **extra):
        super().__init__("%s: %s" % (code, message))
        self.code = code
        self.message = message
        self.extra = extra


# full run of 1.1.1 (Codex): its sandbox lets nothing be written here, and "internal: PermissionError" said a bug;
# full run of 1.1.2: a removal there said only that the lock file cannot be opened
NO_WRITE_ACCESS = (
    "UltimateAISkill may not write to its own folder %s (%s), so this command did nothing. In an app's sandbox "
    "(Codex, DeepSeek Harness) run the same command again with the app's permission to write there; never set "
    "UAS_HOME and never copy files elsewhere instead. Outside a sandbox another program may hold that file, or the "
    "folder's rights are wrong: tell the user")


def no_write_access(home, path) -> InstallError:
    return InstallError("no_write_access", NO_WRITE_ACCESS % (home, path))


def valid_name(name) -> bool:
    return isinstance(name, str) and bool(_NAME_RE.fullmatch(name)) and name not in _RESERVED


def skills_dir(app: str, scope: str, project_dir=None) -> Path:
    """The skills folder of ``app`` for ``scope``: the user's home or ``project_dir``."""
    if apps.get(app) is None or scope not in SCOPES:
        raise InstallError("bad_target", "Unknown app or scope (apps: %s; scopes: user, project)"
                           % ", ".join(apps.IDS))
    if scope == "user":
        root = user_home()
    elif project_dir is None:
        raise InstallError("bad_project_dir", "A project install needs the project folder")
    else:
        root = Path(project_dir)
    return Path(os.path.abspath(root)).joinpath(*apps.get(app).folder(scope)) / "skills"


def skill_root(dest: Path, app: str, scope: str) -> "Path | None":
    """The home or project folder that ``dest`` = <root>/<app folder>/skills/<name> is in; None when the folders
    above ``dest`` are not those of ``app`` and ``scope``."""
    folder = apps.get(app).folder(scope)
    above = dest.parents  # skills, the app's folder (one or two levels), the root
    if len(above) < len(folder) + 2 or above[0].name != "skills":
        return None
    if not all(same_path(above[i + 1].name, part) for i, part in enumerate(reversed(folder))):
        return None
    return above[len(folder) + 1]


def plugins_dir() -> Path:
    """Where the local marketplace keeps its checked plugin copies: ``<uas_home>/marketplace/plugins``."""
    return Path(os.path.abspath(uas_home())) / "marketplace" / "plugins"


def official_marketplace_of(app: str, name) -> bool:
    """``name`` is an official marketplace of ``app`` whose home repository is official (spec 6.1)."""
    try:
        lst = official.load_official()
    except (OSError, ValueError, TypeError, AttributeError):
        return False
    return (isinstance(name, str) and official.is_official_marketplace(app, name, lst)
            and official.official_marketplace_repo(name, lst) is not None)


@dataclass
class LedgerEntry:
    name: str
    kind: str
    source: str
    repo: "str | None"
    sha: "str | None"
    subpath: str
    tree_hash: str
    patches: list
    verdict: str
    override_red: "str | None"
    installed_at: str
    # skill: {"app", "scope", "path", "real_path", "installed_at"}: ``path`` as written for the app and
    # scope, ``real_path`` where it led at install time; every copy is the version tree_hash names.
    # plugin: {"app", "scope", "project_dir", "marketplace", "path", "real_path", "status",
    # "installed_at"}: the copy in the local marketplace (path and real_path; None for an official
    # plugin installed from its official marketplace), and whether the app's command ran ("installed")
    # or the user was given it ("manual_pending")
    targets: list


_ENTRY_KEYS = {f.name for f in fields(LedgerEntry)}

# Installed without a check, on the user's word. Recorded as red with this in front of their words: the apps of a
# computer share the ledger, and versions up to 0.3.2 take a new verdict or field for a corrupt ledger.
UNCHECKED = "unchecked"
_NOT_CHECKED = "[not checked] "


def not_checked(words: str) -> str:
    return _NOT_CHECKED + words


def is_unchecked(entry_reason: "str | None") -> bool:
    return (entry_reason or "").startswith(_NOT_CHECKED)


# Orange (0.4.0) is recorded as yellow with this in the place of an override's reason, for the same versions.
_ORANGE = "[orange]"


def stored(verdict, reason) -> tuple:
    """(verdict, override_red) of an entry for a verdict and its reason: orange in words every version reads."""
    verdict = Verdict(verdict)
    if verdict == Verdict.ORANGE:
        return Verdict.YELLOW.value, _ORANGE
    return verdict.value, reason


def verdict_of(entry: LedgerEntry) -> Verdict:
    """The verdict an entry was installed with (orange read back from its marker)."""
    if entry.verdict == Verdict.YELLOW.value and entry.override_red == _ORANGE:
        return Verdict.ORANGE
    return Verdict(entry.verdict)


def local_time(text: str) -> str:
    """"2026-12-26T13:02:11Z" as the time here, "2026-12-26 05:02" (full run of 1.4.1: the user was told the time of London);
    anything else as it is."""
    try:
        at = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return at.astimezone().strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OSError, OverflowError):
        return text


def shown(entry: LedgerEntry) -> dict:
    """``entry`` for the agent, in the time here: one without a check says so, with the user's words in ``no_check``."""
    out = asdict(entry)
    out["installed_at"] = local_time(out["installed_at"])
    for t in out["targets"]:
        if "installed_at" in t:
            t["installed_at"] = local_time(t["installed_at"])
    if entry.override_red == _ORANGE:
        out.update(verdict=Verdict.ORANGE.value, override_red=None)
    if is_unchecked(entry.override_red):
        out.update(verdict=UNCHECKED, override_red=None, no_check=entry.override_red[len(_NOT_CHECKED):])
    return out


def _corrupt(path, why: str) -> InstallError:
    return InstallError("ledger_corrupt", "The install ledger %s cannot be used (%s). It was not changed: "
                        "nothing is installed or removed until it is fixed or moved away" % (path, why))


def _check_skill_target(name: str, t) -> "str | None":
    """Why the target ``t`` of skill ``name`` is not acceptable, or None (ruling R25.3)."""
    if not isinstance(t, dict) or set(t) != _TARGET_KEYS:
        return "a target has wrong fields"
    app, scope, path, real = t["app"], t["scope"], t["path"], t["real_path"]
    if apps.get(app) is None or scope not in SCOPES or not isinstance(path, str) or not isinstance(real, str):
        return "a target has an unknown app or scope, or no path"
    if not isinstance(t["installed_at"], str):
        return "a target has a wrong date"
    p, r = Path(path), Path(real)
    if any(not x.is_absolute() or ".." in x.parts for x in (p, r)) or len(p.parts) < 4:
        return "a recorded path is not absolute"
    # <root>/<app dir>/skills/<name>, root being the home (user) or the project folder
    root = skill_root(p, app, scope)
    if p.name != name or not same_path(r.name, name) or root is None:
        return "a recorded path is not a %s skill folder named %s" % (app, name)
    here, expected = resolved(p.parent), resolved(skills_dir(app, scope, root))
    if here is None or expected is None or not same_path(here, expected):
        return "a recorded path leads outside the %s %s skills folder" % (app, scope)
    return None


def _check_plugin_target(name: str, t) -> "str | None":
    """Why the target ``t`` of plugin ``name`` is not acceptable, or None (ruling R26.4): a copy in the
    local marketplace must be ``<name>`` directly in the resolved ``<uas_home>/marketplace/plugins``."""
    if not isinstance(t, dict) or set(t) != _PLUGIN_TARGET_KEYS:
        return "a target has wrong fields"
    app, scope, proj, mkt = t["app"], t["scope"], t["project_dir"], t["marketplace"]
    if (app not in apps.PLUGIN_APPS or scope not in SCOPES or t["status"] not in PLUGIN_STATUSES
            or not isinstance(t["installed_at"], str)):
        return "a target has an unknown app, scope or status"
    if scope == "user" and proj is not None:
        return "a user install records a project folder"
    if scope == "project" and (app != "claude" or not isinstance(proj, str) or not Path(proj).is_absolute()
                               or ".." in Path(proj).parts):
        return "a project install has no project folder, or is not for claude"
    path, real = t["path"], t["real_path"]
    if mkt != LOCAL_MARKETPLACE:
        if not official_marketplace_of(app, mkt):
            return "a target names an unknown marketplace"
        return None if path is None and real is None else "an official install records a path"
    if not isinstance(path, str) or not isinstance(real, str):
        return "a target has no path"
    p, r = Path(path), Path(real)
    if any(not x.is_absolute() or ".." in x.parts for x in (p, r)):
        return "a recorded path is not absolute"
    if (p.name != name or not same_path(r.name, name) or p.parent.name != "plugins"
            or p.parent.parent.name != "marketplace"):
        return "a recorded path is not the folder of %s in the local marketplace" % name
    here, expected = resolved(p.parent), resolved(plugins_dir())
    if here is None or expected is None or not same_path(here, expected):
        return "a recorded path leads outside the local marketplace"
    return None


# Target checks by entry kind; a kind without one is not accepted.
_TARGET_CHECKS = {"skill": _check_skill_target, "plugin": _check_plugin_target}


def _target_key(kind: str, t: dict):
    """What must be unique among an entry's targets: a skill's folder; a plugin's app and scope (its
    copy in the local marketplace is shared by every app)."""
    if kind == "plugin":
        return t["app"], t["scope"], os.path.normcase(t["project_dir"] or "")
    return os.path.normcase(t["path"])


def _parse_entry(d) -> "tuple[LedgerEntry | None, str | None]":
    try:
        return _parse(d)
    except TypeError:  # an unhashable value (a list, say) where a name is expected: corrupt, not internal
        return None, "an entry has a field of the wrong type"


def _parse(d) -> "tuple[LedgerEntry | None, str | None]":
    if not isinstance(d, dict) or set(d) != _ENTRY_KEYS:
        return None, "an entry has missing or unknown fields"
    name, kind = d["name"], d["kind"]
    if not valid_name(name):
        return None, "an entry has an invalid name"
    if kind not in _TARGET_CHECKS:
        return None, "an entry has an unknown kind"
    strings = ("source", "subpath", "installed_at")
    if (any(not isinstance(d[k], str) for k in strings)
            or any(d[k] is not None and not isinstance(d[k], str) for k in ("repo", "sha", "override_red"))
            or not isinstance(d["tree_hash"], str) or not _HASH_RE.fullmatch(d["tree_hash"])
            or d["verdict"] not in _VERDICTS
            or not isinstance(d["patches"], list) or any(not isinstance(p, dict) for p in d["patches"])
            or not isinstance(d["targets"], list) or not d["targets"]):
        return None, "an entry has a field of the wrong type"
    seen = set()
    for t in d["targets"]:
        why = _TARGET_CHECKS[kind](name, t)
        if why:
            return None, why
        key = _target_key(kind, t)
        if key in seen:
            return None, "an entry records the same target twice"
        seen.add(key)
    return LedgerEntry(**json.loads(json.dumps(d))), None  # a deep copy


def _lock_file(fh) -> None:
    """Take the system lock on the open file ``fh`` without waiting; OSError when it is not free."""
    if os.name == "nt":
        import msvcrt
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)  # byte 0, which may lie past the end of the file
    else:
        import fcntl
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_file(fh) -> None:
    try:
        if os.name == "nt":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass  # closing the file frees it as well
    finally:
        fh.close()


def holding_lock(fn):
    """Run ``fn``, an install given ``ledger=``, with that ledger's lock held throughout."""
    @functools.wraps(fn)
    def run(*args, ledger, **kw):
        with ledger.locked():
            return fn(*args, ledger=ledger, **kw)
    return run


def holding_lock_to_remove(fn):
    """As ``holding_lock``, for a removal ``fn(name, ..., ledger=)``. With no ledger file nothing is recorded,
    so nothing is locked or created: an invalid name is refused by ``fn`` itself, any other is not installed."""
    @functools.wraps(fn)
    def run(name, *args, ledger, **kw):
        if not os.path.lexists(ledger.path):
            if not valid_name(name):
                return fn(name, *args, ledger=ledger, **kw)  # refuses the name before it reads anything
            raise InstallError("not_installed", "%s is not in the install ledger" % name)
        with ledger.locked():
            return fn(name, *args, ledger=ledger, **kw)
    return run


class Ledger:
    def __init__(self, path: Path, *, lock_wait: float = LOCK_WAIT_SECONDS):
        self.path = Path(path)
        self.lock_wait = lock_wait

    @property
    def lock_path(self) -> Path:
        return self.path.with_name(self.path.name + ".lock")

    def _holder_key(self):
        try:
            where = os.path.realpath(self.lock_path)
        except (OSError, ValueError):
            where = os.path.abspath(self.lock_path)
        return os.path.normcase(where), threading.get_ident()

    @contextlib.contextmanager
    def locked(self):
        """Hold the ledger's lock (see the module notes). Re-entered freely within one thread, by this or any
        other Ledger of the same file; another thread or process waits at most ``lock_wait`` seconds, then
        gets ``InstallError("ledger_busy")``."""
        key = self._holder_key()
        held = _HOLDERS.get(key)
        if held is not None:
            held[1] += 1
            try:
                yield
            finally:
                held[1] -= 1
            return
        fh = self._acquire()
        _HOLDERS[key] = [fh, 1]
        try:
            yield
        finally:
            del _HOLDERS[key]
            if fh is not None:
                _unlock_file(fh)

    def _acquire(self):
        """The open lock file, locked; None when the file system has no locks."""
        lock = self.lock_path
        if is_link(lock):
            raise InstallError("unsafe_path", "The lock file of the install ledger %s is a link; it is not "
                               "used" % lock)
        try:
            lock.parent.mkdir(parents=True, exist_ok=True)
            fh = open(lock, "a+b")  # never truncated, never written: only locked
        except OSError as e:  # a read-only folder, a folder in its place, ...: nothing has been done yet
            if isinstance(e, PermissionError) and not lock.is_dir():
                raise no_write_access(self.path.parent, lock) from None
            raise InstallError("ledger_unavailable", "The lock file of the install ledger %s cannot be opened "
                               "(%s); nothing was changed" % (lock, type(e).__name__)) from None
        deadline = time.monotonic() + max(0.0, float(self.lock_wait))
        try:
            while True:
                try:
                    _lock_file(fh)
                    return fh
                except OSError as e:
                    if e.errno not in _BUSY:  # no locks on this file system: as before, without one
                        fh.close()
                        return None
                if time.monotonic() >= deadline:
                    raise InstallError("ledger_busy", "Another UltimateAISkill install or removal is running "
                                       "(the install ledger %s is locked); try again when it has finished"
                                       % self.path)
                time.sleep(_LOCK_POLL_SECONDS)
        except BaseException:
            fh.close()
            raise

    def _refuse_link(self) -> None:
        if is_link(self.path):
            raise InstallError("unsafe_path", "The install ledger %s is a link; it is not read or written"
                               % self.path)

    def _load(self) -> list:
        self._refuse_link()
        try:
            with open(self.path, "rb") as fh:
                raw = fh.read(_MAX_BYTES + 1)
        except FileNotFoundError:
            return []
        except OSError as e:
            raise _corrupt(self.path, "it cannot be read: %s" % type(e).__name__) from None
        if len(raw) > _MAX_BYTES:
            raise _corrupt(self.path, "it is larger than %d MB" % (_MAX_BYTES // (1024 * 1024)))
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):  # RecursionError: absurdly deep nesting
            raise _corrupt(self.path, "it is not valid JSON in UTF-8") from None
        if (not isinstance(data, dict) or set(data) != {"version", "entries"}
                or type(data["version"]) is not int or data["version"] != VERSION  # not true, not 1.0
                or not isinstance(data["entries"], list)):
            raise _corrupt(self.path, "unexpected structure or version")
        out, names = [], set()
        for d in data["entries"]:
            entry, why = _parse_entry(d)
            if why:
                raise _corrupt(self.path, why)
            if entry.name in names:
                raise _corrupt(self.path, "a skill name is recorded twice")
            names.add(entry.name)
            out.append(entry)
        return out

    def _save(self, entries: list) -> None:
        self._refuse_link()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps({"version": VERSION, "entries": [asdict(e) for e in entries]},
                          ensure_ascii=False, indent=2)
        tmp = self.path.with_name(".%s.%s.tmp" % (self.path.name, secrets.token_hex(4)))
        try:
            with open(tmp, "x", encoding="utf-8", newline="\n") as fh:
                fh.write(text + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            safefs.replace(tmp, self.path)  # a reader may hold the file open for a moment (Windows)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def entries(self) -> list:
        return self._load()

    def get(self, name: str) -> "LedgerEntry | None":
        return next((e for e in self._load() if e.name == name), None)

    def upsert(self, e: LedgerEntry) -> None:
        checked, why = _parse_entry(asdict(e))
        if why:
            raise _corrupt(self.path, "the new entry is invalid: %s" % why)
        with self.locked():  # read and write as one step
            entries = self._load()
            if any(x.name == e.name for x in entries):
                entries = [checked if x.name == e.name else x for x in entries]
            else:
                entries.append(checked)
            self._save(entries)

    def remove(self, name: str) -> None:
        if not os.path.lexists(self.path):  # nothing recorded: nothing to lock or to create
            return
        with self.locked():
            entries = self._load()
            kept = [e for e in entries if e.name != name]
            if len(kept) != len(entries):
                self._save(kept)
