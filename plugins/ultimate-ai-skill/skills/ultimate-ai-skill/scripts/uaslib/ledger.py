"""Install ledger ``<uas_home>/installed.json`` (spec 8): what UltimateAISkill installed, and where.

Only a folder recorded here is ever replaced or removed, so the file is checked every time it is
read: a file that cannot be read, has the wrong shape, or records a path that is not the skill's
own folder in the skills folder of its app and scope -- compared with every link resolved, since the
app and skills folders may be the user's own links (ruling R25a) -- is ``ledger_corrupt``: it is
reported and never overwritten.  Writes are atomic (a temporary file in the same folder, then ``os.replace``).
"""
import json
import os
import re
import secrets
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from .models import Verdict
from .paths import user_home
from .safefs import is_link, resolved, same_path

VERSION = 1
_MAX_BYTES = 10 * 1024 * 1024  # a ledger of real installs is a few kilobytes
APP_DIRS = {"claude": ".claude", "codex": ".agents"}  # <root>/<dir>/skills/<name> (spec 8.1, 8.2)
SCOPES = ("user", "project")
_NAME_RE = re.compile(r"[a-z0-9-]{1,64}")  # fullmatch: a trailing newline does not slip through
_HASH_RE = re.compile(r"[0-9a-f]{64}")
# DOS device names: such a folder cannot be created on Windows, so the name is refused everywhere
_RESERVED = {"con", "prn", "aux", "nul"} | {"%s%d" % (p, i) for p in ("com", "lpt") for i in range(1, 10)}
_TARGET_KEYS = {"app", "scope", "path", "real_path", "installed_at"}
_VERDICTS = {v.value for v in Verdict}


class InstallError(Exception):
    """A refused install or uninstall; the CLI reports ``code`` with exit code 3."""

    def __init__(self, code: str, message: str):
        super().__init__("%s: %s" % (code, message))
        self.code = code
        self.message = message


def valid_name(name) -> bool:
    return isinstance(name, str) and bool(_NAME_RE.fullmatch(name)) and name not in _RESERVED


def skills_dir(app: str, scope: str, project_dir=None) -> Path:
    """The skills folder of ``app`` for ``scope``: the user's home or ``project_dir``."""
    if app not in APP_DIRS or scope not in SCOPES:
        raise InstallError("bad_target", "Unknown app or scope (apps: claude, codex; scopes: user, project)")
    if scope == "user":
        root = user_home()
    elif project_dir is None:
        raise InstallError("bad_project_dir", "A project install needs the project folder")
    else:
        root = Path(project_dir)
    return Path(os.path.abspath(root)) / APP_DIRS[app] / "skills"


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
    # {"app", "scope", "path", "real_path", "installed_at"}: ``path`` as written for the app and scope,
    # ``real_path`` where it led at install time; every copy is the version tree_hash names
    targets: list


_ENTRY_KEYS = {f.name for f in fields(LedgerEntry)}


def _corrupt(path, why: str) -> InstallError:
    return InstallError("ledger_corrupt", "The install ledger %s cannot be used (%s). It was not changed: "
                        "nothing is installed or removed until it is fixed or moved away" % (path, why))


def _check_skill_target(name: str, t) -> "str | None":
    """Why the target ``t`` of skill ``name`` is not acceptable, or None (ruling R25.3)."""
    if not isinstance(t, dict) or set(t) != _TARGET_KEYS:
        return "a target has wrong fields"
    app, scope, path, real = t["app"], t["scope"], t["path"], t["real_path"]
    if app not in APP_DIRS or scope not in SCOPES or not isinstance(path, str) or not isinstance(real, str):
        return "a target has an unknown app or scope, or no path"
    if not isinstance(t["installed_at"], str):
        return "a target has a wrong date"
    p, r = Path(path), Path(real)
    if any(not x.is_absolute() or ".." in x.parts for x in (p, r)) or len(p.parts) < 4:
        return "a recorded path is not absolute"
    # <root>/<app dir>/skills/<name>, root being the home (user) or the project folder
    if (p.name != name or not same_path(r.name, name) or p.parent.name != "skills"
            or not same_path(p.parent.parent.name, APP_DIRS[app])):
        return "a recorded path is not a %s skill folder named %s" % (app, name)
    root = None if scope == "user" else p.parents[2]
    here, expected = resolved(p.parent), resolved(skills_dir(app, scope, root))
    if here is None or expected is None or not same_path(here, expected):
        return "a recorded path leads outside the %s %s skills folder" % (app, scope)
    return None


# Target checks by entry kind; a kind without one (plugins come in Task 15) is not accepted.
_TARGET_CHECKS = {"skill": _check_skill_target}


def _parse_entry(d) -> "tuple[LedgerEntry | None, str | None]":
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
        key = os.path.normcase(t["path"])
        if key in seen:
            return None, "an entry records the same path twice"
        seen.add(key)
    return LedgerEntry(**json.loads(json.dumps(d))), None  # a deep copy


class Ledger:
    def __init__(self, path: Path):
        self.path = Path(path)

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
            os.replace(tmp, self.path)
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
        entries = self._load()
        if any(x.name == e.name for x in entries):
            entries = [checked if x.name == e.name else x for x in entries]
        else:
            entries.append(checked)
        self._save(entries)

    def remove(self, name: str) -> None:
        entries = self._load()
        kept = [e for e in entries if e.name != name]
        if len(kept) != len(entries):
            self._save(kept)
