"""Which local folders ``fetch`` may copy into the quarantine.

SKILL.md pre-approves ``fetch`` and ``show``, so together they would print any local folder without a
permission prompt. ``fetch`` therefore refuses a local folder (``local_folder_refused``) when:

* it is the user's home folder, a folder above it, or the root of a file system;
* it is, lies inside, or holds a well-known place of keys, passwords, tokens or browser profiles
  (``SECRET_PLACES``; the dot folders of keys and cloud credentials are the scanner's own list);
* it is, or holds, the own folder of a coding agent (``AGENT_FOLDERS``: ``~/.claude``, ``~/.codex``,
  ``~/.cursor``, ``~/.gemini`` and the like), which keeps skills next to its tokens and settings: a skill
  folder inside it may still be fetched, unless it holds one of the token files listed in ``SECRET_PLACES``;
* nothing in it is a skill, a plugin or a marketplace: no SKILL.md, plugin manifest or marketplace file within
  ``MAX_LEVEL`` folder levels of it (the folder itself is level 0; ``plugins/<plugin>/skills/<skill>/SKILL.md``,
  the deepest layout of a collection, is level 4). Looked for level by level, links not followed, the tools'
  folders ``_SKIPPED`` (node_modules, .git, virtual environments, caches) not entered.

A path that starts with two backslashes (a network share such as a localhost admin share, or a device,
long-path or GLOBALROOT spelling of a local folder) is refused outright: a local copy is asked for instead.
Otherwise the folder, its parents, the home folders, their parents and the places are compared by file
identity (device and file number, with links resolved), so another spelling of the same folder (letter case,
a short 8.3 name, a firmlink, a link or junction) is the same folder; the paths are compared as text as well,
for places that do not exist. Everything the copy would visit inside the folder is compared by identity too
(a bind mount or a hard link of a private place inside it); a clone's ``.git`` folder is not copied
(``quarantine.is_vcs_folder``), so it is neither walked nor counted. Links to GitHub are not concerned.

Both walks stop after ``Limits.max_files`` entries; a folder they could not look through to the end is too big
to check here and is refused: never "nothing found" from a search that was cut short.
"""
import os
from pathlib import Path

from . import safefs
from .paths import user_home
from .quarantine import Limits, is_vcs_folder
from .scanner.manifests import EXTENSION, PLUGIN_MANIFESTS
from .scanner.rules import _KEY_GATE  # the dot folders of keys and cloud credentials that the scanner knows

# (base, segments). Bases: "home" the home folder; "config" its .config folder (or XDG_CONFIG_HOME); "roaming"
# and "local" its AppData folders (or APPDATA and LOCALAPPDATA); "library" its Library folder (macOS).
SECRET_PLACES = tuple(("home", (name,)) for name in _KEY_GATE) + (
    ("home", (".azure",)), ("home", (".git-credentials",)), ("home", (".npmrc",)), ("home", (".pgpass",)),
    ("config", ("gcloud",)), ("config", ("gh",)),
    # the tokens of the coding agents themselves
    ("home", (".claude", ".credentials.json")), ("home", (".codex", "auth.json")),
    # browser profiles
    ("home", (".mozilla",)), ("config", ("google-chrome",)), ("config", ("chromium",)),
    ("config", ("BraveSoftware",)), ("config", ("microsoft-edge",)), ("config", ("vivaldi",)),
    ("config", ("opera",)), ("config", ("yandex-browser",)),
    ("local", ("Google", "Chrome")), ("local", ("Microsoft", "Edge")), ("local", ("BraveSoftware",)),
    ("local", ("Chromium",)), ("local", ("Vivaldi",)), ("local", ("Yandex",)),
    ("roaming", ("Mozilla",)), ("roaming", ("Opera Software",)),
    ("library", ("Application Support", "Google")), ("library", ("Application Support", "Firefox")),
    ("library", ("Application Support", "BraveSoftware")), ("library", ("Application Support", "Microsoft Edge")),
    ("library", ("Application Support", "Chromium")), ("library", ("Application Support", "Vivaldi")),
    ("library", ("Application Support", "Yandex")), ("library", ("Safari",)), ("library", ("Cookies",)),
    # the system's own stores of passwords and keys
    ("library", ("Keychains",)), ("home", (".local", "share", "keyrings")), ("home", (".password-store",)),
    ("roaming", ("Microsoft", "Credentials")), ("local", ("Microsoft", "Credentials")),
    ("roaming", ("Microsoft", "Protect")), ("roaming", ("Microsoft", "Vault")), ("local", ("Microsoft", "Vault")),
    # token and server files of other coding agents, and the editors' own data folders
    ("home", (".cursor", "mcp.json")), ("home", (".gemini", "oauth_creds.json")),
    ("home", (".codeium", "windsurf", "mcp_config.json")), ("config", ("github-copilot", "hosts.json")),
    ("home", (".gemini", "config", "mcp_config.json")), ("home", (".dsh", ".credentials.yaml")),
    ("home", (".local", "share", "kilo", "auth.json")),
    ("config", ("github-copilot", "apps.json")), ("home", (".local", "share", "opencode", "auth.json")),
    ("roaming", ("Cursor",)), ("roaming", ("Code",)), ("roaming", ("Windsurf",)),
    ("config", ("Cursor",)), ("config", ("Code",)), ("config", ("Windsurf",)),
    ("library", ("Application Support", "Cursor")), ("library", ("Application Support", "Code")),
    ("library", ("Application Support", "Windsurf")),
)
# The own folders of coding agents: skills, settings and tokens side by side. The folder itself and every folder
# that holds it are refused; a folder inside it is not (unless it holds a token file of SECRET_PLACES).
AGENT_FOLDERS = (
    ("home", (".claude",)), ("home", (".codex",)), ("home", (".cursor",)), ("home", (".gemini",)),
    ("home", (".continue",)), ("home", (".codeium",)), ("home", (".windsurf",)), ("home", (".aider",)),
    ("home", (".copilot",)), ("home", (".kiro",)), ("home", (".qwen",)), ("home", (".local", "share", "opencode")),
    ("config", ("github-copilot",)), ("config", ("opencode",)),
    ("home", (".gemini", "config")), ("home", (".gemini", "antigravity")), ("home", (".dsh",)), ("home", (".kilo",)),
    ("config", ("kilo",)), ("home", (".local", "share", "kilo")),
)
# A skill, a plugin or a marketplace: one of these files (lower case) in the folder of the skill, plugin or
# marketplace, which must sit at most MAX_LEVEL folders below the folder that is fetched.
_MARKERS = (("skill.md",), (EXTENSION,), (".claude-plugin", "marketplace.json"),
            (".agents", "plugins", "marketplace.json")) + tuple(tuple(m.split("/")) for m, _f in PLUGIN_MANIFESTS)
MAX_LEVEL = 4
# Folders of tools that hold no skill of their own: the search for a skill does not enter them (the search for
# private places inside the folder does).
_SKIPPED = frozenset(("node_modules", ".git", ".venv", "venv", "__pycache__"))
_DEEPEST = MAX_LEVEL + max(len(m) for m in _MARKERS) - 1  # the deepest folder whose files are looked at
_GIVE_ITS_FOLDER = "it is not copied for a check. Give the folder of the skill or plugin itself"
_BACKSLASHES = chr(92) * 2
_TOO_BIG = ("This folder holds more than %d files and folders, too big to check here for keys, tokens and other "
            "private files and for a skill: " + _GIVE_ITS_FOLDER)


def _key(path) -> tuple:
    return tuple(os.path.normcase(p) for p in Path(path).parts)


def _forms(path) -> list:
    """The path as written (made absolute) and with its links resolved."""
    out = [_key(os.path.abspath(path))]
    try:
        out.append(_key(Path(path).resolve()))
    except (OSError, RuntimeError):  # RuntimeError: a link loop on Python 3.10-3.12
        pass
    return out


def _under(inner: tuple, outer: tuple) -> bool:
    return len(inner) >= len(outer) and inner[:len(outer)] == outer


def _real(path) -> Path:
    try:
        return Path(path).resolve()
    except (OSError, RuntimeError):  # RuntimeError: a link loop on Python 3.10-3.12
        return Path(os.path.abspath(path))


def _network_or_device(folder) -> bool:
    """A path that starts with two backslashes (or, on Windows, two slashes), as written or once resolved:
    a network share or a device or long-path spelling. Compared by identity they may not match the folders
    they name, so they are never copied."""
    spellings = [os.fspath(folder), str(Path(folder)), str(_real(folder))]
    starts = (_BACKSLASHES, "//") if os.name == "nt" else (_BACKSLASHES,)
    return any(s.startswith(starts) for s in spellings)


class _Identities:
    """File identities (device, file number) of folders and their parents, links resolved, each asked once."""

    def __init__(self):
        self._seen = {}

    def of(self, path):
        key = str(path)
        if key not in self._seen:
            try:
                st = os.stat(path)
                self._seen[key] = (st.st_dev, st.st_ino) if st.st_ino else None  # 0: no stable number here
            except (OSError, ValueError):
                self._seen[key] = None
        return self._seen[key]

    def chain(self, path) -> list:
        """Identities of ``path`` (links resolved) and of every folder above it; None where unknown."""
        real = _real(path)
        return [self.of(p) for p in (real, *real.parents)]


def _homes() -> list:
    out = [user_home()]
    try:
        out.append(Path.home())
    except (RuntimeError, KeyError, OSError):
        pass
    return out


def _bases() -> dict:
    homes = _homes()

    def env(name):
        value = os.environ.get(name)
        return [Path(value)] if value else []
    return {"home": homes, "config": [h / ".config" for h in homes] + env("XDG_CONFIG_HOME"),
            "roaming": [h / "AppData" / "Roaming" for h in homes] + env("APPDATA"),
            "local": [h / "AppData" / "Local" for h in homes] + env("LOCALAPPDATA"),
            "library": [h / "Library" for h in homes]}


def _places(table=SECRET_PLACES):
    bases = _bases()
    for base, segments in table:
        for root in bases[base]:
            yield root.joinpath(*segments)


def _is_marker(folders: tuple, name: str) -> bool:
    """The file ``name`` in the folder ``folders`` (below the fetched one) marks a skill, plugin or marketplace
    whose own folder is within MAX_LEVEL levels."""
    path = folders + (name,)
    return any(len(path) >= len(m) and path[-len(m):] == m and len(path) - len(m) <= MAX_LEVEL for m in _MARKERS)


def _inside(root: Path, ids, watched: dict, max_entries: int) -> tuple:
    """(the watched place found among the entries the copy would visit inside ``root``, or None; whether the
    walk stopped after ``max_entries`` entries). ``watched`` maps file identities to their places. Links and
    junctions are not followed, as the copy does not follow them; a ``.git`` folder, which the copy leaves out,
    is not entered or counted; nothing else is skipped."""
    stack, seen = [str(root)], 0
    while stack:
        try:
            with os.scandir(stack.pop()) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            if safefs.is_link(e.path):
                seen += 1
                if seen > max_entries:
                    return None, True
                continue
            if is_vcs_folder(e.name) and e.is_dir(follow_symlinks=False):
                continue  # not copied (quarantine.copy_local), so not checked or counted
            seen += 1
            if seen > max_entries:
                return None, True
            place = watched.get(ids.of(e.path))
            if place is not None:
                return place, False
            if e.is_dir(follow_symlinks=False):
                stack.append(e.path)
    return None, False


def _holds_a_candidate(root: Path, max_entries: int) -> "bool | None":
    """A SKILL.md, plugin manifest or marketplace file within MAX_LEVEL levels of ``root``: looked for level by
    level (the shallow ones first), links and junctions never followed, the tools' folders not entered. None
    when it stopped after ``max_entries`` entries without finding one: not known."""
    level, seen = [(str(root), ())], 0
    while level:
        deeper = []
        for folder, folders in level:
            try:
                with os.scandir(folder) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                continue
            for e in entries:
                seen += 1
                if seen > max_entries:
                    return None
                if safefs.is_link(e.path):
                    continue
                if e.is_dir(follow_symlinks=False):
                    if len(folders) < _DEEPEST and e.name.lower() not in _SKIPPED:
                        deeper.append((e.path, folders + (e.name.lower(),)))
                elif e.is_file(follow_symlinks=False) and _is_marker(folders, e.name.lower()):
                    return True
        level = deeper
    return False


def refusal(folder, *, max_files: int = Limits().max_files) -> "str | None":
    """Why ``fetch`` must not copy the local ``folder`` (the message for ``local_folder_refused``), or None."""
    if _network_or_device(folder):
        return ("This is a network or device path (it starts with two backslashes): it is not copied for a check. "
                "Copy the skill or plugin to an ordinary local folder first and give that folder")
    forms, ids = _forms(folder), _Identities()
    chain = ids.chain(folder)  # the folder itself first, then the folders above it
    me = chain[0]
    if any(len(f) <= 1 for f in forms) or len(chain) == 1:
        return "This folder is the root of a disk, above your home folder: %s" % _GIVE_ITS_FOLDER
    for home in _homes():
        if (me is not None and me in ids.chain(home)) or any(_under(h, f) for h in _forms(home) for f in forms):
            return "This folder is your home folder or a folder above it: %s" % _GIVE_ITS_FOLDER
    for place in _places():
        around = ids.chain(place)  # the place, then the folders that hold it
        inside = around[0] is not None and around[0] in chain
        holds = me is not None and me in around[1:]
        if inside or holds or any(_under(f, p) or _under(p, f) for p in _forms(place) for f in forms):
            return ("This folder is, is inside or holds %s, a place of keys, passwords, tokens or browser "
                    "profiles: %s" % (place, _GIVE_ITS_FOLDER))
    for place in _places(AGENT_FOLDERS):  # the agent's folder itself, or one that holds it; not one inside it
        around = ids.chain(place)
        if (me is not None and me in around) or any(_under(p, f) for p in _forms(place) for f in forms):
            return ("This folder is or holds %s, a coding agent's own folder with its tokens and settings, a place "
                    "of keys, passwords, tokens or browser profiles: %s" % (place, _GIVE_ITS_FOLDER))
    watched = {}
    for place in [*_homes(), *_places(), *_places(AGENT_FOLDERS)]:
        key = ids.of(place)
        if key is not None:
            watched.setdefault(key, place)
    found, stopped = _inside(Path(folder), ids, watched, max_files)
    if found is not None:
        return ("This folder holds %s (the same folder or file under another name), a place of keys, passwords, "
                "tokens or browser profiles: %s" % (found, _GIVE_ITS_FOLDER))
    if stopped:  # never let through a folder that was not looked through to the end
        return _TOO_BIG % max_files
    marker = _holds_a_candidate(Path(folder), max_files)
    if marker is None:
        return _TOO_BIG % max_files
    if not marker:
        return ("Nothing in this folder is a skill, a plugin or a marketplace (no SKILL.md, plugin manifest or "
                "marketplace file within %d folder levels): %s" % (MAX_LEVEL, _GIVE_ITS_FOLDER))
    return None
