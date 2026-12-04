"""Which local folders ``fetch`` may copy into the quarantine.

SKILL.md pre-approves ``fetch`` and ``show``, so together they would print any local folder without a
permission prompt. ``fetch`` therefore refuses a local folder (``local_folder_refused``) when:

* it is the user's home folder, a folder above it, or the root of a file system;
* it is, lies inside, or holds a well-known place of keys, passwords, tokens or browser profiles
  (``SECRET_PLACES``; the dot folders of keys and cloud credentials are the scanner's own list);
* nothing in it is a skill, a plugin or a marketplace: no SKILL.md, plugin manifest or marketplace file within
  ``MAX_LEVEL`` folder levels of it (the folder itself is level 0; ``plugins/<plugin>/skills/<skill>/SKILL.md``,
  the deepest layout of a collection, is level 4). Looked for level by level, links not followed, at most
  ``Limits.max_files`` entries.

The folder and the places are compared as written and with every link resolved, so a link or junction to a
private place is refused as well. Links to GitHub are not concerned.
"""
import os
from pathlib import Path

from . import safefs
from .paths import user_home
from .quarantine import Limits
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
)
# A skill, a plugin or a marketplace: one of these files (lower case) in the folder of the skill, plugin or
# marketplace, which must sit at most MAX_LEVEL folders below the folder that is fetched.
_MARKERS = (("skill.md",), (".claude-plugin", "plugin.json"), (".codex-plugin", "plugin.json"),
            (".claude-plugin", "marketplace.json"), (".agents", "plugins", "marketplace.json"))
MAX_LEVEL = 4
_DEEPEST = MAX_LEVEL + max(len(m) for m in _MARKERS) - 1  # the deepest folder whose files are looked at
_GIVE_ITS_FOLDER = "it is not copied for a check. Give the folder of the skill or plugin itself"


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


def _places():
    for base, segments in SECRET_PLACES:
        for root in _bases()[base]:
            yield root.joinpath(*segments)


def _is_marker(folders: tuple, name: str) -> bool:
    """The file ``name`` in the folder ``folders`` (below the fetched one) marks a skill, plugin or marketplace
    whose own folder is within MAX_LEVEL levels."""
    path = folders + (name,)
    return any(len(path) >= len(m) and path[-len(m):] == m and len(path) - len(m) <= MAX_LEVEL for m in _MARKERS)


def _holds_a_candidate(root: Path, max_entries: int) -> bool:
    """A SKILL.md, plugin manifest or marketplace file within MAX_LEVEL levels of ``root``: looked for level by
    level (the shallow ones first), links and junctions never followed, at most ``max_entries`` entries."""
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
                    return False
                if safefs.is_link(e.path):
                    continue
                if e.is_dir(follow_symlinks=False):
                    if len(folders) < _DEEPEST:
                        deeper.append((e.path, folders + (e.name.lower(),)))
                elif e.is_file(follow_symlinks=False) and _is_marker(folders, e.name.lower()):
                    return True
        level = deeper
    return False


def refusal(folder, *, max_files: int = Limits().max_files) -> "str | None":
    """Why ``fetch`` must not copy the local ``folder`` (the message for ``local_folder_refused``), or None."""
    forms = _forms(folder)
    if any(len(f) <= 1 for f in forms):
        return "This folder is the root of a disk, above your home folder: %s" % _GIVE_ITS_FOLDER
    for home in _homes():
        if any(_under(h, f) for h in _forms(home) for f in forms):
            return "This folder is your home folder or a folder above it: %s" % _GIVE_ITS_FOLDER
    for place in _places():
        if any(_under(f, p) or _under(p, f) for p in _forms(place) for f in forms):
            return ("This folder is, is inside or holds %s, a place of keys, passwords, tokens or browser "
                    "profiles: %s" % (place, _GIVE_ITS_FOLDER))
    if not _holds_a_candidate(Path(folder), max_files):
        return ("Nothing in this folder is a skill, a plugin or a marketplace (no SKILL.md, plugin manifest or "
                "marketplace file within %d folder levels): %s" % (MAX_LEVEL, _GIVE_ITS_FOLDER))
    return None
