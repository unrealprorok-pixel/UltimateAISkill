"""Which local folders ``fetch`` may copy into the quarantine.

SKILL.md pre-approves ``fetch`` and ``show``, so together they would print any local folder without a
permission prompt. ``fetch`` therefore refuses a local folder (``local_folder_refused``) when:

* it is the user's home folder, a folder above it, or the root of a file system;
* it is, lies inside, or holds a well-known place of keys, passwords, tokens or browser profiles
  (``SECRET_PLACES``; the dot folders of keys and cloud credentials are the scanner's own list);
* nothing in it is a skill, a plugin or a marketplace: no SKILL.md, plugin manifest or marketplace file among
  the files the copy would take (links not followed, at most ``Limits.max_files`` files, in the copy's order).

The folder and the places are compared as written and with every link resolved, so a link or junction to a
private place is refused as well. Links to GitHub are not concerned.
"""
import os
from pathlib import Path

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
# A skill, a plugin or a marketplace: SKILL.md anywhere, or one of these files (relative, lower case).
_MARKERS = (".claude-plugin/plugin.json", ".codex-plugin/plugin.json", ".claude-plugin/marketplace.json",
            ".agents/plugins/marketplace.json")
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


def _holds_a_candidate(root: Path, max_files: int) -> bool:
    """A SKILL.md, plugin manifest or marketplace file among the first ``max_files`` files that the copy takes
    (os.walk in sorted order, links not followed)."""
    files = 0
    for cur, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(cur, d)))
        rel = Path(cur).relative_to(root).as_posix().lower()
        for name in sorted(filenames):
            if os.path.islink(os.path.join(cur, name)):
                continue
            files += 1
            if files > max_files:
                return False
            low = name.lower()
            path = low if rel == "." else rel + "/" + low
            if low == "skill.md" or any(path == m or path.endswith("/" + m) for m in _MARKERS):
                return True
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
                "marketplace file): %s" % _GIVE_ITS_FOLDER)
    return None
