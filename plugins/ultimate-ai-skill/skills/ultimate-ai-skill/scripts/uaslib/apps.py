"""The AI apps UltimateAISkill works in: the folders they read skills from, which of them is running it now,
and which skills and plugins fit each.

Checked on the installed apps on 2026-12-11 (Claude Code, Codex 26.12, Kilo Code 7.8, DeepSeek Harness 0.2,
Antigravity 2.39 with its ``agy`` program):

- A skill (a folder with SKILL.md) works in all five. A plugin does not: Codex and Antigravity also take
  plugins in Claude Code's format (Antigravity converts them), Kilo Code has no plugins of this kind, and a
  DeepSeek Harness plugin is an npm package, which is not installed here.
- ``~/.agents/skills`` is read by Codex, Kilo Code and DeepSeek Harness, not by Antigravity; a project's
  ``.agents/skills`` by all four. Kilo Code also reads Claude Code's skills folder.
"""
import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class App:
    id: str
    title: str
    user: tuple  # the folder in the home folder that holds ``skills``
    project: tuple  # the same in a project
    cli: str  # its command-line program
    homes: tuple  # folders in the home folder that show that the app is on this computer
    marks: tuple  # environment variables the app sets for the commands it runs
    names: tuple  # other names people use for it
    hint: str  # what to do when an installed skill does not show up
    experimental: bool = False  # built and tested without the app's own chat: nobody has tried it there yet

    def folder(self, scope: str) -> tuple:
        return self.user if scope == "user" else self.project


_APPS = {a.id: a for a in (
    App("claude", "Claude Code", (".claude",), (".claude",), "claude", ((".claude",),),
        ("CLAUDECODE",), ("claude-code", "claudecode"), "если скилл не появился — `/reload-skills`"),
    App("codex", "Codex (the ChatGPT desktop app, the CLI, the IDE extension)", (".agents",), (".agents",),
        "codex", ((".codex",),), ("CODEX_THREAD_ID",), ("chatgpt", "openai"), "если не появился — перезапустите Codex"),
    App("kilo", "Kilo Code", (".kilo",), (".kilo",), "kilo", ((".kilo",), (".config", "kilo")),
        ("KILO_PID",), ("kilocode", "kilo-code"), "если не появился — наберите `/reload` или начните новый чат Kilo Code"),
    App("dsh", "DeepSeek Harness", (".dsh",), (".dsh",), "dsh", ((".dsh",),), ("DSH_SHELL",),
        ("deepseek", "deepseek-harness"), "появится сам; если нет — начните новый чат DeepSeek Harness"),
    App("antigravity", "Antigravity (the app, the VS Code extension, the agy CLI)", (".gemini", "config"),
        (".agents",), "agy", ((".gemini", "config"), (".gemini", "antigravity"), (".gemini", "antigravity-cli")),
        ("ANTIGRAVITY_CONVERSATION_ID", "ANTIGRAVITY_AGENT", "ANTIGRAVITY_TRAJECTORY_ID"),
        ("gemini", "agy", "google"), "если не появился — начните новый чат Antigravity (в CLI — `/skills reload`)",
        experimental=True),
)}
IDS = tuple(_APPS)
BOTH = ("claude", "codex")  # what ``--target both`` has always meant
PLUGIN_APPS = ("claude", "codex", "antigravity")  # apps a checked plugin can be installed into
_NAMES = {n: a.id for a in _APPS.values() for n in (a.id,) + a.names}

# Skills folders that more than their own app reads: (folder, scope) -> the apps, scope None for either
_READERS = (((".agents",), "user", ("codex", "kilo", "dsh")),
            ((".agents",), "project", ("codex", "kilo", "dsh", "antigravity")),
            ((".claude",), None, ("claude", "kilo")))
# A copy of this skill under one of these folders is run by one of these apps
_PLACES = (((".claude", "plugins"), ("claude",)), ((".claude", "skills"), ("claude", "kilo")),
           ((".codex",), ("codex",)), ((".kilo",), ("kilo",)), ((".kilocode",), ("kilo",)), ((".dsh",), ("dsh",)),
           ((".gemini",), ("antigravity",)), ((".agents", "plugins"), ("antigravity",)),
           ((".agents", "skills"), ("codex", "kilo", "dsh", "antigravity")))

# The plugin formats and the apps that load them; a plugin of an unknown format counts as Claude Code's, the
# format of every marketplace and catalog that does not say otherwise
FORMATS = {"skill": IDS, "claude": ("claude", "codex", "antigravity"), "codex": ("codex",),
           "antigravity": ("antigravity",), "dsh": ("dsh",)}


def get(app) -> "App | None":
    return _APPS.get(app) if isinstance(app, str) else None


def short(app: str) -> str:
    """The app's name in a sentence, without the list of its variants."""
    return _APPS[app].title.split(" (")[0]


def experimental(asked) -> list:
    """What to say about each app of ``asked`` that is supported only as an experiment."""
    return ["Support for %s is experimental: it was built from the app's documentation and files and not tried in "
            "its chat yet, so check that what was installed shows up there. The security scan is the same as for the "
            "other apps" % short(a) for a in dict.fromkeys(asked) if a in _APPS and _APPS[a].experimental]


def parse_names(text: str) -> list:
    """App ids from a comma-separated list of ids or other names ("both": Claude Code and Codex), each once;
    ValueError for an unknown name or an empty list."""
    out = []
    for part in text.split(","):
        name = re.sub(r"[\s_]+", "-", part.strip().lower())
        if not name:
            continue
        ids = BOTH if name == "both" else (_NAMES.get(name),)
        if None in ids:
            raise ValueError("unknown app %r (apps: %s, both; several: kilo,dsh)" % (part.strip()[:40], ", ".join(IDS)))
        out += [i for i in ids if i not in out]
    if not out:
        raise ValueError("no app given (apps: %s, both; several: kilo,dsh)" % ", ".join(IDS))
    return out


def also_read_by(app: str, scope: str) -> list:
    """The other apps that read the skills folder of ``app``: a skill installed there shows up in them too."""
    folder = _APPS[app].folder(scope)
    for place, where, readers in _READERS:
        if place == folder and where in (None, scope):
            return [a for a in readers if a != app]
    return []


def _by_folder(script) -> tuple:
    """The apps that could have started the copy at ``script``: those that read the nearest known folder."""
    parts = [p.lower() for p in Path(script).parts]
    best, at = (), -1
    for place, readers in _PLACES:
        for i in range(len(parts) - len(place), -1, -1):
            if tuple(parts[i:i + len(place)]) == place:
                if i > at:
                    best, at = readers, i
                break
    return best


def running_in(script, env) -> dict:
    """Which app runs this: ``{"app", "how", "possible"}``; ``app`` is None when it cannot be told.

    The folder the script is in decides when only one app reads it; an environment mark may be left by another
    app (Claude Code that started the Codex CLI), so among several readers, and outside every known folder, a
    mark decides only when it points to exactly one of them."""
    readers = _by_folder(script)
    marked = tuple(a.id for a in _APPS.values() if any(env.get(m) for m in a.marks))
    if len(readers) == 1:
        return {"app": readers[0], "how": "folder", "possible": list(readers)}
    both = [a for a in (readers or IDS) if a in marked]
    if len(both) == 1:
        return {"app": both[0], "how": "folder and environment" if readers else "environment", "possible": both}
    return {"app": None, "how": None, "possible": both or list(readers or IDS)}


def formats_of(kind: str, formats) -> list:
    """The known ones of ``formats``, each once; without any, a skill is "skill" and a plugin Claude Code's."""
    known = [f for f in formats if isinstance(f, str) and f in FORMATS] if isinstance(formats, (list, tuple)) else []
    return list(dict.fromkeys(known)) or ["claude" if kind == "plugin" else "skill"]


def fits(kind: str, formats) -> list:
    """The apps a candidate works in: a skill in all, a plugin by its formats (``FORMATS``)."""
    known = formats_of(kind, formats)
    return [a for a in IDS if any(a in FORMATS[f] for f in known)]
