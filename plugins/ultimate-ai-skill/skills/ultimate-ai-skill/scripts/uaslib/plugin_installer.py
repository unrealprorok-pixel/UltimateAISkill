"""Installing checked plugins into Claude Code, Codex and Antigravity (spec 8, ruling R26).

- A plugin goes through the local marketplace ``<uas_home>/marketplace`` ("ultimateaiskill-local"),
  one for both apps: the checked copy from the quarantine is put in ``plugins/<name>`` with the
  skills' checks (stored scan, tree hash, copy hash, link-safe swap and rollback, red only with a
  reason), both manifests list every plugin the ledger records there, and the apps install it from
  that folder. So exactly the scanned version is installed, never what its author has now. Antigravity
  takes the same checked folder with ``agy plugin install <folder>`` and copies it, converting Claude Code's
  format; it replaces a plugin of the same name without asking, so one that is not ours stops the install.
- Kilo Code and DeepSeek Harness take no plugins of this kind, and Antigravity none made for Codex only: the
  refusal names the skills inside, each of which can be fetched, scanned and installed on its own. Claude Code
  and Codex take a plugin made for another app from a marketplace and load what lies in their own places
  (checked on both): it is installed, with a warning.
- An official plugin (meta.official: name and repository official) is installed natively from the
  app's official marketplace for its repository, with no copy. An app that has no official
  marketplace for that repository gets the checked copy, as an official skill does.
- The app commands run only after the copy, the manifests and the ledger are committed, through the
  runner (never a shell; ruling R26.1 for .cmd launchers). A command that cannot run -- no CLI, an
  unsafe launcher, a failure, a timeout -- is given to the user in ``manual_commands``, and the
  ledger says ``manual_pending`` for that app, never ``installed``.
"""
import json
import os
import re
import secrets
import shutil
from dataclasses import dataclass, replace
from pathlib import Path

from . import apps, official
from .install_checks import (check_ours, check_source, checked_quarantine, hash_or_none, named_exactly, plugin_name,
                             real_dest, red_override, stored_verdict, unsafe)
from .installer import IncompleteUndo, InstallError, PartialUninstall, _now, _rollback, _Step, _swap_in
from .procrun import batch_safe, is_batch
from .ledger import (LOCAL_MARKETPLACE, Ledger, LedgerEntry, holding_lock, holding_lock_to_remove,
                     official_marketplace_of, plugins_dir, valid_name)
from .models import Verdict
from .paths import user_home
from .safefs import is_link, plain_tree, remove_tree, rename, resolved, same_path, sibling
from .scanner.manifests import plugin_formats
from .verdict import apply_raise

__all__ = ["LOCAL_MARKETPLACE", "install_official_plugin", "install_plugin", "manual_command",
           "uninstall_plugin", "write_local_marketplace"]

HINTS = {"claude": "выполните `/reload-plugins` или перезапустите Claude Code",
         "codex": "плагин заработает в новой сессии Codex",
         "antigravity": "плагин заработает в новом чате Antigravity"}
CODEX_CATEGORY = "Productivity"  # a category from the Codex docs; one neutral bucket for any plugin
_CODEX_POLICY = {"installation": "AVAILABLE", "authentication": "ON_USE"}
_MANIFESTS = (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json")
_FOLDERS = ("", ".claude-plugin", ".agents", ".agents/plugins", "plugins")  # in this order
_ADD_NOTE = "only once: skip it if this marketplace is already added"
_UNINSTALL_NOTES = {  # on a removal the user is given, by the target's status
    "installed": "UltimateAISkill still records it as installed: run uninstall again after this",
    "manual_pending": "only if you ran the install commands for it",
    "removal_pending": "UltimateAISkill no longer records it after this second try: run this yourself "
                       "if it is still installed"}
_STDERR_MAX = 2000


# ---- the local marketplace ------------------------------------------------------------------------
def _folders(root: Path, create: bool) -> None:
    """The local marketplace's folders are real folders, never links or junctions (R26.3); with
    ``create``, the missing ones are made."""
    for rel in _FOLDERS:
        d = root / rel if rel else root
        if is_link(d) or (os.path.lexists(d) and not d.is_dir()):
            raise unsafe(d, "this is a link, a junction or not a folder; the local marketplace is never "
                            "written through one")
        if create and not os.path.lexists(d):
            d.mkdir(parents=True)


def _write_json(path: Path, data: dict) -> None:
    """Atomically: a temporary file next to it, then ``os.replace``; then read back and compared."""
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    tmp = path.with_name(".%s.%s.tmp" % (path.name, secrets.token_hex(4)))
    try:
        with open(tmp, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    with open(path, encoding="utf-8") as fh:
        if json.load(fh) != data:
            raise OSError("%s does not read back as it was written" % path)


def write_local_marketplace(root: Path, plugins: list) -> None:
    """Write both manifests of the local marketplace at ``root``: ``.claude-plugin/marketplace.json``
    and ``.agents/plugins/marketplace.json``, listing ``plugins`` ([{"name"}]) as "./plugins/<name>"."""
    names = sorted({p["name"] for p in plugins})
    if not all(valid_name(n) for n in names):
        raise InstallError("invalid_name", "A plugin name for the local marketplace is not valid")
    root = Path(root)
    claude = {"name": LOCAL_MARKETPLACE, "owner": {"name": "UltimateAISkill"},
              "plugins": [{"name": n, "source": "./plugins/%s" % n} for n in names]}
    codex = {"name": LOCAL_MARKETPLACE,
             "plugins": [{"name": n, "source": {"source": "local", "path": "./plugins/%s" % n},
                          "policy": dict(_CODEX_POLICY), "category": CODEX_CATEGORY} for n in names]}
    _folders(root, create=True)
    for rel, data in zip(_MANIFESTS, (claude, codex)):
        _write_json(root / rel, data)


def _listed(ledger: Ledger) -> set:
    """The plugins the local marketplace lists: every ledger entry with a copy there."""
    return {e.name for e in ledger.entries()
            if e.kind == "plugin" and any(t["marketplace"] == LOCAL_MARKETPLACE for t in e.targets)}


# ---- commands for the apps ------------------------------------------------------------------------
_PLAIN_ARG = re.compile(r"[A-Za-z0-9._@-]+")
_PS_QUOTES = "'‘’‚‛"  # PowerShell ends a '...' string at any of these


def _posix(arg: str) -> str:
    return arg if _PLAIN_ARG.fullmatch(arg) else "'%s'" % arg.replace("'", "'\\''")


def _ps(arg: str) -> str:
    return arg if _PLAIN_ARG.fullmatch(arg) else "'%s'" % "".join(c * 2 if c in _PS_QUOTES else c for c in arg)


def manual_command(app: str, argv: list, cwd=None, note=None) -> dict:
    """A command for the user to run: ``posix`` for bash and zsh, ``powershell`` for PowerShell
    (cmd.exe is not offered: it expands % and ! even in quotes). Every path is single-quoted, which
    both shells read literally; the only other text is the command itself."""
    item = {"app": app, "argv": list(argv)}
    posix = " ".join(_posix(a) for a in argv)
    ps = " ".join(_ps(a) for a in argv)
    if cwd is not None:  # a project install runs in the project
        item["cwd"] = str(cwd)
        posix = "cd -- %s && %s" % (_posix(str(cwd)), posix)
        ps = "Set-Location -LiteralPath %s; if ($?) { %s }" % (_ps(str(cwd)), ps)
    item["posix"], item["powershell"] = posix, ps
    if note:
        item["note"] = note
    return item


@dataclass
class _Route:
    """One app and scope a plugin is installed for, and the marketplace it comes from."""
    app: str
    scope: str
    project_dir: "str | None"
    marketplace: str

    @property
    def key(self):
        return self.app, self.scope, os.path.normcase(self.project_dir or "")

    @property
    def local(self) -> bool:
        return self.marketplace == LOCAL_MARKETPLACE

    def plugin(self, name: str) -> str:
        return name if self.app == "antigravity" else "%s@%s" % (name, self.marketplace)  # it keeps no marketplace

    def remove_argv(self, name: str) -> list:
        if self.app == "antigravity":
            return ["agy", "plugin", "uninstall", name]
        if self.app == "claude":
            return ["claude", "plugin", "uninstall", self.plugin(name), "--scope", self.scope]
        return ["codex", "plugin", "remove", self.plugin(name)]


def _key(t: dict):
    return t["app"], t["scope"], os.path.normcase(t["project_dir"] or "")


def _cannot_run(app: str, exe, argvs: list) -> "dict | None":
    """Why the app's commands are given to the user instead of run, or None."""
    if not exe:
        return {"app": app, "reason": "cli_not_found", "message": "%s is not on PATH here" % apps.get(app).cli}
    if is_batch(exe) and not all(batch_safe([str(exe)] + list(a[1:])) for a in argvs):
        return {"app": app, "reason": "unsafe_launcher",
                "message": "%s is a .cmd/.bat launcher, and cmd.exe could misread a path or name in "
                           "these commands, so they were not run" % exe}
    return None


def _give(app: str, cmds: list, out: dict, note=None, add_note=_ADD_NOTE) -> None:
    for argv, cwd, _route in cmds:
        add = argv[2:4] == ["marketplace", "add"]
        out["manual_commands"].append(manual_command(app, argv, cwd, add_note if add else note))


def _run(runner, argv, cwd):
    return runner.run(argv, cwd=cwd) if cwd is not None else runner.run(argv)


def _run_cmds(app: str, cmds: list, runner, out: dict, note=None) -> set:
    """Run ``cmds`` ([(argv, cwd, route or None)]) in order; at the first failure (a timeout is one)
    the rest are given to the user. Returns the keys of the routes whose last command succeeded."""
    done = set()
    for i, (argv, cwd, route) in enumerate(cmds):
        code, _stdout, stderr = _run(runner, argv, cwd)
        if code != 0:
            out["errors"].append({"app": app, "reason": "command_failed", "command": " ".join(_posix(a) for a in argv),
                                  "exit_code": code, "stderr": (stderr or "")[-_STDERR_MAX:]})
            _give(app, cmds[i:], out, note)
            return done
        if route is not None:
            done.add(route.key)
    return done


# "ultimateaiskill-local" as a whole name: not "...-local2", "...-local.bak" or "foo/ultimateaiskill-local"
_NAME_TOKEN = re.compile(r"(?<![\w.\-/\\@])%s(?![\w.\-/\\@])" % re.escape(LOCAL_MARKETPLACE))
_CLOSING = {"(": ")", "[": "]", "<": ">", '"': '"', "'": "'"}
_REMOVE_WARNING = ("only if you no longer use that folder: removing the marketplace also uninstalls every "
                   "plugin installed from it")
_EXISTS_NOTE = ("if it says this marketplace is already added or already exists, skip this step and run "
                "the next one")
# a folder we can read with confidence: absolute (a drive, a UNC share or "/"), nothing around it
_ABSOLUTE = re.compile(r"(?:[A-Za-z]:[\\/]|\\\\|/)")
_DELIMITED = re.compile(r"\(([^()]*)\)|\[([^\[\]]*)\]|\"([^\"]*)\"|'([^']*)'|<([^<>]*)>")
_LEADING = re.compile(r"^(?:\s|:|=|->|=>)+")


def _norm(s: str) -> str:
    s = s.replace("\\", "/")
    return s.casefold() if os.name == "nt" else s


def _shows_path(line: str, path: str) -> bool:
    """``path`` stands alone in ``line``: inside brackets or quotes that close right after it, or at
    the end of the line after a space, ':' or '='. "<path> old" or "/mnt/backup<path>" never counts:
    a folder name may hold spaces and brackets, so text after the path makes it another folder."""
    for m in re.finditer(re.escape(path), line):
        before = line[m.start() - 1] if m.start() else " "
        rest = line[m.end():]
        if rest[:1] == "/":  # a trailing separator
            rest = rest[1:]
        if before in _CLOSING:
            if rest[:1] == _CLOSING[before]:
                return True
        elif (before.isspace() or before in ":=") and not rest.strip():
            return True
    return False


def _clean_folder(s: str) -> bool:
    """``s`` is an absolute folder and nothing else: no run of spaces, tab or bracket that could mean a
    column or a note after it (a folder name may hold single spaces)."""
    s = s.strip()
    return (bool(s) and bool(_ABSOLUTE.match(s)) and "  " not in s and "\t" not in s
            and not any(c in s for c in "()[]<>\"'"))


def _entry_folders(entry: list) -> list:
    """The folders an entry (its name line first) shows that can be read with confidence: inside
    brackets or quotes, or alone after the name (``name  C:\\x``, ``name: /x``), or alone on a line."""
    found = []
    for k, line in enumerate(entry):
        for m in _DELIMITED.finditer(line):
            inside = next(g for g in m.groups() if g is not None)
            if _clean_folder(inside):
                found.append(inside.strip())
        rest = line[_NAME_TOKEN.search(line).end():] if k == 0 else line
        rest = _LEADING.sub("", rest).rstrip()
        if _clean_folder(rest):
            found.append(rest)
    return found


def _json_entries(data, depth=0):
    """The entries of "ultimateaiskill-local" in a JSON listing: an object with that ``name``, or the
    object under a key of that name (``{"ultimateaiskill-local": {...}}``). Not deeper than 20 levels:
    the caller treats our name anywhere else as unreadable, never as absent."""
    if depth > 20:
        return
    if isinstance(data, dict):
        if data.get("name") == LOCAL_MARKETPLACE:
            yield data
        if isinstance(data.get(LOCAL_MARKETPLACE), dict):
            yield data[LOCAL_MARKETPLACE]
        values = data.values()
    elif isinstance(data, list):
        values = data
    else:
        return
    for v in values:
        yield from _json_entries(v, depth + 1)


# An entry's own folder fields (fix round 3, NB3), and nothing nested deeper: a "history" list or a
# wrapped marketplace showing our folder says nothing about where this entry is added from. Claude's
# `marketplace list --json` gives "path" and "installLocation"; Codex says it prints each marketplace's
# "root" path; "directory" and "source": {"path" | "directory"} are the marketplace source objects.
_JSON_FOLDER_FIELDS = ("path", "directory", "root", "installLocation")


def _json_folders(entry: dict) -> list:
    source = entry.get("source")
    values = [entry.get(k) for k in _JSON_FOLDER_FIELDS]
    if isinstance(source, dict):
        values += [source.get("path"), source.get("directory")]
    return [v for v in values if isinstance(v, str) and _ABSOLUTE.match(v)]


_LOCAL_PATH = re.compile(r"(?:[A-Za-z]:[\\/]|/(?![/\\]))")  # a drive or "/": never a network share


def _strip_verbatim(folder: str) -> str:
    """``\\\\?\\C:\\x`` -> ``C:\\x`` and ``\\\\?\\UNC\\host\\share`` -> ``\\\\host\\share``."""
    if folder[:8].upper() in ("\\\\?\\UNC\\", "//?/UNC/"):
        return "\\\\" + folder[8:]
    return folder[4:] if folder[:4] in ("\\\\?\\", "//?/") else folder


def _is_ours(folder: str, mroot, paths: set) -> bool:
    """``folder`` is this marketplace's folder: the same spelling (``\\\\?\\`` prefix dropped), or --
    fix round 3, NB2 -- another spelling of the same folder on this computer (an 8.3 short name, a
    link to it), checked with ``os.path.samefile``. A network share is never touched to compare it:
    no connection, no credentials sent to whoever the listing names."""
    plain = _strip_verbatim(folder.strip())
    if _norm(plain).rstrip("/\\") in paths:
        return True
    if not _LOCAL_PATH.match(plain):
        return False
    try:
        return os.path.isdir(plain) and os.path.samefile(plain, str(mroot))
    except (OSError, ValueError):
        return False


def _read_listing(text, mroot) -> tuple:
    """(state, folder): what ``marketplace list`` says about the local marketplace.
    - "ours": an entry -- the line with the name, plus the more indented lines under it, or a JSON
      object -- names "ultimateaiskill-local" and shows this marketplace's folder;
    - "other": the name is listed with another folder that can be read with confidence (``folder``);
    - "unrecognised": the name shows up, but its folder cannot be read (a layout we do not know):
      it may be ours, so nothing destructive is ever suggested for it (fix round 2, N2);
    - "absent": the name does not show up."""
    text = text if isinstance(text, str) else ""
    paths = {_norm(str(mroot)).rstrip("/")}
    real = resolved(mroot)
    if real is not None:
        paths.add(_norm(str(real)).rstrip("/"))
    try:
        data = json.loads(text) if text.strip()[:1] in ("[", "{") else None
    except (ValueError, RecursionError):
        data = None
    if isinstance(data, (list, dict)):
        entries = list(_json_entries(data))
        if not entries:  # our name as an "id", a value, deeper than the walk: not read, never "absent"
            return ("unrecognised", None) if _NAME_TOKEN.search(text) else ("absent", None)
        folders = [f for e in entries for f in _json_folders(e)]
        if any(_is_ours(f, mroot, paths) for f in folders):
            return "ours", None
        return ("other", folders[0]) if folders else ("unrecognised", None)
    lines = text.replace("\r\n", "\n").split("\n")
    named, others = False, []
    for i, line in enumerate(lines):
        if not _NAME_TOKEN.search(line):
            continue
        named = True
        indent = len(line) - len(line.lstrip())
        entry = [line]
        for below in lines[i + 1:]:
            if below.strip() and len(below) - len(below.lstrip()) <= indent:
                break
            entry.append(below)
        if any(_shows_path(_norm(e), p) for e in entry for p in paths if p):
            return "ours", None
        folders = _entry_folders(entry)
        if any(_is_ours(f, mroot, paths) for f in folders):  # our folder spelled another way
            return "ours", None
        others += folders
    if others:
        return "other", others[0]
    return ("unrecognised", None) if named else ("absent", None)


def _listing_state(text, mroot) -> str:
    return _read_listing(text, mroot)[0]


def _item(r: _Route, name: str, replaced: bool) -> dict:
    item = {"app": r.app, "scope": r.scope, "marketplace": r.marketplace, "plugin": r.plugin(name),
            "hint": HINTS[r.app], "replaced": replaced}
    if r.project_dir is not None:
        item["project_dir"] = r.project_dir
    return item


def _antigravity_plugin(name: str) -> Path:
    """Where Antigravity keeps its copy of the plugin ``name``."""
    return user_home().joinpath(*apps.get("antigravity").user) / "plugins" / name


def _check_antigravity(name: str, old, routes: list) -> None:
    """``agy plugin install`` replaces a plugin of the same name without a word (checked with agy 1.5.29), so one
    that UltimateAISkill did not install there stops the install before anything is written."""
    if not any(r.app == "antigravity" for r in routes):
        return
    theirs = _antigravity_plugin(name)
    if os.path.lexists(theirs) and not any(t["app"] == "antigravity" for t in (old.targets if old else [])):
        raise InstallError("name_conflict", "Antigravity already has a plugin named %s (%s) that was not installed by "
                           "UltimateAISkill; it is left as it is" % (name, theirs))


def _install_antigravity(name: str, routes: list, runner, out: dict) -> set:
    cmds = [(["agy", "plugin", "install", str(plugins_dir() / name)], None, r) for r in routes]
    why = _cannot_run("antigravity", runner.which("agy"), [c[0] for c in cmds])
    if why:
        out["errors"].append(why)
        _give("antigravity", cmds, out)
        return set()
    return _run_cmds("antigravity", cmds, runner, out)


def _install_local(app: str, name: str, routes: list, mroot: Path, runner, refresh: set, out: dict) -> set:
    """Claude: ``marketplace list``, ``add`` unless it shows ours, ``install --scope``. Codex: the same
    with ``plugin add``; Codex keeps its own copy, so a replaced copy is removed there and added again.
    When the listing fails or cannot be read, or shows our name for another folder, nothing more
    runs: an install from the wrong folder would not be the checked copy. The user gets the commands,
    and why -- but never a ``marketplace remove`` to run: removing a marketplace uninstalls every
    plugin from it, so for another folder it is only offered as an option, with that warning."""
    add = [app, "plugin", "marketplace", "add", str(mroot)]
    cmds = []
    for r in routes:
        if app == "claude":  # Claude Code loads a local marketplace's plugin from its folder, in place
            cmds.append(([app, "plugin", "install", r.plugin(name), "--scope", r.scope], r.project_dir, r))
        else:
            if r.key in refresh:
                cmds.append(([app, "plugin", "remove", r.plugin(name)], None, None))
            cmds.append(([app, "plugin", "add", r.plugin(name)], None, r))
    probe = [app, "plugin", "marketplace", "list"]
    why = _cannot_run(app, runner.which(app), [probe, add] + [c[0] for c in cmds])
    if why:
        out["errors"].append(why)
        _give(app, [(add, None, None)] + cmds, out)
        return set()
    code, shown, stderr = runner.run(probe)
    state, folder = _read_listing(shown, mroot) if code == 0 else (None, None)
    if state == "ours":
        return _run_cmds(app, cmds, runner, out)
    if state == "absent":
        return _run_cmds(app, [(add, None, None)] + cmds, runner, out)
    if state is None:  # the listing failed: what is added there is unknown
        out["errors"].append({"app": app, "reason": "command_failed", "command": " ".join(probe),
                              "exit_code": code, "stderr": (stderr or "")[-_STDERR_MAX:]})
        _give(app, [(add, None, None)] + cmds, out)
        return set()
    if state == "unrecognised":  # quite possibly our own marketplace, in a layout we cannot read
        out["errors"].append({"app": app, "reason": "listing_unrecognised", "message": "`%s` mentions %s, "
                              "but which folder it is added from could not be read, so nothing was run. "
                              "Check that it shows %s, then run these commands"
                              % (" ".join(probe), LOCAL_MARKETPLACE, mroot)})
        _give(app, [(add, None, None)] + cmds, out, add_note=_EXISTS_NOTE)
        return set()
    remove = [app, "plugin", "marketplace", "remove", LOCAL_MARKETPLACE]
    out["errors"].append({
        "app": app, "reason": "marketplace_conflict", "folder": folder,
        "message": "%s already has a marketplace named %s added from %s, not from %s, so nothing was "
                   "installed. If that folder is not one you use any more (an old UltimateAISkill home, "
                   "say), the user can remove it with the command in `option` -- this also uninstalls "
                   "every plugin installed from it -- and then ask to install again; otherwise leave it"
                   % (app, LOCAL_MARKETPLACE, folder, mroot),
        "option": manual_command(app, remove, note=_REMOVE_WARNING)})
    return set()


# ---- the apps' own records ------------------------------------------------------------------------
_RECORD_MAX = 2 * 1024 * 1024
_APP_HOMES = {"claude": ".claude", "codex": ".codex"}  # each app's own folder in the home folder
_CODEX_SETTINGS = "config.toml"  # read only, for the plugins it lists


def _read_record(path: Path) -> str:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(_RECORD_MAX + 1)
    except OSError:
        return ""
    return "" if len(raw) > _RECORD_MAX else raw.decode("utf-8", errors="replace")


def _claude_has(records, plugin: str, scope: str, project_dir) -> bool:
    rows = records.get(plugin) if isinstance(records, dict) else None
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or row.get("scope") != scope:
            continue
        where = row.get("projectPath")
        if scope == "user" or (isinstance(where, str) and project_dir is not None
                               and os.path.normcase(os.path.normpath(where)) ==
                               os.path.normcase(os.path.normpath(project_dir))):
            return True
    return False


def _antigravity_has(name: str) -> bool:
    """Antigravity's own list of installed plugins names it, and its copy is there."""
    try:
        data = json.loads(_read_record(_antigravity_plugin(name).parent.parent / "import_manifest.json") or "null")
    except (ValueError, RecursionError):
        return False
    rows = data.get("imports") if isinstance(data, dict) else None
    return (any(isinstance(r, dict) and r.get("name") == name for r in (rows if isinstance(rows, list) else []))
            and (_antigravity_plugin(name) / "plugin.json").is_file())


def confirm_from_apps(ledger: Ledger) -> None:
    """A plugin target left ``manual_pending`` (the user was given the commands) becomes ``installed`` when
    its app's own record shows it (the 3-PC test: the user ran them, and ``list`` still said pending):
    Claude Code's list of installed plugins (``installed_plugins.json`` in its plugins folder), Codex's
    ``[plugins."name@marketplace"]`` tables in its own settings file. These files are only read, no program
    is started; anything unreadable confirms nothing."""
    pending = [e for e in ledger.entries() if e.kind == "plugin"
               and any(t["status"] == "manual_pending" for t in e.targets)]
    if not pending:
        return
    home = user_home()
    try:
        data = json.loads(_read_record(home / _APP_HOMES["claude"] / "plugins" / "installed_plugins.json") or "null")
    except (ValueError, RecursionError):
        data = None
    claude = data.get("plugins") if isinstance(data, dict) else None
    codex = {line.strip() for line in _read_record(home / _APP_HOMES["codex"] / _CODEX_SETTINGS).splitlines()}
    for e in pending:
        targets, changed = [], False
        for t in e.targets:
            plugin = "%s@%s" % (e.name, t["marketplace"])
            seen = (_claude_has(claude, plugin, t["scope"], t["project_dir"]) if t["app"] == "claude"
                    else _antigravity_has(e.name) if t["app"] == "antigravity"
                    else '[plugins."%s"]' % plugin in codex)
            if t["status"] == "manual_pending" and seen:
                t, changed = dict(t, status="installed"), True
            targets.append(t)
        if changed:
            ledger.upsert(replace(e, targets=targets))


def install_official_plugin(app: str, name: str, marketplace: str, *, runner, scope: str = "user",
                            project_dir=None) -> dict:
    """Install ``name`` natively from ``marketplace``, an official marketplace of ``app`` (spec 8):
    ``claude plugin install <name>@<marketplace>`` / ``codex plugin add <name>@<marketplace>``."""
    if not valid_name(name):
        raise InstallError("invalid_name", "A plugin name is 1-64 characters: a-z, 0-9 and '-'")
    if app not in apps.PLUGIN_APPS or scope not in ("user", "project") or not official_marketplace_of(app, marketplace):
        raise InstallError("bad_target", "%s is not an official plugin marketplace of %s" % (marketplace, app))
    if scope == "project" and (app == "codex" or project_dir is None):
        raise InstallError("bad_scope", "A project install is for claude, with its project folder")
    route = _Route(app, scope, None if scope == "user" else str(project_dir), marketplace)
    if app == "claude":
        argv = [app, "plugin", "install", route.plugin(name)] + (["--scope", "project"] if scope == "project" else [])
    else:
        argv = [app, "plugin", "add", route.plugin(name)]
    cmds = [(argv, route.project_dir, route)]
    out = {"installed": [], "manual_commands": [], "errors": []}
    if app == "claude":  # Codex's one official marketplace comes with Codex; Claude Code's are added
        cmds = _official_marketplace_step(marketplace, runner, cmds, out)
        if cmds is None:
            return out
    why = _cannot_run(app, runner.which(app), [c[0] for c in cmds])
    if why:
        out["errors"].append(why)
        _give(app, cmds, out, add_note=_EXISTS_NOTE)
    elif _run_cmds(app, cmds, runner, out):
        out["installed"].append(_item(route, name, False))
    return out


def _official_marketplace_step(marketplace: str, runner, cmds: list, out: dict) -> "list | None":
    """Claude Code installs ``name@marketplace`` only from a marketplace it has added (the 3-PC test:
    knowledge-work-plugins was not). Its listing is read first: absent, ``marketplace add <official
    repository>`` goes before ``cmds``; added from that repository, ``cmds`` alone; the name added from
    another place, None and an error (an install from it would not be the official plugin); a listing that
    fails or cannot be read, both commands for the user. Returns the commands to run, or None."""
    home = official.official_marketplace_repo(marketplace, official.load_official())
    add = ["claude", "plugin", "marketplace", "add", home]
    probe = ["claude", "plugin", "marketplace", "list"]
    if not home or _cannot_run("claude", runner.which("claude"), [probe, add] + [c[0] for c in cmds]):
        return [(add, None, None)] + cmds if home else cmds  # the caller says why and gives them
    code, shown, stderr = runner.run(probe)
    state = _official_listing(shown, marketplace, home) if code == 0 else None
    if state == "ours":
        return cmds
    if state == "absent":
        return [(add, None, None)] + cmds
    if state == "other":
        out["errors"].append({"app": "claude", "reason": "marketplace_conflict", "message": (
            "Claude Code already has a marketplace named %s added from another place, not from the official "
            "repository %s, so nothing was installed: a plugin from it would not be the official one. Tell "
            "the user; the plugin can be installed after that marketplace is removed and %s is added"
            % (marketplace, home, home))})
        return None
    if state is None:
        out["errors"].append({"app": "claude", "reason": "command_failed", "command": " ".join(probe),
                              "exit_code": code, "stderr": (stderr or "")[-_STDERR_MAX:]})
    else:
        out["errors"].append({"app": "claude", "reason": "listing_unrecognised", "message": (
            "`%s` mentions %s, but where it was added from could not be read, so nothing was run. Check that "
            "it shows %s, then run these commands" % (" ".join(probe), marketplace, home))})
    _give("claude", [(add, None, None)] + cmds, out, add_note=_EXISTS_NOTE)
    return None


_GITHUB_SOURCE = re.compile(r"GitHub \(([^()\s]{3,200})\)")


def _official_listing(text, name: str, repo: str) -> str:
    """What ``claude plugin marketplace list`` (its text, or JSON) says about the marketplace ``name``:
    "ours" (added from ``repo``), "other" (added from another place), "absent", or "unrecognised" (the name
    shows up, where it was added from cannot be read)."""
    text = text if isinstance(text, str) else ""
    token = re.compile(r"(?<![\w.\-/\\@])%s(?![\w.\-/\\@])" % re.escape(name))
    try:
        data = json.loads(text) if text.strip()[:1] in ("[", "{") else None
    except (ValueError, RecursionError):
        data = None
    if isinstance(data, (list, dict)):
        rows = data if isinstance(data, list) else data.get("marketplaces")
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("name") == name:
                got = row.get("repo")
                if not isinstance(got, str):
                    return "unrecognised"
                return "ours" if got.strip().lower() == repo.lower() else "other"
        return "unrecognised" if token.search(text) else "absent"
    lines = text.replace("\r\n", "\n").split("\n")
    state = "absent"
    for i, line in enumerate(lines):
        if not token.search(line):
            continue
        state = "unrecognised"
        indent = len(line) - len(line.lstrip())
        entry = [line]
        for below in lines[i + 1:]:
            if below.strip() and len(below) - len(below.lstrip()) <= indent:
                break
            entry.append(below)
        found = _GITHUB_SOURCE.search(" ".join(entry))
        if found:
            return "ours" if found.group(1).lower() == repo.lower() else "other"
    return state


# ---- install --------------------------------------------------------------------------------------
def _official_marketplace(app: str, meta) -> "str | None":
    """The official marketplace of ``app`` whose home is the quarantine's repository, if the source is
    official (meta.official: the name and the repository both official, spec 6.1)."""
    if not meta.official or meta.repo is None:
        return None
    lst = official.load_official()
    repo = ("%s/%s" % (meta.repo.owner, meta.repo.repo)).lower()
    return next((m for m in sorted(lst.marketplaces.get(app, ()))
                 if official.official_marketplace_repo(m, lst) == repo), None)


MAX_SKILLS_NAMED = 50


def _refuse_wrong_app(meta, fdir: Path, targets: list, formats: list) -> None:
    """``plugin_not_for_app`` for an app that does not load this plugin, with the folders of the skills inside
    (``skills``) and, for a plugin from GitHub, the links to fetch each of them (``links``)."""
    asked = list(dict.fromkeys(t.app for t in targets if apps.get(t.app) is not None))
    why = ["%s takes skills, not plugins" % apps.short(a) for a in asked if a not in apps.PLUGIN_APPS]
    if "antigravity" in asked and formats and "antigravity" not in apps.fits("plugin", formats):
        why.append("Antigravity does not load this plugin: it is made for %s"
                   % " and ".join(apps.short(f) for f in formats))
    if not why:
        return
    skills = sorted(p.parent.relative_to(fdir).as_posix() for p in fdir.rglob("SKILL.md"))[:MAX_SKILLS_NAMED]
    links = []
    if meta.repo is not None and meta.sha:
        base = "https://github.com/%s/tree/%s" % (meta.repo.full, meta.sha)
        links = ["/".join(x for x in (base, (meta.subpath or "").strip("/"), s if s != "." else "") if x)
                 for s in skills]
    raise InstallError("plugin_not_for_app", "%s, so nothing was installed. %s"
                       % ("; ".join(why), "The skills inside this plugin can be fetched, scanned and installed "
                          "there one by one" if skills else "There is no skill inside this plugin"),
                       skills=skills, links=links)


def _other_app_warnings(targets: list, formats: list) -> list:
    """What to say when the plugin is made for another app than one it is installed into."""
    fits = apps.fits("plugin", formats) if formats else list(apps.IDS)
    return ["This plugin is made for %s: in %s only its skills and the other parts that app knows will work"
            % (" and ".join(apps.short(f) for f in formats), apps.short(a))
            for a in dict.fromkeys(t.app for t in targets) if a not in fits]


def _routes(meta, targets: list) -> list:
    if not targets:
        raise InstallError("bad_target", "No target app given")
    routes, seen = [], set()
    for t in targets:
        if t.app not in apps.PLUGIN_APPS or t.scope not in ("user", "project"):
            raise InstallError("bad_target", "Unknown app or scope (apps: %s; scopes: user, project)"
                               % ", ".join(apps.PLUGIN_APPS))
        proj = None
        if t.scope == "project":
            if t.app != "claude":
                raise InstallError("bad_scope", "%s installs plugins for the user only: install for %s "
                                   "with scope user" % (apps.get(t.app).title, t.app))
            if t.project_dir is None or not Path(t.project_dir).is_dir():
                raise InstallError("bad_project_dir", "The project folder does not exist: %s" % t.project_dir)
            proj = os.path.abspath(t.project_dir)
        r = _Route(t.app, t.scope, proj, _official_marketplace(t.app, meta) or LOCAL_MARKETPLACE)
        if r.key not in seen:
            seen.add(r.key)
            routes.append(r)
    return routes


def _check_recorded(name: str, old, routes: list, thash: str, replace: bool) -> None:
    """One name, one version (as for skills): the ledger entry describes every app it is installed for."""
    if old is None:
        return
    recorded = {_key(t): t for t in old.targets}
    for r in routes:
        rec = recorded.get(r.key)
        if rec is None:
            continue
        if rec["marketplace"] != r.marketplace:
            raise InstallError("other_version_installed", "%s is installed for %s from %s; uninstall it first"
                               % (name, r.app, rec["marketplace"]))
        if rec["status"] == "installed" and not replace:
            raise InstallError("exists_use_replace", "%s is installed for %s already; to reinstall it, ask "
                               "again with replace" % (name, r.app))
    keys = {r.key for r in routes}
    others = ["%s (%s)" % (t["app"], t["scope"]) for k, t in recorded.items() if k not in keys]
    if old.tree_hash != thash and others:
        raise InstallError("other_version_installed", "Another version of %s is installed for: %s. Install "
                           "this one for all of them at once, with replace, or uninstall the old one first"
                           % (name, "; ".join(others)))


def _plan_copy(name: str, old, thash: str, replace: bool):
    """(step, its resolved folder): the copy to put in ``plugins/<name>``; step None when the checked
    copy is there already. Every check is made before anything is written."""
    dest = plugins_dir() / name
    _folders(dest.parent.parent, create=False)
    if is_link(dest):
        raise unsafe(dest, "a link or junction has the plugin's name")
    step = _Step(None, dest, what="plugin")
    if not os.path.lexists(dest):
        return step, None
    rec = [t for t in (old.targets if old else []) if t["marketplace"] == LOCAL_MARKETPLACE]
    if not rec:
        raise InstallError("name_conflict", "%s already exists and was not installed by UltimateAISkill; "
                           "it is left as it is" % dest)
    if not named_exactly(dest):
        raise InstallError("name_conflict", "%s is spelled in another case on disk, so it was not installed "
                           "by UltimateAISkill; it is left as it is" % dest)
    real = check_ours(dest, rec[0]["real_path"], "plugin")
    intact = hash_or_none(real) == old.tree_hash
    if old.tree_hash == thash and intact and not replace:
        return None, real
    if not replace:
        raise InstallError("exists_use_replace", "%s holds %s; to put this version there, ask again with "
                           "replace" % (dest, "another version of the plugin" if old.tree_hash != thash
                                        else "a copy that was changed after it was installed"))
    step.real, step.replaced, step.modified = real, True, not intact
    return step, real


def _stage(step: _Step, fdir: Path, thash: str) -> None:
    """Copy the quarantine next to its place and check the copy is the scanned tree (R26.3)."""
    _folders(step.dest.parent.parent, create=True)
    real = real_dest(step.dest)
    if step.real is not None and not same_path(real, step.real):
        raise unsafe(step.dest, "the local marketplace's folder changed during the install")
    step.real = real
    step.tmp = sibling(real, "new")
    shutil.copytree(str(fdir), str(step.tmp), symlinks=True)  # a link would be copied, never followed
    if not plain_tree(step.tmp) or hash_or_none(step.tmp) != thash:
        raise InstallError("hash_mismatch", "The copy differs from the checked files; nothing was installed")


@holding_lock  # issue #21: the ledger and the local marketplace's manifests, read and written as one step
def install_plugin(qid: str, targets: list, *, runner, override_red: "str | None", ledger: Ledger,
                   replace: bool = False) -> dict:
    meta, fdir, thash = checked_quarantine(qid, kind="plugin")
    verdict = stored_verdict(meta)
    reason = red_override(verdict, override_red)
    name = plugin_name(fdir, [t.app for t in targets])
    formats = plugin_formats(fdir)
    old = ledger.get(name)  # reads and checks the whole ledger before anything is written
    if old is not None and old.kind != "plugin":
        raise InstallError("name_conflict", "The name %s is recorded for an installed %s" % (name, old.kind))
    _refuse_wrong_app(meta, fdir, targets, formats)
    previous = check_source(name, old, meta, replace)
    routes = _routes(meta, targets)
    _check_antigravity(name, old, routes)
    _check_recorded(name, old, routes, thash, replace)
    local = any(r.local for r in routes)
    step, real = _plan_copy(name, old, thash, replace) if local else (None, None)
    mroot = plugins_dir().parent
    keys = {r.key for r in routes}
    kept = [t for t in (old.targets if old else []) if _key(t) not in keys]  # the same version (checked)
    recorded_status = {_key(t): t["status"] for t in (old.targets if old else [])}
    before = _listed(ledger)
    recorded, recorded_reason = verdict, reason
    if kept:  # the same files stay installed: the stricter verdict, and its override, still apply
        try:
            recorded = apply_raise(verdict, Verdict(old.verdict))
        except ValueError:
            pass
        if recorded == Verdict.RED and recorded_reason is None:
            recorded_reason = old.override_red
    now = _now()

    def entry(statuses: dict) -> LedgerEntry:
        new = [{"app": r.app, "scope": r.scope, "project_dir": r.project_dir, "marketplace": r.marketplace,
                "path": str(plugins_dir() / name) if r.local else None, "real_path": str(real) if r.local else None,
                "status": statuses.get(r.key, "manual_pending"), "installed_at": now} for r in routes]
        return LedgerEntry(name=name, kind="plugin", source=meta.source, repo=meta.repo.full if meta.repo else None,
                           sha=meta.sha, subpath=meta.subpath, tree_hash=thash, patches=list(meta.patches),
                           verdict=recorded.value, override_red=recorded_reason, installed_at=now,
                           targets=kept + new)

    steps = [step] if step is not None else []
    wrote = False
    try:
        for s in steps:
            _stage(s, fdir, thash)
        for s in steps:
            _swap_in(s)
            real = s.real
        if local:
            wrote = True
            write_local_marketplace(mroot, [{"name": n} for n in before | {name}])
        ledger.upsert(entry({}))  # nothing has run in the apps yet: every app is manual_pending
    except BaseException as exc:
        left = _rollback(steps)
        if wrote:
            try:
                write_local_marketplace(mroot, [{"name": n} for n in before])
            except (OSError, InstallError):
                left.append({"path": str(mroot), "note": "its marketplace.json files could not be put back: "
                             "install or uninstall a plugin again to rewrite them"})
        if left and isinstance(exc, Exception):
            raise IncompleteUndo("install", exc, left) from exc
        raise
    result = {"name": name, "kind": "plugin", "verdict": verdict.value, "copy": None, "installed": [],
              "manual_commands": [], "errors": []}
    if _other_app_warnings(targets, formats):
        result["warnings"] = _other_app_warnings(targets, formats)
    if previous is not None:  # it took the place of a copy from another source
        result.update(previous_source=previous, new_source=meta.source)
    if local:
        result["copy"] = {"path": str(plugins_dir() / name), "real_path": str(real),
                          "replaced": bool(step and step.replaced), "modified": bool(step and step.modified)}
    if step is not None and step.backup is not None:
        try:
            remove_tree(step.backup)
        except OSError:
            result["leftovers"] = [{"path": str(step.backup), "note": "the replaced version: it could not be "
                                    "deleted, delete it yourself"}]
    # the apps, now that the checked copy is in place and recorded
    refresh = {r.key for r in routes  # Codex may hold the old copy: remove it there, then add this one
               if step is not None and recorded_status.get(r.key) in ("installed", "removal_pending")}
    statuses = {}
    for app in apps.PLUGIN_APPS:
        mine = [r for r in routes if r.app == app]
        done = set()
        if app == "antigravity" and mine:
            done |= _install_antigravity(name, mine, runner, result)
        elif any(r.local for r in mine):
            done |= _install_local(app, name, [r for r in mine if r.local], mroot, runner, refresh, result)
        for r in (r for r in mine if not r.local):
            got = install_official_plugin(app, name, r.marketplace, runner=runner, scope=r.scope,
                                          project_dir=r.project_dir)
            result["manual_commands"] += got["manual_commands"]
            result["errors"] += got["errors"]
            if got["installed"]:
                done.add(r.key)
        for r in mine:
            if r.key in done:
                statuses[r.key] = "installed"
                result["installed"].append(_item(r, name, bool(r.local and step and step.replaced)))
    if statuses:
        try:
            ledger.upsert(entry(statuses))
        except (OSError, InstallError) as e:
            result.setdefault("warnings", []).append(
                "The install ledger could not record which apps the commands installed the plugin for (%s); it "
                "says manual_pending for them" % e)
    return result


# ---- uninstall ------------------------------------------------------------------------------------
@holding_lock_to_remove
def uninstall_plugin(name: str, *, runner, ledger: Ledger) -> dict:
    """Remove ``name`` from every app it was installed for (``claude plugin uninstall`` / ``codex plugin
    remove``), then its copy from the local marketplace (link-safe), the manifests' entry and the ledger
    entry. When the local marketplace is left empty, it is removed from the apps that had it.

    An app whose removal fails or cannot run still has the plugin (fix round 1, M4): it stays recorded
    as ``removal_pending`` (``still_installed`` in the result), and so do the copy and its listing
    while such an app uses the local marketplace; uninstall can be run again. The next time its removal
    fails too, UltimateAISkill lets go of it (``untracked``): the user has had the command twice, and
    an app that is gone, or a plugin removed by hand, must not keep the entry forever. A target never
    confirmed installed (``manual_pending``) is let go the first time."""
    if not valid_name(name):
        raise InstallError("invalid_name", "A plugin name is 1-64 characters: a-z, 0-9 and '-'")
    entry = ledger.get(name)
    if entry is None:
        raise InstallError("not_installed", "%s is not in the install ledger" % name)
    if entry.kind != "plugin":
        raise InstallError("not_a_plugin", "%s is installed as a %s" % (name, entry.kind))
    local = [t for t in entry.targets if t["marketplace"] == LOCAL_MARKETPLACE]
    mroot = plugins_dir().parent
    real = None
    if local:  # every check before any command runs or anything is touched
        dest = Path(local[0]["path"])
        # the ledger checked the path (R26.4); this second check does not depend on that code
        if dest.name != name or dest.parent.name != "plugins" or dest.parent.parent.name != "marketplace":
            raise unsafe(dest, "the recorded path is not a plugin folder in the local marketplace")
        _folders(mroot, create=False)
        if os.path.lexists(dest):
            real = check_ours(dest, local[0]["real_path"], "plugin")
    out = {"name": name, "kind": "plugin", "removed": [], "still_installed": [], "untracked": [],
           "manual_commands": [], "errors": []}
    failed = set()  # apps whose removal of a local-marketplace install did not succeed
    kept = []  # targets still installed in their app: they stay recorded
    for t in entry.targets:
        r = _Route(t["app"], t["scope"], t["project_dir"], t["marketplace"])
        argv = r.remove_argv(name)
        cmds = [(argv, r.project_dir, r)]
        note = _UNINSTALL_NOTES[t["status"]]
        why = _cannot_run(r.app, runner.which(argv[0]), [argv])
        if why:
            out["errors"].append(why)
            _give(r.app, cmds, out, note)
        item = {"app": r.app, "scope": r.scope, "marketplace": r.marketplace}
        if r.project_dir is not None:
            item["project_dir"] = r.project_dir
        if not why and _run_cmds(r.app, cmds, runner, out, note):
            out["removed"].append(item)
            continue
        if r.local:
            failed.add(r.app)
        if t["status"] == "installed":
            kept.append(dict(t, status="removal_pending"))
            out["still_installed"].append(dict(item, reason=why["reason"] if why else "command_failed"))
        else:
            out["untracked"].append(dict(item, status=t["status"]))
    drop_copy = bool(local) and not any(t["marketplace"] == LOCAL_MARKETPLACE for t in kept)
    before = _listed(ledger)
    remaining = before - {name} if drop_copy else before
    trash, wrote = None, False
    try:  # the copy is moved out of sight first, so a failure leaves it in place
        if drop_copy and real is not None:
            trash = sibling(real, "del")
            rename(real, trash)
        if drop_copy:
            wrote = True
            write_local_marketplace(mroot, [{"name": n} for n in remaining])
        if kept:
            ledger.upsert(replace(entry, targets=kept))
        else:
            ledger.remove(name)
    except BaseException as exc:
        left = []
        if trash is not None:
            try:
                rename(trash, real)
            except OSError:
                left.append({"path": str(trash), "note": "this copy of the plugin was taken out of %s and "
                             "could not be put back: move it back there" % real})
        if wrote:
            try:
                write_local_marketplace(mroot, [{"name": n} for n in before])
            except (OSError, InstallError):
                left.append({"path": str(mroot), "note": "its marketplace.json files could not be put back"})
        if not isinstance(exc, Exception):
            raise
        apps = ", ".join("%s (%s)" % (x["app"], x["scope"]) for x in out["removed"]) or "none"
        raise PartialUninstall(
            "%s was removed from these apps: %s. Its copy in the local marketplace, or its ledger entry, "
            "could not be removed (%s: %s), so the ledger entry is kept: close the app sessions that use "
            "the plugin and run uninstall again" % (name, apps, type(exc).__name__, exc),
            removed=out["removed"], manual_commands=out["manual_commands"], leftovers=left) from exc
    if trash is not None:
        try:
            remove_tree(trash)
        except OSError:
            out["leftovers"] = [{"path": str(trash), "note": "the removed copy: it could not be deleted, "
                                 "delete it yourself"}]
    if drop_copy and not remaining:
        _remove_empty_marketplace(mroot, {t["app"] for t in local}, failed, runner, out)
    return out


def _remove_empty_marketplace(mroot: Path, had: set, failed: set, runner, out: dict) -> None:
    """The local marketplace is empty now: take it out of every app that has it added (fix round 2,
    N1). Which apps those are is asked of the apps themselves -- their own ``marketplace list`` --
    rather than remembered: an app may have got it from an earlier plugin whose targets are gone, or
    from a command the user ran by hand. It is removed only where the listing shows it from this
    folder. Where that cannot be asked (no CLI, the uninstall above not run, the listing failed),
    an app that had a target of this plugin gets the removal as a command to run by hand."""
    for app in apps.BOTH:
        rm = [app, "plugin", "marketplace", "remove", LOCAL_MARKETPLACE]
        probe = [app, "plugin", "marketplace", "list"]
        if app in failed or _cannot_run(app, runner.which(app), [probe, rm]):
            if app in had:  # after the uninstall above has been run by hand
                _give(app, [(rm, None, None)], out, note="once the plugin is uninstalled there, and only if "
                      "`%s` shows %s added from %s" % (" ".join(probe), LOCAL_MARKETPLACE, mroot))
            continue
        code, shown, _err = runner.run(probe)
        if code == 0:
            if _listing_state(shown, mroot) == "ours":
                _run_cmds(app, [(rm, None, None)], runner, out)
            continue  # absent, another folder's, or unreadable: not ours to remove
        if app in had:
            _give(app, [(rm, None, None)], out, note="only if `%s` shows %s added from %s"
                  % (" ".join(probe), LOCAL_MARKETPLACE, mroot))
