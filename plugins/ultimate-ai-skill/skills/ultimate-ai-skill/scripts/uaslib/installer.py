"""Installing checked skills into Claude Code and Codex (spec 8). Plugins are added in Task 15.

Rules (controller ruling R25):
- What is installed is exactly what was scanned: the quarantine's tree hash must equal the fetched
  hash and, for a non-official source, the hash the stored scan saw; the copy is hashed again
  before it is moved into place.
- A folder that is not recorded in the ledger is never overwritten or removed (``name_conflict``).
- Links (R25a): the app folder and the skills folder may be the user's own links (dotfiles), and
  they are followed. The skill folder itself, and everything in it, never may: a skill folder that
  is a link, or a copy to replace or remove with a link inside, is refused (``unsafe_path``) and
  nothing is deleted. Every file operation uses the resolved skill folder, which must sit directly
  in the resolved skills folder and, for a recorded copy, be where it was at install time
  (``real_path``) -- so a relinked app folder never exposes another folder of the same name.
- Only the skill's own folder and staging folders next to it (in the resolved skills folder, so
  every rename stays on one volume) are written; besides them, only the app and skills folders are
  created when missing, and the ledger is updated.
- Several targets are all-or-nothing: a failure undoes the targets already moved into place.
"""
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import frontmatter, quarantine
from .ledger import APP_DIRS, InstallError, Ledger, LedgerEntry, skills_dir, valid_name  # noqa: F401
from .models import Verdict
from .paths import user_home
from .safefs import is_link, plain_tree, remove_tree, rename, resolved, same_path, sibling
from .verdict import apply_raise

HINTS = {"claude": "если скилл не появился — `/reload-skills`",
         "codex": "если не появился — перезапустите Codex"}
SECOND_OPINION = ("skill-scanner", "skillspector")


class IncompleteUndo(Exception):
    """An install or uninstall failed and putting everything back failed too. ``leftovers`` lists
    every folder left behind ({"path", "note"}), with where the user's own copy now is."""

    def __init__(self, action: str, cause: BaseException, leftovers: list):
        self.code = "%s_incomplete" % action
        self.leftovers = leftovers
        self.message = ("The %s failed (%s: %s) and not everything could be put back. No file of "
                        "yours was deleted; these folders were left: %s"
                        % (action, type(cause).__name__, cause,
                           "; ".join("%s (%s)" % (x["path"], x["note"]) for x in leftovers)))
        super().__init__(self.message)


@dataclass
class InstallTarget:
    app: str  # "claude" | "codex"
    scope: str  # "user" | "project"
    project_dir: "Path | None" = None


class Runner:
    """Starts programs for Task 15's plugin installs: never through a shell, never waiting for input."""

    timeout = 600

    def which(self, exe: str) -> "str | None":
        return shutil.which(exe)

    def run(self, argv: list) -> tuple:
        argv = [str(a) for a in argv]
        exe = shutil.which(argv[0]) or argv[0]
        try:
            proc = subprocess.run([exe] + argv[1:], capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", stdin=subprocess.DEVNULL, timeout=self.timeout,
                                  shell=False, check=False)
        except FileNotFoundError as e:
            return 127, "", "program not found: %s" % e
        except subprocess.TimeoutExpired:
            return 124, "", "no answer within %d s" % self.timeout
        except OSError as e:
            return 126, "", "could not start the program: %s" % e
        return proc.returncode, proc.stdout or "", proc.stderr or ""


def detect_apps(runner) -> dict:
    """Which apps are on this computer: found = its home folder exists or its CLI is on PATH."""
    home = user_home()
    apps = {}
    for app, folder in (("claude", ".claude"), ("codex", ".codex")):
        cli = runner.which(app)
        apps[app] = {"found": (home / folder).is_dir() or bool(cli), "cli": cli,
                     "skills_dir": str(skills_dir(app, "user"))}
    legacy = home / ".codex" / "skills"  # still read by Codex, no longer documented (spec 8.2)
    if legacy.is_dir():
        apps["codex"]["legacy_skills_dir"] = str(legacy)
    return apps


def skill_dest(t: InstallTarget, name: str) -> Path:
    if not valid_name(name):
        raise InstallError("invalid_name", "A skill name is 1-64 characters: a-z, 0-9 and '-'")
    if t.scope == "project" and (t.project_dir is None or not Path(t.project_dir).is_dir()):
        raise InstallError("bad_project_dir", "The project folder does not exist: %s" % t.project_dir)
    return skills_dir(t.app, t.scope, t.project_dir) / name


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unsafe(path, why: str) -> InstallError:
    return InstallError("unsafe_path", "%s: %s. Nothing was changed; check this folder yourself" % (path, why))


def _check_parents(dest: Path) -> None:
    """The app and skills folders above ``dest``, when they exist, must be folders; they may be the
    user's own links to folders (R25a), but not dangling links or files."""
    for d in (dest.parent.parent, dest.parent):
        if os.path.lexists(d) and not d.is_dir():
            raise _unsafe(d, "this is not a folder, or a link that leads to no folder")


def _real_dest(dest: Path) -> Path:
    """Where ``dest`` is on disk: its name in the resolved skills folder (the folder must exist)."""
    try:
        return dest.parent.resolve(strict=True) / dest.name
    except (OSError, RuntimeError):
        raise _unsafe(dest.parent, "this folder cannot be resolved") from None


def _named_exactly(path: Path) -> bool:
    """Its folder lists an entry spelled exactly like ``path``. On a case-insensitive file system
    "xl" also finds "XL" -- a folder UltimateAISkill never creates, so never one of ours."""
    try:
        with os.scandir(path.parent) as it:
            return any(e.name == path.name for e in it)
    except OSError:
        return False


def _check_ours(dest: Path, real_path=None) -> Path:
    """The resolved folder of a recorded copy that may be replaced or removed: ``dest`` is not a
    link, is spelled on disk exactly as recorded, holds only plain files and folders, sits directly
    in its resolved skills folder and, when ``real_path`` is given, is still the folder installed
    there."""
    if is_link(dest) or not dest.is_dir():
        raise _unsafe(dest, "the skill folder is a link, a junction or not a folder")
    if not _named_exactly(dest):
        raise _unsafe(dest, "the folder there is spelled in another case, so it is not the one "
                      "UltimateAISkill installed (it only creates lower-case names)")
    real = _real_dest(dest)
    if not same_path(resolved(dest), real):
        raise _unsafe(dest, "the skill folder is not inside its skills folder")
    if real_path is not None and not same_path(real, real_path):
        raise _unsafe(dest, "it now leads to %s, not to the folder installed at %s: a linked folder "
                      "above it was changed, so this may be another program's or person's folder"
                      % (real, real_path))
    if not plain_tree(real):
        raise _unsafe(dest, "there is a link, junction or special file inside the skill folder")
    return real


def _hash_or_none(root) -> "str | None":
    try:
        return quarantine.tree_hash(root)
    except OSError:
        return None


# ---- the checked quarantine ----------------------------------------------------------------------
def _checked_quarantine(qid: str):
    """(meta, files folder, tree hash) of a scanned skill quarantine whose files are unchanged (R25.1)."""
    try:
        quarantine._check_id(qid)
    except ValueError:
        raise InstallError("bad_id", "Invalid quarantine id") from None
    try:
        meta = quarantine.load_meta(qid)
    except FileNotFoundError:
        raise InstallError("not_found", "No such quarantine: %s" % qid) from None
    except (OSError, ValueError, TypeError, KeyError):
        raise InstallError("bad_quarantine", "The quarantine's meta.json cannot be read; fetch again") from None
    if meta.kind != "skill":
        raise InstallError("not_a_skill", "This quarantine holds a %s, not a skill" % meta.kind)
    if not isinstance(meta.scan, dict) or "verdict" not in meta.scan:
        raise InstallError("scan_required", "Run scan on this quarantine first: only a scanned copy is installed")
    fdir = quarantine.files_dir(qid)
    try:
        plain = fdir.is_dir() and plain_tree(fdir)
    except OSError:
        plain = False
    if not plain:
        raise InstallError("hash_mismatch", "The quarantine holds links or special files that were not "
                           "checked; nothing was installed")
    current = _hash_or_none(fdir)
    if current is None or current != meta.tree_hash:
        raise InstallError("hash_mismatch", "The quarantined files changed after they were fetched, so "
                           "they are not the checked copy; fetch and scan again")
    if not meta.official and meta.scan.get("tree_hash") != current:
        raise InstallError("scan_required", "The files changed after the last scan; run scan again")
    return meta, fdir, current


def _verdict(meta) -> Verdict:
    """The stored verdict with the agent's raise applied; a raise is never a lowering."""
    try:
        verdict = Verdict(meta.scan["verdict"])
    except (ValueError, TypeError):
        raise InstallError("scan_required", "The stored scan result cannot be read; run scan again") from None
    if meta.agent_raise:
        try:
            requested = Verdict(meta.agent_raise.get("to"))
        except (ValueError, TypeError, AttributeError):
            requested = Verdict.RED  # an unreadable raise counts as the highest one
        try:
            verdict = apply_raise(verdict, requested)
        except ValueError:
            pass  # a request below the stored verdict changes nothing
    return verdict


def _skill_name(fdir: Path) -> str:
    try:
        fields_, _body = frontmatter.parse((fdir / "SKILL.md").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        fields_ = {}
    name = fields_.get("name")
    if not valid_name(name):  # candidate text is not echoed back
        raise InstallError("invalid_name", "The name in SKILL.md is not a valid skill name "
                           "(1-64 characters: a-z, 0-9 and '-'; not a device name like con or nul)")
    return name


# ---- install -------------------------------------------------------------------------------------
@dataclass
class _Step:
    target: InstallTarget
    dest: Path  # as written for the app and scope (recorded as "path")
    real: "Path | None" = None  # the same folder with the links above it resolved ("real_path")
    replaced: bool = False
    modified: bool = False
    tmp: "Path | None" = None
    backup: "Path | None" = None
    created: list = field(default_factory=list)
    swapped: bool = False


def _plan(name: str, targets: list, replace: bool, old: "LedgerEntry | None", thash: str) -> list:
    """Every check that can be made before anything is written."""
    if not targets:
        raise InstallError("bad_target", "No target app given")
    if old is not None and old.kind != "skill":
        raise InstallError("name_conflict", "The name %s is recorded for an installed %s" % (name, old.kind))
    recorded = {os.path.normcase(t["path"]): t for t in (old.targets if old else [])}
    steps, seen, folders = [], set(), {}
    for t in targets:
        dest = skill_dest(t, name)
        key = os.path.normcase(str(dest))
        if key in seen:
            continue
        seen.add(key)
        if not dest.parent.parent.parent.is_dir():
            raise InstallError("bad_target", "The folder to install into does not exist: %s"
                               % dest.parent.parent.parent)
        _check_parents(dest)
        where = resolved(dest.parent)
        if where is None:
            raise _unsafe(dest.parent, "this folder cannot be resolved")
        folder = os.path.normcase(str(where / name))
        if folder in folders:  # e.g. ~/.agents/skills is a link to ~/.claude/skills
            first = folders[folder]
            raise InstallError("shared_folder", "%s and %s are one folder here (%s): %s and %s share "
                               "their skills. Install for one of them only; the other sees it too"
                               % (first.dest, dest, where / name, first.target.app, t.app))
        step = _Step(t, dest)
        folders[folder] = step
        if is_link(dest):
            raise _unsafe(dest, "a link or junction has the skill's name")
        if os.path.lexists(dest):
            rec = recorded.get(key)
            if rec is None:
                via = next((r for r in recorded.values() if same_path(r["real_path"], where / name)), None)
                if via is not None:
                    raise InstallError("shared_folder", "%s is the same folder as %s, installed for %s: "
                                       "both apps already see this skill. To reinstall it, install "
                                       "for %s with replace" % (dest, via["path"], via["app"], via["app"]))
                raise InstallError("name_conflict", "%s already exists and was not installed by "
                                   "UltimateAISkill; it is left as it is" % dest)
            if not _named_exactly(dest):
                raise InstallError("name_conflict", "%s is spelled in another case on disk, so it was "
                                   "not installed by UltimateAISkill; it is left as it is" % dest)
            if not replace:
                raise InstallError("exists_use_replace", "%s was installed earlier; to reinstall it, "
                                   "ask again with replace" % dest)
            step.real = _check_ours(dest, rec["real_path"])
            step.replaced = True
            step.modified = _hash_or_none(dest) != old.tree_hash
        steps.append(step)
    if old is not None and old.tree_hash != thash:  # one name, one version: the entry describes every copy
        others = [t["path"] for t in old.targets
                  if os.path.normcase(t["path"]) not in seen and os.path.lexists(t["path"])]
        if others:
            raise InstallError("other_version_installed", "Another version of %s is installed in: %s. "
                               "Install this one to all of these places at once, with replace, or "
                               "uninstall the old one first" % (name, "; ".join(others)))
    return steps


def _stage(step: _Step, fdir: Path, thash: str) -> None:
    """Copy the quarantine next to the destination and check the copy is the scanned tree."""
    for d in (step.dest.parent.parent, step.dest.parent):
        if not os.path.lexists(d):
            os.mkdir(d)
            step.created.append(d)
    _check_parents(step.dest)
    real = _real_dest(step.dest)
    if step.real is not None and not same_path(real, step.real):
        raise _unsafe(step.dest, "the skills folder changed during the install")
    step.real = real
    step.tmp = sibling(real, "new")
    shutil.copytree(str(fdir), str(step.tmp), symlinks=True)  # a link would be copied, never followed
    if not plain_tree(step.tmp) or _hash_or_none(step.tmp) != thash:
        raise InstallError("hash_mismatch", "The copy differs from the checked files; nothing was installed")


def _swap_in(step: _Step) -> None:
    """Old folder -> backup, new copy -> destination; the old folder is put back on failure."""
    real = step.real
    if step.replaced:
        _check_ours(real, real)  # once more, right before the move
        step.backup = sibling(real, "old")
        rename(real, step.backup)
    elif os.path.lexists(real):  # it appeared after the checks
        raise InstallError("name_conflict", "%s appeared during the install; it is left as it is" % step.dest)
    try:
        rename(step.tmp, real)
    except BaseException:
        if step.backup is not None:
            try:
                rename(step.backup, real)
                step.backup = None
            except OSError:
                pass  # _rollback tries once more, and reports the backup if it is still there
        raise
    step.tmp, step.swapped = None, True


def _rollback(steps: list) -> list:
    """Put every target back as it was before this install, as far as possible. Returns what is
    left behind ({"path", "note"}): nothing of the user's is ever left in a hidden folder silently."""
    left = []
    for step in reversed(steps):
        trash = None
        try:
            if step.swapped:
                trash = sibling(step.real, "undo")
                rename(step.real, trash)
                step.swapped = False
            if step.backup is not None and not os.path.lexists(step.real):
                rename(step.backup, step.real)  # also a restore that failed in _swap_in
                step.backup = None
        except OSError:
            pass
        for new_copy in (trash, step.tmp):  # copies this install made
            if new_copy is not None and os.path.lexists(new_copy):
                try:
                    remove_tree(new_copy)
                except OSError:
                    pass
        for d in reversed(step.created):
            try:
                os.rmdir(d)  # only if still empty
            except OSError:
                break
        left += _left_behind(step, trash)
    return left


def _left_behind(step: _Step, trash) -> list:
    out = []
    if step.swapped:
        out.append({"path": str(step.real), "note": "holds the new version, which is not recorded "
                    "in the install ledger"})
    if step.backup is not None and os.path.lexists(step.backup):
        out.append({"path": str(step.backup), "note": "your previous copy of the skill: move it back "
                    "to %s" % step.real})
    for new_copy in (step.tmp, trash):
        if new_copy is not None and os.path.lexists(new_copy):
            out.append({"path": str(new_copy), "note": "an unused new copy: it can be deleted"})
    return out


def install_skill(qid: str, targets: list, *, replace: bool, override_red: "str | None",
                  ledger: Ledger) -> dict:
    meta, fdir, thash = _checked_quarantine(qid)
    verdict = _verdict(meta)
    reason = None
    if verdict == Verdict.RED:
        reason = override_red.strip() if isinstance(override_red, str) else ""
        if not reason:
            raise InstallError("red_requires_override", "The verdict is red: it is installed only if the "
                               "user explicitly overrides it and gives a reason")
    name = _skill_name(fdir)
    old = ledger.get(name)  # reads and checks the whole ledger before anything is written
    steps = _plan(name, targets, replace, old, thash)
    now = _now()
    try:
        for step in steps:
            _stage(step, fdir, thash)
        for step in steps:
            _swap_in(step)
        new_paths = {os.path.normcase(str(s.dest)) for s in steps}
        # copies of the same version stay recorded; another version's can only be gone (see _plan)
        kept = [t for t in (old.targets if old and old.tree_hash == thash else [])
                if os.path.normcase(t["path"]) not in new_paths]
        recorded, recorded_reason = verdict, reason
        if kept:  # the same files are kept: the stricter verdict, and its override, still apply to them
            try:
                recorded = apply_raise(verdict, Verdict(old.verdict))
            except ValueError:
                pass
            if recorded == Verdict.RED and recorded_reason is None:
                recorded_reason = old.override_red
        ledger.upsert(LedgerEntry(
            name=name, kind="skill", source=meta.source, repo=meta.repo.full if meta.repo else None,
            sha=meta.sha, subpath=meta.subpath, tree_hash=thash, patches=list(meta.patches),
            verdict=recorded.value, override_red=recorded_reason, installed_at=now,
            targets=kept + [{"app": s.target.app, "scope": s.target.scope, "path": str(s.dest),
                             "real_path": str(s.real), "installed_at": now} for s in steps]))
    except BaseException as exc:
        left = _rollback(steps)
        if left and isinstance(exc, Exception):
            raise IncompleteUndo("install", exc, left) from exc
        raise
    leftovers = []
    for step in steps:
        if step.backup is not None:
            try:
                remove_tree(step.backup)
            except OSError:
                leftovers.append({"path": str(step.backup), "note": "the replaced version: it could "
                                  "not be deleted, delete it yourself"})
    result = {"name": name, "verdict": verdict.value, "manual_commands": [],
              "installed": [{"app": s.target.app, "scope": s.target.scope, "path": str(s.dest),
                             "real_path": str(s.real), "hint": HINTS[s.target.app],
                             "replaced": s.replaced, "modified": s.modified}
                            for s in steps]}
    if leftovers:
        result["leftovers"] = leftovers
    return result


# ---- uninstall -----------------------------------------------------------------------------------
def uninstall_skill(name: str, *, ledger: Ledger) -> dict:
    """Remove every recorded copy of ``name`` and its ledger entry; all copies are checked first."""
    if not valid_name(name):
        raise InstallError("invalid_name", "A skill name is 1-64 characters: a-z, 0-9 and '-'")
    entry = ledger.get(name)
    if entry is None:
        raise InstallError("not_installed", "%s is not in the install ledger" % name)
    if entry.kind != "skill":
        raise InstallError("not_implemented_kind", "Removing a %s is not supported yet" % entry.kind)
    todo, skipped = [], []
    for t in entry.targets:
        dest = Path(t["path"])
        # the ledger already checked each path (R25.3); this second check does not depend on that code
        if (dest.name != name or dest.parent.name != "skills"
                or dest.parent.parent.name != APP_DIRS.get(t["app"])):
            raise _unsafe(dest, "the recorded path is not a skill folder of %s" % t["app"])
        _check_parents(dest)
        if not os.path.lexists(dest):
            skipped.append({"app": t["app"], "scope": t["scope"], "path": t["path"], "reason": "missing"})
            continue
        real = _check_ours(dest, t["real_path"])
        todo.append((t, real, _hash_or_none(real) != entry.tree_hash))
    moved = []
    try:  # every copy is moved out of sight first, so a failure leaves all of them in place
        for t, real, modified in todo:
            trash = sibling(real, "del")
            rename(real, trash)
            moved.append((t, real, trash, modified))
        ledger.remove(name)
    except BaseException as exc:
        left = []
        for _t, real, trash, _m in reversed(moved):
            try:
                rename(trash, real)
            except OSError:
                left.append({"path": str(trash), "note": "this copy of the skill was taken out of %s "
                             "and could not be put back: move it back there" % real})
        if left and isinstance(exc, Exception):
            raise IncompleteUndo("uninstall", exc, left) from exc
        raise
    removed, leftovers = [], []
    for t, _real, trash, modified in moved:
        try:
            remove_tree(trash)
        except OSError:
            leftovers.append({"path": str(trash), "note": "the removed copy: it could not be deleted, "
                              "delete it yourself"})
        removed.append({"app": t["app"], "scope": t["scope"], "path": t["path"], "modified": modified})
    result = {"name": name, "removed": removed, "skipped": skipped, "manual_commands": []}
    if leftovers:
        result["leftovers"] = leftovers
    return result
