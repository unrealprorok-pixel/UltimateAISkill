"""Installing checked skills into Claude Code and Codex (spec 8). Plugins are added in Task 15.

Rules (controller ruling R25):
- What is installed is exactly what was scanned: the quarantine's tree hash must equal the fetched
  hash and, for a non-official source, the hash the stored scan saw; the copy is hashed again
  before it is moved into place.
- A folder that is not recorded in the ledger is never overwritten or removed (``name_conflict``).
- Links and junctions are never followed: a link as the app folder, the skills folder, the skill
  folder or anywhere inside a copy that would be replaced or removed is refused (``unsafe_path``).
- Only the skill's own folder and staging folders next to it are written; besides them, only the
  app and skills folders are created when missing, and the ledger is updated.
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
from .safefs import is_link, plain_tree, remove_tree, rename, sibling
from .verdict import apply_raise

HINTS = {"claude": "если скилл не появился — `/reload-skills`",
         "codex": "если не появился — перезапустите Codex"}
SECOND_OPINION = ("skill-scanner", "skillspector")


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
    """The app and skills folders above ``dest`` must be real folders when they exist (R25.2)."""
    for d in (dest.parent.parent, dest.parent):
        if is_link(d):
            raise _unsafe(d, "this folder is a link or junction, so it is not written through")
        if os.path.lexists(d) and not d.is_dir():
            raise _unsafe(d, "this is not a folder")


def _check_ours(dest: Path) -> None:
    """A recorded copy may be replaced or removed only if it is a real folder of plain files, right
    inside its skills folder."""
    if is_link(dest) or not dest.is_dir():
        raise _unsafe(dest, "the recorded folder is a link, a junction or not a folder")
    if not plain_tree(dest):
        raise _unsafe(dest, "there is a link, junction or special file inside the recorded folder")
    if os.path.normcase(str(dest.resolve().parent)) != os.path.normcase(str(dest.parent.resolve())):
        raise _unsafe(dest, "the recorded folder is not inside its skills folder")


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
    dest: Path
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
    steps, seen = [], set()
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
        step = _Step(t, dest)
        if is_link(dest):
            raise _unsafe(dest, "a link or junction has the skill's name")
        if os.path.lexists(dest):
            rec = recorded.get(key)
            if rec is None:
                raise InstallError("name_conflict", "%s already exists and was not installed by "
                                   "UltimateAISkill; it is left as it is" % dest)
            if not replace:
                raise InstallError("exists_use_replace", "%s was installed earlier; to reinstall it, "
                                   "ask again with replace" % dest)
            _check_ours(dest)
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
    step.tmp = sibling(step.dest, "new")
    shutil.copytree(str(fdir), str(step.tmp), symlinks=True)  # a link would be copied, never followed
    if not plain_tree(step.tmp) or _hash_or_none(step.tmp) != thash:
        raise InstallError("hash_mismatch", "The copy differs from the checked files; nothing was installed")


def _swap_in(step: _Step) -> None:
    """Old folder -> backup, new copy -> destination; the old folder is put back on failure."""
    if step.replaced:
        _check_ours(step.dest)
        step.backup = sibling(step.dest, "old")
        rename(step.dest, step.backup)
    elif os.path.lexists(step.dest):  # it appeared after the checks
        raise InstallError("name_conflict", "%s appeared during the install; it is left as it is" % step.dest)
    try:
        rename(step.tmp, step.dest)
    except BaseException:
        if step.backup is not None:
            rename(step.backup, step.dest)
            step.backup = None
        raise
    step.tmp, step.swapped = None, True


def _rollback(steps: list) -> None:
    """Best effort: put every target back as it was before this install."""
    for step in reversed(steps):
        try:
            if step.swapped:
                trash = sibling(step.dest, "undo")
                rename(step.dest, trash)
                if step.backup is not None:
                    rename(step.backup, step.dest)
                    step.backup = None
                remove_tree(trash)
            if step.tmp is not None and os.path.lexists(step.tmp):
                remove_tree(step.tmp)
            for d in reversed(step.created):
                os.rmdir(d)  # only if still empty
        except OSError:
            continue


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
                             "installed_at": now} for s in steps]))
    except BaseException:
        _rollback(steps)
        raise
    leftovers = []
    for step in steps:
        if step.backup is not None:
            try:
                remove_tree(step.backup)
            except OSError:
                leftovers.append(str(step.backup))
    result = {"name": name, "verdict": verdict.value, "manual_commands": [],
              "installed": [{"app": s.target.app, "scope": s.target.scope, "path": str(s.dest),
                             "hint": HINTS[s.target.app], "replaced": s.replaced, "modified": s.modified}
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
        _check_ours(dest)
        todo.append((t, dest, _hash_or_none(dest) != entry.tree_hash))
    moved = []
    try:  # every copy is moved out of sight first, so a failure leaves all of them in place
        for t, dest, modified in todo:
            trash = sibling(dest, "del")
            rename(dest, trash)
            moved.append((t, dest, trash, modified))
        ledger.remove(name)
    except BaseException:
        for _t, dest, trash, _m in reversed(moved):
            try:
                rename(trash, dest)
            except OSError:
                pass
        raise
    removed, leftovers = [], []
    for t, _dest, trash, modified in moved:
        try:
            remove_tree(trash)
        except OSError:
            leftovers.append(str(trash))
        removed.append({"app": t["app"], "scope": t["scope"], "path": t["path"], "modified": modified})
    result = {"name": name, "removed": removed, "skipped": skipped, "manual_commands": []}
    if leftovers:
        result["leftovers"] = leftovers
    return result
