"""Installing checked skills into the five apps (spec 8; ``apps``), and the CLI's ``install`` and
``uninstall`` dispatchers. Plugins (Task 15) are in plugin_installer.py; they share the swap and
rollback below and the program runner.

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
- Programs (``claude``, ``codex``) are started only through ``Runner``: never through a shell, and a
  Windows .cmd/.bat launcher only with arguments cmd.exe cannot misread (ruling R26.1).
"""
import hashlib
import json
import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import apps, quarantine
from .install_checks import (accepted, check_ours, check_parents, check_source, checked_quarantine, harness_package,
                             hash_or_none, named_exactly, need_answer, one_skill_plugin, quarantine_meta, real_dest,
                             skill_name,
                             skills_inside, to_record, told, unsafe)
from .ledger import (InstallError, Ledger, LedgerEntry, holding_lock, holding_lock_to_remove, skill_root,  # noqa: F401
                     skills_dir, stored, valid_name)
from .paths import user_home
from .procrun import Runner, batch_safe, is_batch  # noqa: F401  (re-exported)
from .safefs import is_link, plain_tree, remove_tree, rename, resolved, same_path, sibling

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


class PartialUninstall(Exception):
    """A plugin was removed from its apps, but its copy in the local marketplace could not be: the
    ledger entry is kept, so uninstall can be run again. ``extra`` goes into the CLI's error."""

    def __init__(self, message: str, **extra):
        self.code = "uninstall_partial"
        self.message = message
        self.extra = extra
        super().__init__(message)


@dataclass
class InstallTarget:
    app: str  # an id of ``apps``
    scope: str  # "user" | "project"
    project_dir: "Path | None" = None


def detect_apps(runner) -> dict:
    """Which apps are on this computer: found = its home folder exists or its CLI is on PATH."""
    home = user_home()
    out = {}
    for app in apps.IDS:
        cli = runner.which(apps.get(app).cli)
        out[app] = {"found": any(home.joinpath(*f).is_dir() for f in apps.get(app).homes) or bool(cli), "cli": cli,
                    "skills_dir": str(skills_dir(app, "user"))}
    legacy = home / ".codex" / "skills"  # still read by Codex, no longer documented (spec 8.2)
    if legacy.is_dir():
        out["codex"]["legacy_skills_dir"] = str(legacy)
    for app in apps.IDS:
        if apps.get(app).experimental:
            out[app]["experimental"] = True
    moved = os.environ.get("DSH_HOME")
    if moved and not same_path(os.path.abspath(moved), home / ".dsh"):
        out["dsh"]["warning"] = ("DSH_HOME moves DeepSeek Harness's folder to %s, and skills are installed into %s: "
                                 "install for codex instead, DeepSeek Harness reads that folder too"
                                 % (moved, out["dsh"]["skills_dir"]))
    return out


def skill_dest(t: InstallTarget, name: str) -> Path:
    if not valid_name(name):
        raise InstallError("invalid_name", "A skill name is 1-64 characters: a-z, 0-9 and '-'")
    if t.scope == "project" and (t.project_dir is None or not Path(t.project_dir).is_dir()):
        raise InstallError("bad_project_dir", "The project folder does not exist: %s" % t.project_dir)
    return skills_dir(t.app, t.scope, t.project_dir) / name


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    what: str = "skill"  # or "plugin": only names the folder in messages


def _same_place(scope: str, project_a, project_b) -> bool:
    return scope == "user" or os.path.normcase(os.path.abspath(str(project_a or ""))) == os.path.normcase(
        os.path.abspath(str(project_b or "")))


def _reads(t: InstallTarget, u: InstallTarget, name: str) -> bool:
    """``t`` reads the skills folder of ``u``, another one than its own (one folder is one copy anyway)."""
    return u.app != t.app and u.scope == t.scope and _same_place(t.scope, t.project_dir, u.project_dir) \
        and t.app in apps.also_read_by(u.app, u.scope) \
        and os.path.normcase(str(skill_dest(u, name))) != os.path.normcase(str(skill_dest(t, name)))


def _seen_via(t: InstallTarget, targets: list, name: str, old: "LedgerEntry | None", thash: str) -> "dict | None":
    """Full run of 1.0.3 (8.9): an app that reads the skills folder of another target of this install (Kilo Code
    reads Claude Code's) sees the skill there, or in that folder's recorded copy of this very version: it gets no
    copy of its own, which it would show twice. None when it needs one. A target that goes without a copy itself
    covers no one: Codex and Antigravity read each other's project folder, which is one folder. Full run of 1.1.0
    (8.9, Kilo): an app with a recorded copy of its own keeps it (as installed already, or replaced on the user's yes)
    and is told to show the skill twice (``_twice``), never skipped past that copy."""
    dest = skill_dest(t, name)
    if old is not None and os.path.lexists(dest) and any(
            r["app"] == t.app and os.path.normcase(r["path"]) == os.path.normcase(str(dest)) for r in old.targets):
        return None
    for u in targets:
        if _reads(t, u, name) and not any(_reads(u, w, name) for w in targets):
            return {"app": t.app, "scope": t.scope, "seen_via": u.app, "path": str(skill_dest(u, name))}
    for rec in (old.targets if old is not None and old.tree_hash == thash else []):
        if rec["app"] != t.app and rec["scope"] == t.scope \
                and _same_place(t.scope, t.project_dir, rec.get("project_dir")) \
                and t.app in apps.also_read_by(rec["app"], rec["scope"]) \
                and hash_or_none(Path(rec.get("real_path") or rec["path"])) == thash:
            return {"app": t.app, "scope": t.scope, "seen_via": rec["app"], "path": rec["path"]}
    return None


def _everywhere(t: InstallTarget, name: str, old: "LedgerEntry | None", thash: str) -> "dict | None":
    """Full run of 1.1.2 (Codex, 8.9): a project copy of a skill the app has for all projects already (its own, or in a
    folder it reads), of this very version and unchanged, would show twice. None when there is none, or when the
    project has a recorded copy of its own (then the usual rules of a reinstall hold)."""
    if t.scope != "project" or old is None or old.tree_hash != thash:
        return None
    dest = os.path.normcase(str(skill_dest(t, name)))
    if os.path.lexists(dest) and any(os.path.normcase(r["path"]) == dest for r in old.targets):
        return None
    for rec in old.targets:
        if rec["scope"] == "user" and (rec["app"] == t.app or t.app in apps.also_read_by(rec["app"], "user")) \
                and hash_or_none(Path(rec.get("real_path") or rec["path"])) == thash:
            via = {} if rec["app"] == t.app else {"seen_via": rec["app"]}
            return {"app": t.app, "scope": t.scope, "path": rec["path"], "already_installed": True,
                    "for_all_projects": True, **via}
    return None


def _twice(t: InstallTarget, steps: list, name: str) -> dict:
    """Full run of 1.1.0 (8.9, Kilo): an app that has a copy of its own and reads the folder of another target that
    gets one shows the skill twice; the answer says so."""
    also = [s.target.app for s in steps if s.target is not t and _reads(t, s.target, name)]
    if not also:
        return {}
    return {"also_sees_copy_of": also,
            "note": "%s has a copy of its own and also reads the folder of %s, which gets one now: it may show the "
                    "skill twice, the same version" % (apps.short(t.app), " and ".join(apps.short(a) for a in also))}


def _in_project_too(t: InstallTarget, name: str, old: "LedgerEntry | None", thash: str) -> dict:
    """What the answer says of a project copy the user wanted next to the one for all projects."""
    if t.scope != "project" or old is None or old.tree_hash != thash or not any(
            r["scope"] == "user" and (r["app"] == t.app or t.app in apps.also_read_by(r["app"], "user"))
            and os.path.lexists(r["path"]) for r in old.targets):
        return {}
    return {"note": "%s has this skill for all projects too: in this project it may show it twice" % apps.short(t.app)}


def _plan(name: str, targets: list, replace: bool, old: "LedgerEntry | None", thash: str,
          skipped: "list | None" = None, second_copy: bool = False) -> list:
    """Every check that can be made before anything is written. ``skipped`` collects the targets that need no
    copy: one that sees the skill in another's folder (``seen_via``), and one that has this very version, as it
    was installed (``already_installed``), while another target gets it; with nothing to install at all the
    install is refused as before. ``second_copy``: the user wants a copy in the project of what the app has for all
    projects (``_everywhere``)."""
    if not targets:
        raise InstallError("bad_target", "No target app given")
    if old is not None and old.kind != "skill":
        raise InstallError("name_conflict", "The name %s is recorded for an installed %s" % (name, old.kind))
    recorded = {os.path.normcase(t["path"]): t for t in (old.targets if old else [])}
    steps, seen, folders, passed, already, kept = [], set(), {}, [], None, []
    for t in targets:
        via = _seen_via(t, targets, name, old, thash) or (None if second_copy else _everywhere(t, name, old, thash))
        if via is not None:
            passed.append(via)
            continue
        dest = skill_dest(t, name)
        key = os.path.normcase(str(dest))
        if key in seen:  # the same app again, or another one that reads this folder too (also_seen_by)
            continue
        seen.add(key)
        root = skill_root(dest, t.app, t.scope)
        if root is None or not root.is_dir():
            raise InstallError("bad_target", "The folder to install into does not exist: %s" % root)
        check_parents(dest)
        where = resolved(dest.parent)
        if where is None:
            raise unsafe(dest.parent, "this folder cannot be resolved")
        folder = os.path.normcase(str(where / name))
        if folder in folders:  # e.g. ~/.agents/skills is a link to ~/.claude/skills
            first = folders[folder]
            raise InstallError("shared_folder", "%s and %s are one folder here (%s): %s and %s share "
                               "their skills. Install for one of them only; the other sees it too"
                               % (first.dest, dest, where / name, first.target.app, t.app))
        step = _Step(t, dest)
        folders[folder] = step
        if is_link(dest):
            raise unsafe(dest, "a link or junction has the skill's name")
        if os.path.lexists(dest):
            rec = recorded.get(key)
            if rec is None:
                via = next((r for r in recorded.values() if same_path(r["real_path"], where / name)), None)
                if via is not None:
                    raise InstallError("shared_folder", "%s is the same folder as %s, installed for %s: "
                                       "both apps already see this skill. To reinstall it, install "
                                       "for %s with replace" % (dest, via["path"], via["app"], via["app"]),
                                       name=name)
                raise InstallError("name_conflict", "%s already exists and was not installed by "
                                   "UltimateAISkill; it is left as it is" % dest)
            if not named_exactly(dest):
                raise InstallError("name_conflict", "%s is spelled in another case on disk, so it was "
                                   "not installed by UltimateAISkill; it is left as it is" % dest)
            if rec["app"] != t.app and not replace and old.tree_hash == thash:
                raise InstallError("shared_folder", "%s is installed already, for %s, and %s reads the same folder: "
                                   "it sees this skill too, there is nothing to install" % (dest, rec["app"], t.app))
            if not replace:
                refusal = InstallError("exists_use_replace", "%s was installed earlier; to reinstall it, "
                                       "ask again with replace" % dest, name=name)
                if old.tree_hash != thash or hash_or_none(dest) != thash:
                    raise refusal  # another version, or a copy the user changed: only on their yes
                already = already or refusal
                passed.append({"app": t.app, "scope": t.scope, "path": str(dest), "already_installed": True})
                kept.append((passed[-1], t))
                continue
            step.real = check_ours(dest, rec["real_path"])
            step.replaced = True
            step.modified = hash_or_none(dest) != old.tree_hash
        steps.append(step)
    if old is not None and old.tree_hash != thash:  # one name, one version: the entry describes every copy
        others = [t["path"] for t in old.targets
                  if os.path.normcase(t["path"]) not in seen and os.path.lexists(t["path"])]
        if others:
            raise InstallError("other_version_installed", "Another version of %s is installed in: %s. "
                               "Install this one to all of these places at once, with replace, or "
                               "uninstall the old one first" % (name, "; ".join(others)), name=name)
    if not steps:
        if already is not None:
            raise already
        everywhere = [p for p in passed if p.get("for_all_projects")]
        if everywhere:
            raise InstallError("installed_for_all_projects", "; ".join(
                "%s has this version already, for all projects: %s" % (apps.short(p["app"]), p["path"])
                for p in everywhere) + ". A copy in the project would show it twice, so nothing was installed. Tell the "
                "user; only when they want a copy inside the project itself, add --second-copy", name=name)
        if passed:
            raise InstallError("shared_folder", "; ".join(
                "%s reads %s, where this version is installed already: it sees the skill" % (
                    apps.short(p["app"]), p["path"]) for p in passed) + "; there is nothing to install")
    for item, t in kept:
        item.update(_twice(t, steps, name))
    if skipped is not None:
        skipped.extend(passed)
    return steps


def _stage(step: _Step, fdir: Path, thash: str) -> None:
    """Copy the quarantine next to the destination and check the copy is the scanned tree."""
    for d in (step.dest.parent.parent.parent, step.dest.parent.parent, step.dest.parent):
        if not os.path.lexists(d):
            os.mkdir(d)
            step.created.append(d)
    check_parents(step.dest)
    real = real_dest(step.dest)
    if step.real is not None and not same_path(real, step.real):
        raise unsafe(step.dest, "the skills folder changed during the install")
    step.real = real
    step.tmp = sibling(real, "new")
    shutil.copytree(str(fdir), str(step.tmp), symlinks=True)  # a link would be copied, never followed
    if not plain_tree(step.tmp) or hash_or_none(step.tmp) != thash:
        raise InstallError("hash_mismatch", "The copy differs from the checked files; nothing was installed")


def _swap_in(step: _Step) -> None:
    """Old folder -> backup, new copy -> destination; the old folder is put back on failure."""
    real = step.real
    if step.replaced:
        check_ours(real, real, step.what)  # once more, right before the move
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
        out.append({"path": str(step.backup), "note": "your previous copy of the %s: move it back "
                    "to %s" % (step.what, step.real)})
    for new_copy in (step.tmp, trash):
        if new_copy is not None and os.path.lexists(new_copy):
            out.append({"path": str(new_copy), "note": "an unused new copy: it can be deleted"})
    return out


@holding_lock  # issue #21: parallel runs never interleave between reading and writing the ledger
def install_skill(qid: str, targets: list, *, replace: bool, override_red: "str | None",
                  ledger: Ledger, kind: str = "skill", no_check: "str | None" = None, asked: bool = True,
                  second_copy: bool = False) -> dict:
    """``kind``: what the quarantine holds; "plugin" only for one that is a skill (``one_skill_plugin``). ``asked``:
    the user's own words came with the command (``need_answer``). ``second_copy``: see ``_plan``."""
    meta, fdir, thash = checked_quarantine(qid, kind, no_check)
    verdict, reason = accepted(meta, override_red)
    name, called = skill_name(fdir, meta.subpath or "")
    old = ledger.get(name)  # reads and checks the whole ledger before anything is written
    previous = check_source(name, old, meta, replace) if old is not None and old.kind == "skill" else None
    skipped: list = []
    steps = _plan(name, targets, replace, old, thash, skipped, second_copy)
    need_answer(asked)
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
        recorded, recorded_reason = stored(*(to_record(verdict, reason, old) if kept else (verdict, reason)))
        ledger.upsert(LedgerEntry(
            name=name, kind="skill", source=meta.source, repo=meta.repo.full if meta.repo else None,
            sha=meta.sha, subpath=meta.subpath, tree_hash=thash, patches=list(meta.patches),
            verdict=recorded, override_red=recorded_reason, installed_at=now,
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
    result = {"name": name, "verdict": told(verdict, reason), "manual_commands": [],
              "installed": [{"app": s.target.app, "scope": s.target.scope, "path": str(s.dest),
                             "real_path": str(s.real), "hint": apps.get(s.target.app).hint,
                             "also_seen_by": apps.also_read_by(s.target.app, s.target.scope),
                             "replaced": s.replaced, "modified": s.modified, **_twice(s.target, steps, name),
                             **_in_project_too(s.target, name, old, thash)}
                            for s in steps]}
    if called:  # its folder got another name than its SKILL.md says
        result["name_in_skill"] = called
    if previous is not None:  # it took the place of a copy from another source
        result.update(previous_source=previous, new_source=meta.source)
    if skipped:
        result["skipped"] = skipped
    if leftovers:
        result["leftovers"] = leftovers
    return result


# ---- uninstall -----------------------------------------------------------------------------------
@holding_lock_to_remove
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
        if dest.name != name or skill_root(dest, t["app"], t["scope"]) is None:
            raise unsafe(dest, "the recorded path is not a skill folder of %s" % t["app"])
        check_parents(dest)
        if not os.path.lexists(dest):
            skipped.append({"app": t["app"], "scope": t["scope"], "path": t["path"], "reason": "missing"})
            continue
        real = check_ours(dest, t["real_path"])
        todo.append((t, real, hash_or_none(real) != entry.tree_hash))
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


# ---- the CLI's dispatchers -----------------------------------------------------------------------
def install(qid: str, targets: list, *, replace: bool, override_red: "str | None", runner, ledger: Ledger,
            no_check: "str | None" = None, asked: bool = True, second_copy: bool = False) -> dict:
    """``install``: a skill is copied into the apps' skills folders; a plugin goes through the local
    marketplace, or natively from its official marketplace when meta.official says the source is
    official (plugin_installer decides per app); a marketplace is a list to pick a plugin from. ``asked`` False
    (the command came without the user's own words): every check is made and nothing is installed. ``second_copy``: a
    skill's copy in the project next to the one for all projects (``_plan``)."""
    result = _install(qid, targets, runner=runner, replace=replace, override_red=override_red, no_check=no_check,
                      ledger=ledger, asked=asked, second_copy=second_copy)
    notes = apps.experimental(t.app for t in targets)
    if notes:
        result["warnings"] = result.get("warnings", []) + notes
    return result


def _install(qid, targets, *, runner, second_copy, **how) -> dict:
    meta = quarantine_meta(qid)
    kind, fdir = meta.kind, quarantine.files_dir(qid)
    harness = harness_package(fdir) if kind == "unknown" or kind == "plugin" and any(
        t.app == "dsh" for t in targets) else None
    if kind == "skill":
        return install_skill(qid, targets, second_copy=second_copy, **how)
    if kind == "plugin" and one_skill_plugin(fdir):  # a skill with a plugin manifest
        result = install_skill(qid, targets, kind="plugin", second_copy=second_copy, **how)
        result["installed_as_skill"] = True
        return result
    if harness is not None:
        raise InstallError("installed_by_dsh", "This is a plugin of DeepSeek Harness, an npm package: only DeepSeek "
                           "Harness installs it, by the user's hand on its Plugins page. It takes the package from "
                           "npm, and that copy was not checked here: it may differ from the checked files",
                           **harness, **skills_inside(meta, fdir))
    if kind == "plugin":
        from .plugin_installer import install_plugin  # it builds on this module
        return install_plugin(qid, targets, runner=runner, **how)
    if kind == "marketplace":
        raise InstallError("pick_a_plugin", "This is a marketplace, a list of plugins, not one plugin: "
                           "choose a plugin from it, then fetch, scan and install that plugin's folder")
    if kind == "package":
        raise InstallError("is_a_package", "This is a package, not a skill or a plugin: uas.py does not install it. The answer of scan "
                           "says how it is installed after the user's yes (mcp_install or package_install)")
    raise InstallError("not_installable", "This is neither a skill nor a plugin, so it cannot be installed")


def uninstall(name: str, *, runner, ledger: Ledger) -> dict:
    """``uninstall``: by the kind recorded in the ledger."""
    if not valid_name(name):
        raise InstallError("invalid_name", "A name is 1-64 characters: a-z, 0-9 and '-'")
    entry = ledger.get(name)
    if entry is not None and entry.kind == "plugin":
        from .plugin_installer import uninstall_plugin
        return uninstall_plugin(name, runner=runner, ledger=ledger)
    return uninstall_skill(name, ledger=ledger)


def uninstall_preview(name: str, *, ledger: Ledger) -> dict:
    """What ``uninstall`` would remove, with nothing changed, and the code that lets it go ahead (self-test of 0.9.1:
    Codex removed skills after its own window that approves a command, with no question in the chat). The code
    belongs to this install: a later install of the same name has another one."""
    if not valid_name(name):
        raise InstallError("invalid_name", "A name is 1-64 characters: a-z, 0-9 and '-'")
    entry = ledger.get(name)
    if entry is None:
        raise InstallError("not_installed", "%s is not in the install ledger" % name)
    if entry.kind not in ("skill", "plugin"):
        raise InstallError("not_implemented_kind", "Removing a %s is not supported yet" % entry.kind)
    places = []
    for t in entry.targets:
        place = {"app": t["app"], "scope": t["scope"]}
        if t.get("project_dir"):
            place["project_dir"] = t["project_dir"]
        if entry.kind == "skill":
            place["path"] = t["path"]
            if not os.path.lexists(t["path"]):
                place["missing"] = True
            else:  # read only: the same comparison uninstall makes before it moves anything
                place["modified"] = hash_or_none(Path(t.get("real_path") or t["path"])) != entry.tree_hash
        places.append(place)
    return {"name": name, "kind": entry.kind, "dry_run": True, "would_remove": places,
            "confirm": confirm_code(entry)}


def confirm_code(entry: LedgerEntry) -> str:
    """Eight hex digits of this install: its name, time, version and places."""
    what = [entry.name, entry.kind, entry.installed_at, entry.tree_hash,
            sorted([t["app"], t["scope"], t.get("project_dir") or "", t.get("path") or ""] for t in entry.targets)]
    return hashlib.sha256(json.dumps(what, ensure_ascii=True).encode("ascii")).hexdigest()[:8]
