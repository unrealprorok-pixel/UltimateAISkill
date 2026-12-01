"""The checks every install and uninstall makes before anything is written (rulings R25, R25a).

- The quarantine: a stored scan, unchanged files (its tree hash against the fetched hash and the
  scanned one), no link or special file, the verdict with the agent's raise applied, the name.
- A recorded copy that may be replaced or removed: not a link, spelled exactly as recorded, only
  plain files inside, directly in its resolved skills folder, still where it was installed.

Every refusal is an ``InstallError``; nothing here writes or deletes anything.
"""
import os
from pathlib import Path

from . import frontmatter, quarantine
from .ledger import InstallError, valid_name
from .models import Verdict
from .safefs import is_link, plain_tree, resolved, same_path
from .verdict import apply_raise


def unsafe(path, why: str) -> InstallError:
    return InstallError("unsafe_path", "%s: %s. Nothing was changed; check this folder yourself" % (path, why))


def check_parents(dest: Path) -> None:
    """The app and skills folders above ``dest``, when they exist, must be folders; they may be the
    user's own links to folders (R25a), but not dangling links or files."""
    for d in (dest.parent.parent, dest.parent):
        if os.path.lexists(d) and not d.is_dir():
            raise unsafe(d, "this is not a folder, or a link that leads to no folder")


def real_dest(dest: Path) -> Path:
    """Where ``dest`` is on disk: its name in the resolved skills folder (the folder must exist)."""
    try:
        return dest.parent.resolve(strict=True) / dest.name
    except (OSError, RuntimeError):
        raise unsafe(dest.parent, "this folder cannot be resolved") from None


def named_exactly(path: Path) -> bool:
    """Its folder lists an entry spelled exactly like ``path``. On a case-insensitive file system
    "xl" also finds "XL" -- a folder UltimateAISkill never creates, so never one of ours."""
    try:
        with os.scandir(path.parent) as it:
            return any(e.name == path.name for e in it)
    except OSError:
        return False


def check_ours(dest: Path, real_path=None) -> Path:
    """The resolved folder of a recorded copy that may be replaced or removed: ``dest`` is not a
    link, is spelled on disk exactly as recorded, holds only plain files and folders, sits directly
    in its resolved skills folder and, when ``real_path`` is given, is still the folder installed
    there."""
    if is_link(dest) or not dest.is_dir():
        raise unsafe(dest, "the skill folder is a link, a junction or not a folder")
    if not named_exactly(dest):
        raise unsafe(dest, "the folder there is spelled in another case, so it is not the one "
                      "UltimateAISkill installed (it only creates lower-case names)")
    real = real_dest(dest)
    if not same_path(resolved(dest), real):
        raise unsafe(dest, "the skill folder is not inside its skills folder")
    if real_path is not None and not same_path(real, real_path):
        raise unsafe(dest, "it now leads to %s, not to the folder installed at %s: a linked folder "
                      "above it was changed, so this may be another program's or person's folder"
                      % (real, real_path))
    if not plain_tree(real):
        raise unsafe(dest, "there is a link, junction or special file inside the skill folder")
    return real


def hash_or_none(root) -> "str | None":
    try:
        return quarantine.tree_hash(root)
    except OSError:
        return None


# ---- the quarantine ----------------------------------------------------------------------
def checked_quarantine(qid: str, kind: str = "skill"):
    """(meta, files folder, tree hash) of a scanned quarantine of ``kind`` whose files are unchanged
    (R25.1)."""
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
    if meta.kind != kind:
        raise InstallError("not_a_%s" % kind, "This quarantine holds a %s, not a %s" % (meta.kind, kind))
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
    current = hash_or_none(fdir)
    if current is None or current != meta.tree_hash:
        raise InstallError("hash_mismatch", "The quarantined files changed after they were fetched, so "
                           "they are not the checked copy; fetch and scan again")
    if not meta.official and meta.scan.get("tree_hash") != current:
        raise InstallError("scan_required", "The files changed after the last scan; run scan again")
    return meta, fdir, current


def stored_verdict(meta) -> Verdict:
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


def skill_name(fdir: Path) -> str:
    try:
        fields_, _body = frontmatter.parse((fdir / "SKILL.md").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        fields_ = {}
    name = fields_.get("name")
    if not valid_name(name):  # candidate text is not echoed back
        raise InstallError("invalid_name", "The name in SKILL.md is not a valid skill name "
                           "(1-64 characters: a-z, 0-9 and '-'; not a device name like con or nul)")
    return name
