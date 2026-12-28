"""Freeing disk space: quarantined downloads and the request cache.

Only two folders of the UltimateAISkill home are ever touched: ``quarantine`` and ``cache``.  The
journal of installs (installed.json), the installed copies (the local marketplace and the app
folders), the daily request budget, the SkillsLLM pause and a skills.sh stop mark still in force are never removed (the
skills.sh cache keeps only that mark).  An install copies the checked files out of the quarantine and
nothing reads the quarantine afterwards; still, a quarantine that a journal entry points into is kept
(and so is every quarantine when the journal cannot be read).

No link or junction is followed: sizes are counted and folders removed through ``safefs``, so a link
inside a quarantine is removed as a link and what it points to is left alone.  A ``quarantine`` or
``cache`` folder that is itself a link is not entered at all.
"""
import json
import math
import os
import re
import stat
import tempfile
import time
from dataclasses import asdict, is_dataclass
from pathlib import Path

from . import quarantine, safefs
from .paths import uas_home

DAY = 86400
# Owner decision 2026-12-05: every fetch first removes the downloads not used for this many days.
AUTO_CLEAN_DAYS = 1
# Not a cache of answers: the count of requests already made today to a service with a daily limit.
KEEP_IN_CACHE = frozenset(("skillsmp_budget.json", "skillsmp_stop.json", "skillsllm_stop.json"))  # a budget, two pauses


class CleanError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def tree_size(path) -> int:
    """Bytes of the regular files under ``path``; links are counted as nothing and never followed."""
    total, stack = 0, [str(path)]
    while stack:
        cur = stack.pop()
        try:
            if safefs.is_link(cur):
                continue
            st = os.lstat(cur)
            if stat.S_ISDIR(st.st_mode):
                with os.scandir(cur) as it:
                    stack.extend(e.path for e in it)
            elif stat.S_ISREG(st.st_mode):
                total += st.st_size
        except OSError:
            continue
    return total


def _mtime(path) -> float:
    try:
        return os.lstat(path).st_mtime
    except OSError:
        return 0.0


def _last_used(qdir: Path) -> float:
    """When the quarantine was last fetched, scanned or changed (its folder and its meta.json)."""
    return max(_mtime(qdir), _mtime(qdir / "meta.json"), _mtime(qdir / "files"))


def _summary(qdir: Path) -> dict:
    """Source and verdict of a quarantine for the report; a broken meta.json gives nothing."""
    try:
        raw = json.loads((qdir / "meta.json").read_text(encoding="utf-8"))
        scan = raw.get("scan") if isinstance(raw.get("scan"), dict) else {}
        out = {"source": raw.get("source") if isinstance(raw.get("source"), str) else None,
               "verdict": scan.get("verdict") if isinstance(scan.get("verdict"), str) else None}
        return {k: v for k, v in out.items() if v is not None}
    except (OSError, ValueError, AttributeError):
        return {}


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def _needed(entries, qroot: Path) -> set:
    """Quarantine ids that a journal entry points into (none by design; checked all the same)."""
    root = os.path.normcase(os.path.abspath(str(qroot)))
    out = set()
    for e in entries:
        for s in _strings(asdict(e) if is_dataclass(e) else e):
            try:
                p = os.path.normcase(os.path.abspath(s))
            except (OSError, ValueError):
                continue
            if p.startswith(root + os.sep):
                out.add(p[len(root) + 1:].split(os.sep, 1)[0])
    return out


def _remove(path) -> None:
    if safefs.is_link(path) or os.path.isdir(path):
        safefs.remove_tree(path)  # a link is removed as itself
    else:
        try:
            os.unlink(path)
        except PermissionError:  # a read-only file on Windows
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            os.unlink(path)


def _stop_mark(entry, clock) -> "bytes | None":
    """The skills.sh cache reduced to its stop mark, when that mark is still in force (skills.sh refused a page:
    no skill page is read until it runs out); None for any other file, a link, or no mark in force."""
    from .search import providers_skills_sh
    if entry.name != providers_skills_sh.CACHE_NAME or safefs.is_link(entry.path):
        return None
    if not entry.is_file(follow_symlinks=False):
        return None
    return providers_skills_sh.stop_mark_only(Path(entry.path), clock)


def _rewrite(path, data: bytes) -> None:
    """Replace the file ``path`` with ``data`` atomically (a temporary file next to it, then a replace)."""
    fd, tmp = tempfile.mkstemp(prefix=".clean-", suffix=".tmp", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        safefs.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _entries(folder: Path) -> list:
    try:
        with os.scandir(folder) as it:
            return sorted(it, key=lambda e: e.name)
    except FileNotFoundError:
        return []


# The name new_quarantine gives: a label of up to 40 characters, a hyphen and 8 hex digits.
_MADE_BY_FETCH = re.compile(r"[a-z0-9-]{1,40}-[0-9a-f]{8}")


def _made_by_fetch(entry) -> bool:
    """A real folder (not a link) named as new_quarantine names one and holding its meta.json or files."""
    if not _MADE_BY_FETCH.fullmatch(entry.name) or safefs.is_link(entry.path):
        return False
    try:
        if not entry.is_dir(follow_symlinks=False):
            return False
    except OSError:
        return False
    return any(os.path.lexists(os.path.join(entry.path, n)) for n in ("meta.json", "files"))


def clean(*, quarantines=None, older_than=None, cache=False, dry_run=False, ledger_entries=None,
          now=time.time, only_made_by_fetch=False) -> dict:
    """Remove quarantines (``quarantines``: "all" or one id) and/or the request cache.

    ``older_than``: only what was last used at least that many days ago.  ``ledger_entries``: a
    callable giving the journal entries (it may raise: then no quarantine is removed).
    ``only_made_by_fetch``: leave anything in the quarantine folder that fetch did not make (the automatic
    clean-ups, which run without asking).  Returns
    ``{"dry_run", "removed": [...], "kept": [...], "errors": [...], "bytes_freed"}``."""
    if older_than is not None and not (isinstance(older_than, (int, float)) and math.isfinite(older_than)
                                       and older_than >= 0):
        raise CleanError("usage", "--older-than takes a number of days, 0 or more")  # also "nan" and "inf"
    home = uas_home()
    limit = None if older_than is None else now() - older_than * DAY
    removed, kept, errors = [], [], []

    def take(item, path):
        if not dry_run:
            try:
                _remove(path)
            except OSError as e:
                errors.append({"kind": item["kind"], "id": item.get("id") or item.get("name"),
                               "message": "%s: %s" % (type(e).__name__, e.strerror or e)})
                return
        removed.append(item)

    if quarantines is not None:
        qroot = home / "quarantine"
        if safefs.is_link(qroot):
            raise CleanError("unsafe_folder", "The quarantine folder is a link; it is not entered and nothing was "
                                              "removed. Check this folder yourself")
        if quarantines != "all":
            try:
                quarantine._check_id(quarantines)
            except ValueError:
                raise CleanError("bad_id", "Invalid quarantine id") from None
            if not os.path.lexists(qroot / quarantines):
                raise CleanError("not_found", "No such quarantine: %s" % quarantines)
        try:
            needed = _needed(ledger_entries() if ledger_entries is not None else (), qroot)
        except Exception as e:  # an unreadable journal: what it needs is unknown, so nothing is removed
            raise CleanError("ledger_unreadable", "The journal of installs cannot be read, so no quarantine is "
                                                  "removed: %s" % e) from None
        for entry in _entries(qroot):
            if quarantines != "all" and entry.name != quarantines:
                continue
            path = Path(entry.path)
            item = {"kind": "quarantine", "id": entry.name}
            if only_made_by_fetch and not _made_by_fetch(entry):
                kept.append(dict(item, reason="not a quarantine folder that fetch made"))
                continue
            if entry.name in needed:
                kept.append(dict(item, reason="an installed entry points into it"))
                continue
            used = _last_used(path)
            if limit is not None and used > limit:
                kept.append(dict(item, reason="used less than %g days ago" % older_than))
                continue
            item.update(_summary(path) if not safefs.is_link(path) else {})
            item["bytes"] = tree_size(path)
            take(item, path)

    if cache:
        croot = home / "cache"
        if safefs.is_link(croot):
            raise CleanError("unsafe_folder", "The cache folder is a link; it is not entered and nothing was removed. "
                                              "Check this folder yourself")
        files = size = 0
        for entry in _entries(croot):
            if entry.name in KEEP_IN_CACHE:
                continue
            if limit is not None and _mtime(entry.path) > limit:
                continue
            item = {"kind": "cache", "name": entry.name, "bytes": tree_size(entry.path)}
            mark = _stop_mark(entry, now)
            if mark is not None:  # the answers go, the site's "stop" stays until it runs out
                if not dry_run:
                    try:
                        _rewrite(entry.path, mark)
                    except OSError as e:
                        errors.append({"kind": "cache", "id": entry.name,
                                       "message": "%s: %s" % (type(e).__name__, e.strerror or e)})
                        continue
                size += max(0, item["bytes"] - len(mark))
                kept.append({"kind": "cache", "name": entry.name, "reason": "it holds the skills.sh stop mark, "
                             "kept until it runs out; only its cached answers are removed"})
                continue
            before = len(removed)
            take(item, entry.path)
            if len(removed) > before:
                removed.pop()
                files += 1
                size += item["bytes"]
        if files or size:
            removed.append({"kind": "cache", "files": files, "bytes": size})

    return {"dry_run": bool(dry_run), "removed": removed, "kept": kept, "errors": errors,
            "bytes_freed": sum(i["bytes"] for i in removed)}


def sweep_stale(*, ledger_entries, now=time.time) -> dict:
    """The quarantines not used for ``AUTO_CLEAN_DAYS``, removed with every safeguard of ``clean`` (run before
    each fetch).  ``{"removed": <count>, "bytes_freed", "errors"}``; a CleanError is passed on."""
    got = clean(quarantines="all", older_than=AUTO_CLEAN_DAYS, ledger_entries=ledger_entries, now=now,
                only_made_by_fetch=True)
    return {"removed": len(got["removed"]), "bytes_freed": got["bytes_freed"], "errors": got["errors"]}


def drop_quarantine(qid: str, *, ledger_entries) -> bool:
    """Remove one quarantine whose copy is now installed; True when it is gone.  Kept (False) when a journal entry
    points into it or removing it failed; a CleanError is passed on."""
    got = clean(quarantines=qid, ledger_entries=ledger_entries, only_made_by_fetch=True)
    return not got["errors"] and any(i.get("id") == qid for i in got["removed"])
