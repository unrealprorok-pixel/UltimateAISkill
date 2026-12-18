"""The marks a list or a quick check showed the user (1.0.2).

A run of 1.0.1 on another computer: three MCP servers were yellow in the list and red after the full check, and the
agent said nothing about it, so one candidate seemed to have two colours.  The mark of each candidate of a list (a
search, a meta of a page; not the meta of one link, the first step of a check, whose mark is not shown) is kept here; when the full check of the same candidate (its repository and folder) gives another colour, the scan answer
says so before the install question (``changed``).

Kept in the UltimateAISkill home, shown-marks.json: the candidate, its mark and when, at most MAX of them, none older
than DAYS.  Nothing here may break a search or a scan: a file that cannot be read is empty, one that cannot be written
is skipped.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone

from .paths import uas_home

COLOURS = ("green", "yellow", "orange", "red")
CIRCLE = {"green": "\U0001f7e2", "yellow": "\U0001f7e1", "orange": "\U0001f7e0", "red": "\U0001f534"}
MAX, DAYS = 500, 30
_REPO = re.compile(r"[a-z0-9][a-z0-9_.-]{0,99}/[a-z0-9_.][a-z0-9_.-]{0,99}\Z")
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
SAY = {
    "worse": {"ru": "Цвет изменился: в списке был %s, это была предварительная оценка, код целиком тогда не "
                    "проверялся; полная проверка кода дала %s, причины ниже.",
              "en": "The mark changed: %s in the list was a preliminary check that did not read all of the code; "
                    "the full check of the code gives %s, the reasons are below."},
    "better": {"ru": "Цвет изменился: в списке был %s (предварительная оценка), полная проверка кода дала %s.",
               "en": "The mark changed: %s in the list (a preliminary check), %s after the full check of the code."},
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _path():
    return uas_home() / "shown-marks.json"


def key(repo, subpath="") -> str | None:
    """"owner/repo" or "owner/repo/folder", lower case; None for anything else."""
    repo = (repo if isinstance(repo, str) else "").strip().strip("/").lower()
    if not _REPO.match(repo):
        return None
    sub = (subpath if isinstance(subpath, str) else "").strip().strip("/").lower()
    return repo + ("/" + sub if sub else "")


def _load() -> dict:
    try:
        raw = json.loads(_path().read_bytes().decode("utf-8"))
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def _write(marks: dict) -> None:
    home = uas_home()
    home.mkdir(parents=True, exist_ok=True)
    part = _path().with_suffix(".part")
    part.write_bytes(json.dumps(marks, ensure_ascii=True, indent=0).encode("utf-8"))
    os.replace(part, _path())


def _fresh(entry, since: datetime) -> bool:
    if not isinstance(entry, dict) or entry.get("mark") not in COLOURS:
        return False
    try:
        at = datetime.strptime(entry.get("at") or "", _STAMP).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return False
    return at >= since


def remember(items) -> None:
    """``items``: (repo, subpath, mark) of each candidate shown; only the four colours are kept."""
    stamp = _now().strftime(_STAMP)
    new = {}
    for repo, subpath, mark in items:
        k = key(repo, subpath)
        if k and mark in COLOURS:
            new[k] = {"mark": mark, "at": stamp}
    if not new:
        return
    since = _now() - timedelta(days=DAYS)
    marks = {k: v for k, v in _load().items() if k not in new and _fresh(v, since)}
    marks.update(new)
    kept = sorted(marks.items(), key=lambda kv: kv[1]["at"])[-MAX:]
    try:
        _write(dict(kept))
    except OSError:
        pass


def earlier(repo, subpath="") -> str | None:
    """The mark last shown for this candidate within DAYS, or None."""
    k = key(repo, subpath)
    entry = _load().get(k) if k else None
    return entry["mark"] if isinstance(entry, dict) and _fresh(entry, _now() - timedelta(days=DAYS)) else None


def changed(was, now) -> dict | None:
    """What to say when the full check gives another colour than the one shown before; None when it is the same or
    either is not a colour (an official source is not checked)."""
    now = getattr(now, "value", now)
    if was not in COLOURS or now not in COLOURS or was == now:
        return None
    how = SAY["worse" if COLOURS.index(now) > COLOURS.index(was) else "better"]
    return {"was": was, "now": now,
            "say": {lang: text % (CIRCLE[was], CIRCLE[now]) for lang, text in how.items()}}
