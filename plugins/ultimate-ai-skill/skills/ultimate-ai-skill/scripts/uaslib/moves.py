"""The moves of repositories that a quick check found (1.1.4).

A full run of 1.1.4: ``meta`` of an old address said that the repository had moved, the agent fetched the new one, as
the plugin itself advises, and the verdict no longer said a word about the move.  So a move is kept here for a day, the
new address with the old one, and ``quarantine.fetch_github`` of the new address names it again.

Kept in the UltimateAISkill home, moves.json, at most MAX of them.  Nothing here may break a check: a file that cannot
be read is empty, one that cannot be written is skipped.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

from .paths import uas_home
from .shown_marks import key

MAX, HOURS = 200, 24
_STAMP = "%Y-%m-%dT%H:%M:%SZ"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _path():
    return uas_home() / "moves.json"


def _load() -> dict:
    """{new address, lower case: {"from": old address, "at": when}}, only what is well formed and fresh."""
    try:
        raw = json.loads(_path().read_bytes().decode("utf-8"))
    except (OSError, ValueError):
        return {}
    out, since = {}, _now() - timedelta(hours=HOURS)
    for new, entry in raw.items() if isinstance(raw, dict) else ():
        try:
            at = datetime.strptime(entry["at"], _STAMP).replace(tzinfo=timezone.utc)
            if at >= since and key(new) == new and key(entry["from"]):
                out[new] = {"from": entry["from"], "at": entry["at"]}
        except (KeyError, TypeError, ValueError):
            continue
    return out


def remember(pairs) -> None:
    """``pairs``: (old address, new address), each "owner/repo"; anything else is left out."""
    stamp, found = _now().strftime(_STAMP), {}
    for old, new in pairs:
        if key(old) and key(new) and key(old) != key(new):
            found[key(new)] = {"from": old, "at": stamp}
    if not found:
        return
    kept = sorted({**_load(), **found}.items(), key=lambda kv: kv[1]["at"])[-MAX:]
    try:
        uas_home().mkdir(parents=True, exist_ok=True)
        part = _path().with_suffix(".part")
        part.write_bytes(json.dumps(dict(kept), ensure_ascii=True, indent=0).encode("utf-8"))
        os.replace(part, _path())
    except OSError:
        pass


def earlier(repo) -> str | None:
    """The old address of ``repo`` ("owner/repo") when a quick check of the last day found it moved, or None."""
    new = key(repo)
    return _load().get(new, {}).get("from") if new else None
