"""The answer of ``search`` as the agent reads it: what says something, short enough to come in one piece.

Claude Code puts an answer of more than 30,000 characters into a file and shows only its start; the agent then
writes programs to read the rest, and each of them asks the user for permission (the self-test of 0.3.0).  So the
texts are shortened, in steps, until the whole answer fits; a candidate of the list is never dropped for that
(only fewer of the hidden ones are named: they are counted, and a search with other words finds them).
"""
from __future__ import annotations

from .. import apps, jsonout
from ..models import Candidate, to_jsonable
from . import RELEVANCE, TIERS, SearchResult

MAX_CHARS = 28000
PAGE = 5  # the first page: its descriptions are the last ones to be shortened
# each step: the longest description of the rest of the list, of the hidden ones, and of the candidate's own
# description and readme (a quick-checked one), and how many hidden ones are named in each list
STEPS = ((300, 160, 1024, 1500, 20), (300, 120, 700, 500, 20), (200, 100, 600, 400, 15), (140, 80, 500, 300, 10),
         (100, 80, 400, 200, 8), (80, 60, 300, 100, 5), (60, 40, 200, 0, 3))


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…" if limit else ""


def _matched(matched) -> dict:
    """The phrases under the best field each one matched: {"name": ["excel"], "keywords": ["csv"]}."""
    best: dict[str, str] = {}
    for m in matched if isinstance(matched, list) else []:
        query, fld = m.get("query"), m.get("field")
        if not isinstance(query, str) or fld not in TIERS:
            continue
        rank = (TIERS[fld], -RELEVANCE[fld])
        if query not in best or rank < (TIERS[best[query]], -RELEVANCE[best[query]]):
            best[query] = fld
    out: dict[str, list] = {}
    for query, fld in best.items():
        out.setdefault(fld, []).append(query)
    return out


def _check(check: dict) -> dict:
    """The quick check with what a list shows: the mark, the reason, the kinds of danger, the short sentence and
    the warning. The detailed ``why`` and ``plain.letter`` come with the verdict (``scan``) and with ``meta``."""
    out = dict(check, reason=_cut(check.get("reason") or "", 120))
    said = out.get("explanation")
    if isinstance(said, dict) and isinstance(said.get("plain"), dict):
        out["explanation"] = {"categories": said.get("categories"), "warning": said.get("warning"),
                              "plain": {"short": said["plain"].get("short")}}
    return out


def _row(c: Candidate, description: int, own: "tuple[int, int] | None") -> dict:
    """One candidate, empty fields left out.  ``own`` None: a hidden one, without how it was found."""
    raw = to_jsonable(c)
    about = {}
    if own is not None and isinstance(raw["about"], dict):
        about = {k: _cut(raw["about"].get(k) or "", n) for k, n in zip(("description", "readme"), own)}
        about = {k: v for k, v in about.items() if v}
    text = raw["description"]
    said = (raw["about"] or {}).get("description") or "" if about else ""
    if text and said and said.startswith(text.rstrip("…").rstrip()):  # the same text, said once
        text = ""
    out = {"name": raw["name"], "kind": raw["kind"], "repo": raw["repo"], "subpath": raw["subpath"],
           "url": raw["url"], "official": raw["official"], "description": _cut(text, description),
           "installs": raw["installs"], "stars": raw["stars"], "updated_at": (raw["updated_at"] or "")[:10],
           "flags": {k: v for k, v in raw["flags"].items() if v not in (None, "", False, [], {})}}
    if own is not None:
        out["sources"] = raw["sources"]
        out["matched"] = _matched(raw["matched"])
    out["quick_check"] = _check(raw["quick_check"]) if raw["quick_check"] else None
    out["about"] = about
    out = {k: v for k, v in out.items() if v is not False and v not in (None, "", [], {})}
    if raw["formats"] and set(raw["fits"]) != set(apps.IDS):  # named only when some app is left out
        out["fits"] = raw["fits"]
    return out


def answer(result: SearchResult, for_apps) -> dict:
    """The fields ``search`` prints, the longest texts that keep the whole within ``MAX_CHARS``."""
    out: dict = {}
    for rest, hidden, own_description, own_readme, named in STEPS:
        own = (own_description, own_readme)
        out = {"candidates": [_row(c, 300 if i < PAGE else rest, own) for i, c in enumerate(result.candidates)],
               "missing_sources": result.missing_sources, "warnings": result.warnings,
               "hidden_red": result.hidden_red, "hidden_unproven": result.hidden_unproven,
               "unproven": [_row(c, hidden, None) for c in result.unproven[:named]], "for_apps": for_apps,
               "hidden_other_app": result.hidden_other_app,
               "other_app": [_row(c, hidden, None) for c in result.other_app[:named]]}
        if len(jsonout.dumps(dict(out, ok=True))) <= MAX_CHARS:
            break
    return out
