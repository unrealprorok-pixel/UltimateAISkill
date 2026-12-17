"""The category catalog (spec 6.4, ``data/categories.json``) and the category search (spec 3.3).

``categories.json`` is data written by the author: names, hints, search words and the category values
other catalogs use. Nothing in it is run, and ``load_categories`` refuses a malformed file loudly
(``CategoryDataError``) instead of serving half a catalog.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .official import load_official
from .paths import data_dir
from .search import SearchResult, finish, merge, run_search

MATCH_KEYS = ("marketplace_category", "aitmpl", "sickn33", "skills_sh_topic")
MAX_EN_QUERIES = 3  # asked of every catalog
MAX_RU_QUERIES = 2  # asked of GitHub only: the catalogs are English
# GitHub's share of the phrases (each phrase costs 3 searches): without a token 2 English + 1 Russian = 9
# searches (GitHub allows 10 a minute), with a token 3 + 2 = 15 (30 a minute).
GITHUB_PHRASES = {False: (2, 1), True: (3, 2)}
RUN_LIMIT = 50  # each run keeps its best 50; the final list is cut to the user's limit after the merge
_GROUP_ID = re.compile(r"[a-z0-9][a-z0-9-]*\Z")
_SUB_ID = re.compile(r"[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9-]*\Z")


class CategoryDataError(ValueError):
    """``categories.json`` is missing, unreadable or malformed."""


@dataclass
class Subcategory:
    id: str
    name_ru: str
    name_en: str
    queries_en: list[str]
    queries_ru: list[str]
    match: dict[str, list[str]] = field(default_factory=dict)  # MATCH_KEYS -> values the sources use


@dataclass
class Group:
    id: str
    name_ru: str
    name_en: str
    hint_ru: str
    hint_en: str
    subcategories: list[Subcategory]


# ---- loading --------------------------------------------------------------------------------------
def _text(obj, key: str, where: str) -> str:
    value = obj.get(key) if isinstance(obj, dict) else None
    if not isinstance(value, str) or not value.strip():
        raise CategoryDataError("%s: %r must be a non-empty string" % (where, key))
    return value


def _strings(obj, key: str, where: str, *, minimum: int) -> list[str]:
    value = obj.get(key)
    if (not isinstance(value, list) or len(value) < minimum
            or not all(isinstance(v, str) and v.strip() for v in value)):
        raise CategoryDataError("%s: %r must be a list of at least %d non-empty strings" % (where, key, minimum))
    return list(value)


def _subcategory(item, group_id: str, seen: set) -> Subcategory:
    where = "subcategory %r" % (item.get("id") if isinstance(item, dict) else item)
    if not isinstance(item, dict):
        raise CategoryDataError("%s is not an object" % where)
    sid = _text(item, "id", where)
    if not _SUB_ID.match(sid) or sid.split(".")[0] != group_id:
        raise CategoryDataError("%s: the id must be '%s.<name>' in [a-z0-9-]" % (where, group_id))
    if sid in seen:
        raise CategoryDataError("%s: duplicate id" % where)
    seen.add(sid)
    match = item.get("match")
    if not isinstance(match, dict) or set(match) != set(MATCH_KEYS):
        raise CategoryDataError("%s: match needs exactly the keys %s" % (where, ", ".join(MATCH_KEYS)))
    return Subcategory(
        id=sid, name_ru=_text(item, "name_ru", where), name_en=_text(item, "name_en", where),
        queries_en=_strings(item, "queries_en", where, minimum=2),
        queries_ru=_strings(item, "queries_ru", where, minimum=1),
        match={k: _strings(match, k, where + " match", minimum=0) for k in MATCH_KEYS})


def load_categories(path: Path | None = None) -> list[Group]:
    """The groups of ``data/categories.json`` in file order. Any defect raises ``CategoryDataError``."""
    try:
        doc = json.loads((path or data_dir() / "categories.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as e:
        raise CategoryDataError("categories.json cannot be read: %s" % type(e).__name__) from e
    items = doc.get("groups") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not items:
        raise CategoryDataError("categories.json needs a non-empty 'groups' list")
    groups, ids, sub_ids = [], set(), set()
    for item in items:
        where = "group %r" % (item.get("id") if isinstance(item, dict) else item)
        if not isinstance(item, dict):
            raise CategoryDataError("%s is not an object" % where)
        gid = _text(item, "id", where)
        if not _GROUP_ID.match(gid) or gid in ids:
            raise CategoryDataError("%s: the id must be unique, in [a-z0-9-]" % where)
        ids.add(gid)
        subs = item.get("subcategories")
        if not isinstance(subs, list) or not subs:
            raise CategoryDataError("%s: needs a non-empty 'subcategories' list" % where)
        groups.append(Group(
            id=gid, name_ru=_text(item, "name_ru", where), name_en=_text(item, "name_en", where),
            hint_ru=_text(item, "hint_ru", where), hint_en=_text(item, "hint_en", where),
            subcategories=[_subcategory(s, gid, sub_ids) for s in subs]))
    return groups


# ---- lookup ---------------------------------------------------------------------------------------
def _norm(value) -> str:
    """Case-insensitive, ё read as е, spaces collapsed; '' for anything that is not text."""
    if not isinstance(value, str):
        return ""
    return " ".join(value.casefold().replace("ё", "е").split())


def find_group(groups: list[Group], key: str) -> Group | None:
    """A group by its number ("9"), id or name (Russian or English)."""
    k = _norm(key)
    if not k:
        return None
    if k.isascii() and k.isdigit():
        n = int(k) if len(k) <= 6 else 0  # a huge number is just unknown (int() of 5000 digits raises)
        return groups[n - 1] if 1 <= n <= len(groups) else None
    for g in groups:
        if k in (_norm(g.id), _norm(g.name_ru), _norm(g.name_en)):
            return g
    return None


def find_subcategory(groups: list[Group], key: str) -> Subcategory | None:
    """A subcategory by its id or name (Russian or English). A number or a group id is not accepted."""
    k = _norm(key)
    if not k:
        return None
    for g in groups:
        for s in g.subcategories:
            if k in (_norm(s.id), _norm(s.name_ru), _norm(s.name_en)):
                return s
    return None


# ---- category search ------------------------------------------------------------------------------
def _union(first: list, second: list) -> list:
    return first + [x for x in second if x not in first]


def _add_warnings(into: list[dict], more: list[dict]) -> None:
    """The same warning from two runs is reported once (the GitHub limit by code, others by source)."""
    for w in more:
        key = (w.get("code"), None if w.get("code") == "github_rate_limited" else (w.get("source"), w.get("repo")))
        if not any((x.get("code"), None if x.get("code") == "github_rate_limited"
                    else (x.get("source"), x.get("repo"))) == key for x in into):
            into.append(w)


class _CategoryOnly:
    """A marketplace provider that hands over only the candidates whose own category is one of
    ``wanted`` (casefolded). Filtering inside ``search`` happens before ``run_search`` cuts the list to
    its best 50, so a rarely starred exact match is not pushed out by popular word hits."""

    def __init__(self, provider, wanted: set):
        self._provider, self._wanted = provider, wanted
        self.id = getattr(provider, "id", "")
        self.hosts = getattr(provider, "hosts", ())

    @property
    def warnings(self):
        return getattr(self._provider, "warnings", None)

    def search(self, query: str, limit: int):
        got = self._provider.search(query, limit)
        return [c for c in (got if isinstance(got, list) else [])
                if any(isinstance(x, str) and x.casefold() in self._wanted for x in (c.categories or []))]


class _FirstPhrases:
    """A provider that answers only the first ``n`` different phrases (later ones get no answer): GitHub's
    share of the English pass, so that a Russian phrase still fits in its search limit."""

    def __init__(self, provider, n: int):
        self._provider, self._n, self._asked = provider, n, []
        self.id = getattr(provider, "id", "")
        self.hosts = getattr(provider, "hosts", ())

    @property
    def warnings(self):
        return getattr(self._provider, "warnings", None)

    def search(self, query: str, limit: int):
        if query not in self._asked:
            if len(self._asked) >= self._n:
                return []
            self._asked.append(query)
        return self._provider.search(query, limit)


def category_search(sub: Subcategory, providers: list, *, github_providers=(), marketplace_providers=(),
                    extra_providers=(), limit: int = 10, quick_check: int = 10, quick_check_fn=None,
                    hide_red: bool = True, official_list=None, curated=None,
                    now: datetime | None = None, floor: bool = True,
                    quick_check_budget: int | None = None, for_apps=None,
                    quick_check_workers: int = 1) -> SearchResult:
    """The candidates of one subcategory (R11).

    1. ``queries_en`` (up to 3) over ``providers`` (every catalog and marketplace; ``extra_providers``
       when they found little); a provider that is also in ``github_providers`` gets only the first 2
       of them without a token (3 with one: ``has_token``);
    2. ``queries_ru`` (1 without a token, 2 with one) over ``github_providers`` only, skipped once GitHub
       said it has no more requests (the limit is shared, asking again only wastes them);
    3. ``match["marketplace_category"]`` as queries over ``marketplace_providers``, keeping only
       candidates whose own category equals one of the values (case-insensitive; filtered before the cut).

    The three lists are merged (one entry per repository and subpath), then ranked, quick-checked
    (``quick_check_fn``, the top ``quick_check``, ``quick_check_workers`` at once) and, with ``hide_red``,
    stripped of red ones. A source
    that fails is listed in ``missing_sources`` and ``warnings``; the search always returns what it has."""
    now = now or datetime.now(timezone.utc)
    if official_list is None:
        try:
            official_list = load_official()
        except Exception:  # without the list nothing is official: the safe side
            official_list = None
    # the popularity floor (R49) and the apps it must fit are applied once, to the merge of the runs
    common = dict(limit=RUN_LIMIT, official_list=official_list, curated=curated, now=now, floor=False)
    missing: list[str] = []
    warnings: list[dict] = []
    found = []

    def run(queries, provs, **kw):
        try:
            res = run_search(queries, list(provs), **common, **kw)
        except Exception as e:  # run_search does not raise by design; a bug here must not end the search
            warnings.append({"code": "source_failed", "message": "A category pass failed: %s" % type(e).__name__})
            return None
        missing.extend(m for m in res.missing_sources if m not in missing)
        _add_warnings(warnings, res.warnings)
        return res

    github = list(github_providers)
    token = any(getattr(p, "has_token", False) is True for p in github)
    n_en, n_ru = GITHUB_PHRASES[token]
    ids = {id(p) for p in github}
    english = [_FirstPhrases(p, n_en) if id(p) in ids else p for p in providers]
    main = run(sub.queries_en[:MAX_EN_QUERIES], english, extra_providers=extra_providers)
    found += main.candidates if main else []
    limited = any(w.get("code") == "github_rate_limited" for w in warnings)
    if github and sub.queries_ru and not limited:
        ru = run(sub.queries_ru[:min(n_ru, MAX_RU_QUERIES)], github)
        found += ru.candidates if ru else []
    values = [v for v in sub.match.get("marketplace_category", []) if isinstance(v, str)]
    wanted = {v.casefold() for v in values}
    if marketplace_providers and values:
        mk = run(values, [_CategoryOnly(p, wanted) for p in marketplace_providers])
        found += mk.candidates if mk else []
    return finish(merge(found), now=now, limit=limit, quick_check=quick_check, quick_check_fn=quick_check_fn,
                  hide_red=hide_red, missing=missing, warnings=warnings, floor=floor,
                  quick_check_budget=quick_check_budget, for_apps=for_apps, quick_check_workers=quick_check_workers)
