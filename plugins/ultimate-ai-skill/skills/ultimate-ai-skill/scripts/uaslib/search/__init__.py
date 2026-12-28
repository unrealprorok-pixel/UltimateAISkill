"""Search: merge the answers of the sources, rank them, optionally run the quick check.

Provider output is data from strangers (spec 6.5): every candidate goes through
``sanitize_candidate`` first, ``official`` is decided only from our own list, and the quick check
never raises out of ``run_search``.
"""
from __future__ import annotations

import math
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone

from .. import about, apps, popularity
from ..explain import MAX_CATEGORIES, MAX_WHY, MAX_WHY_ALL, WARNINGS, catalog_ratings_line, clean_categories, plain, warning
from ..http import HttpError, LimitReserved, RateLimited
from ..models import Candidate, RepoRef
from ..official import OFFICIAL_REASON, is_official_repo, load_official
from . import card, matching
from .registry import (  # noqa: F401  (re-exported: the framework's public names)
    MAX_MATCHED, NAME_LIMIT, Provider, SourceSpec, build_providers, clean_text, count_or_none, load_sources,
    parse_time, register, sanitize_candidate, valid_repo,
)

RATE_LIMIT_HINT = ("GitHub API rate limit reached. Sign in to GitHub (sign-in, after the user's yes) or set "
                   "GITHUB_TOKEN (or GH_TOKEN), then try again")
RESERVE_HINT = ("Only the last requests of GitHub's hourly limit are left; they are kept for checking the one the "
                "user chooses. Sign in to GitHub (sign-in, after the user's yes) or set GITHUB_TOKEN (or GH_TOKEN) to "
                "check more")
MIN_MAIN = 5  # fewer merged candidates than this from the main sources: the extra sources are asked
MAX_QUERIES = 6  # R32: phrases by meaning; the GitHub provider itself keeps to its search limit
MAX_QUERY_LEN = 200
MAX_PER_PROVIDER = 200
RECENT_DAYS, STALE_DAYS = 180, 365
PARTIAL_CODES = ("github_rate_limited", "source_partial", "source_budget_exhausted", "github_queries_capped")
MARKS = ("official", "green", "yellow", "orange", "red")
UNCHECKED = "unchecked"  # the mark of a candidate that GitHub's limit left without a check: never from a check
MAX_OTHER_APP = 10  # candidates for other apps that are listed in ``other_app`` (all of them are counted)
MAX_GONE_NAMED = 10
MAX_UNPROVEN = 20  # R50: hidden candidates that are listed in ``unproven`` (all of them are counted)
MAX_MCP_SERVERS = 5  # 0.4.0: MCP servers listed apart (checked; 1.0: the agent installs one the author's way)
# Whose description wins when sources disagree: skill-level catalogs before repository-level text.
DESCRIPTION_ORDER = ("aitmpl", "skillselion", "claudeskills_info", "skillsmp", "claude_plugins_dev",
                     "claudepluginhub", "skillsllm", "hol", "skills_sh", "skills_sh_sitemap", "github")
# R32: how much one phrase's best matched field adds to the score (at most RELEVANCE_CAP for all phrases)
RELEVANCE = {"name": 1.0, "keywords": 0.6, "repo": 0.5, "description": 0.4, "readme": 0.2, "source": 0.2}
RELEVANCE_CAP = 2.0
# R36: meaning before popularity. The tier of the best matched field of any phrase; a lower tier always ranks first.
TIERS = {"name": 1, "description": 1, "keywords": 2, "repo": 2, "readme": 3, "source": 3}
LAST_TIER = 3  # also for a candidate with no usable matched information
PAGE = 5  # the agent shows the list in fives
MAX_PER_REPO = 3  # candidates of one repository that rank before the others of their tier
# A candidate under this share of the strongest match of the list follows the strong ones of its tier, and only a
# strong one is put first for being official (DeepSeek Harness test of 0.3.4: code-review-graph matched three
# phrases by its name and was 14th, under official skills of google/skills that matched one)
STRONG_SHARE = 0.5
# how strongly a phrase counts when the candidate's own text does not show it (the source found it elsewhere): in
# the description that means past the part the list keeps, a mention, counted as a synonym there (0.2)
_FIELD_STRENGTH = {"name": 1.0, "keywords": 2 / 3, "repo": 0.5, "description": 0.2, "readme": 0.1, "source": 0.1}
OWN_CATALOGS = {"kilo": "mkt_kilo"}  # the source that an app's own team keeps
# Sources that name a skill by its skills.sh slug (subpath "xlsx") where others give its folder ("skills/xlsx").
BARE_SLUG_SOURCES = ("skills_sh_sitemap", "skills_sh")


def per_source(limit: int) -> int:
    """How many results each source is asked for when the final list has ``limit`` entries."""
    return max(10, min(50, limit * 2))


@dataclass
class SearchResult:
    candidates: list[Candidate]
    missing_sources: list[str] = field(default_factory=list)
    warnings: list[dict] = field(default_factory=list)
    hidden_red: int = 0
    # R49/R50: candidates below the popularity floor, counted, and the first MAX_UNPROVEN of them, ranked
    hidden_unproven: int = 0
    unproven: list[Candidate] = field(default_factory=list)
    # proven candidates that do not fit the apps the search is for: counted, and the first MAX_OTHER_APP, ranked
    hidden_other_app: int = 0
    other_app: list[Candidate] = field(default_factory=list)
    # 0.4.0: the quick check took them for MCP servers (programs that give the agent new tools): listed apart
    mcp_servers: list[Candidate] = field(default_factory=list)
    # 1.0: the red ones counted in ``hidden_red``, ranked: "risky" shows them from the same answer (a second search
    # with --show-red cut them to its limit: the owner's test of 0.3.3)
    risky: list[Candidate] = field(default_factory=list)


# ---- merge ----------------------------------------------------------------------------------------
def _key(c: Candidate) -> tuple[str, str]:
    return (c.repo.lower(), c.subpath.lower()) if c.repo else ("", c.name.lower())


def _description_rank(c: Candidate) -> int:
    unknown = len(DESCRIPTION_ORDER) - 1.5  # between the last catalog and GitHub's repository text
    ranks = [DESCRIPTION_ORDER.index(s) if s in DESCRIPTION_ORDER else unknown for s in c.sources]
    return min(ranks) if ranks else len(DESCRIPTION_ORDER)


def _union(a: list, b: list) -> list:
    return a + [x for x in b if x not in a]


def _best_first(matched: list) -> list:
    """``matched`` capped to ``MAX_MATCHED`` with the best fields kept: a stable sort by tier first, so the
    cap can never cost a candidate the name or description entry that decides its tier (R36). A list that
    fits is left in arrival order. Nothing reads the order of the entries, so tier-first above the cap and
    arrival order within it are both fine."""
    if len(matched) <= MAX_MATCHED:
        return matched
    def key(m):
        return TIERS.get(m.get("field"), LAST_TIER) if isinstance(m, dict) else LAST_TIER
    return sorted(matched, key=key)[:MAX_MATCHED]


def _merge_flags(a: dict, b: dict) -> dict:
    out = {k: (list(v) if isinstance(v, list) else v) for k, v in a.items()}
    for key, value in b.items():
        if key not in out or out[key] in ("", None, [], False) and value not in ("", None, []):
            out[key] = list(value) if isinstance(value, list) else value
        elif isinstance(out[key], list) and isinstance(value, list):
            out[key] = _union(out[key], value)
        elif isinstance(out[key], bool) and isinstance(value, bool):
            out[key] = out[key] or value
    return out


def _max_count(values):
    values = [v for v in values if v is not None]
    return max(values) if values else None


def _latest(values):
    stamps = [(parse_time(v), v) for v in values if isinstance(v, str)]
    stamps = [s for s in stamps if s[0] is not None]
    return max(stamps, key=lambda s: s[0])[1] if stamps else None


def _attach_slugs(groups: dict) -> None:
    """A skills.sh slug (``repo``, ``xlsx``) joins the one group of the same repository whose folder ends in
    that name (``repo``, ``skills/xlsx``): the same skill, named two ways. With no such folder, or with
    several (which one is meant is unknown), it stays a candidate of its own."""
    folders: dict[tuple[str, str], list] = {}
    for repo, sub in groups:
        if repo and "/" in sub:
            folders.setdefault((repo, sub.rsplit("/", 1)[1]), []).append((repo, sub))
    for key in list(groups):
        repo, sub = key
        if not repo or not sub or "/" in sub:
            continue
        if not any(s in BARE_SLUG_SOURCES for m in groups[key] for s in m.sources):
            continue
        targets = folders.get(key, [])
        if len(targets) == 1:
            groups[targets[0]].extend(groups.pop(key))


def merge(cands: list[Candidate]) -> list[Candidate]:
    """One candidate per ``(repo, subpath)`` (case-insensitive; the name when there is no repo), in
    order of first appearance; a skills.sh slug joins its folder (``_attach_slugs``). Sources, categories
    and flag lists are united; installs and stars are the largest seen; the description comes from the
    first source in ``DESCRIPTION_ORDER`` that has one; the address is the skills.sh page when a skills.sh
    catalog listed it (so ``flags.skills_sh_listed`` always comes with its page)."""
    groups: dict[tuple[str, str], list[Candidate]] = {}
    for c in cands:
        groups.setdefault(_key(c), []).append(c)
    _attach_slugs(groups)
    out = []
    for members in groups.values():
        first = members[0]
        merged = replace(first, sources=list(first.sources), categories=list(first.categories),
                         flags=_merge_flags({}, first.flags), matched=list(first.matched or []))
        for m in members[1:]:
            merged.sources = _union(merged.sources, m.sources)
            merged.matched = _union(merged.matched, list(m.matched or []))
            merged.categories = _union(merged.categories, m.categories)
            merged.flags = _merge_flags(merged.flags, m.flags)
            merged.official = merged.official or m.official
            merged.name = merged.name or m.name
            merged.url = merged.url or m.url
            merged.quick_check = merged.quick_check or m.quick_check
        merged.matched = _best_first(merged.matched)
        merged.formats = []
        for m in members:  # a skill to one source and a plugin to another: both
            merged.formats = _union(merged.formats, apps.formats_of(m.kind, m.formats))
        merged.installs = _max_count(m.installs for m in members)
        merged.stars = _max_count(m.stars for m in members)
        merged.updated_at = _latest(m.updated_at for m in members)
        ordered = sorted(enumerate(members), key=lambda p: (_description_rank(p[1]), p[0]))
        merged.description = next((m.description for _i, m in ordered if m.description), "")
        page = next((m.url for m in members if m.url and any(s in BARE_SLUG_SOURCES for s in m.sources)), "")
        merged.url = page or merged.url
        out.append(merged)
    return out


# ---- score and rank -------------------------------------------------------------------------------
def relevance(c: Candidate) -> float:
    """R32: for each phrase, the weight of its best matched field (name 1.0, keywords 0.6, repository 0.5,
    description 0.4, found by the source elsewhere 0.2), summed and capped at ``RELEVANCE_CAP``."""
    best: dict[str, float] = {}
    for m in c.matched if isinstance(c.matched, list) else []:
        if isinstance(m, dict) and isinstance(m.get("query"), str) and m.get("field") in RELEVANCE:
            best[m["query"]] = max(best.get(m["query"], 0.0), RELEVANCE[m["field"]])
    return min(RELEVANCE_CAP, sum(best.values()))


def tier(c: Candidate) -> int:
    """R36: 1 when some phrase matched in the name or description, 2 when only in keywords (tags, topics,
    categories) or the repository name, 3 when only in the README or elsewhere in the source's own text, or
    when nothing is known. Popularity never moves a candidate across tiers."""
    best = LAST_TIER
    for m in c.matched if isinstance(c.matched, list) else []:
        if isinstance(m, dict) and isinstance(m.get("query"), str) and m.get("field") in TIERS:
            best = min(best, TIERS[m["field"]])
    return best


def score(c: Candidate, now: datetime) -> float:
    """Starting weights (spec 6.3 leaves them to the implementation): 1.0*log10(1+installs) +
    0.8*log10(1+stars) + 0.5 for a commit in the last 180 days + 0.5 per curated list (at most 2) +
    0.5 for a community marketplace - 1.0 for no commit in over 365 days - 2.0 for an archived
    repository, plus ``relevance`` (R32: how well the phrases matched). A missing field counts as 0; a
    missing or future date gives neither bonus nor penalty."""
    total = math.log10(1 + (count_or_none(c.installs) or 0)) + 0.8 * math.log10(1 + (count_or_none(c.stars) or 0))
    flags = c.flags if isinstance(c.flags, dict) else {}
    when = parse_time(c.updated_at)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    if when is not None and when <= now + timedelta(days=1):
        age = (now - when).days
        if age < RECENT_DAYS:
            total += 0.5
        elif age > STALE_DAYS:
            total -= 1.0
    curated = flags.get("curated")
    total += 0.5 * min(2, len(curated) if isinstance(curated, list) else 0)
    if flags.get("community_marketplace"):
        total += 0.5
    if flags.get("archived"):
        total -= 2.0
    return total + relevance(c)


def _own_catalog(c: Candidate, for_apps) -> bool:
    """A name match in the catalog that the app's own team keeps (it knows neither stars nor installs, so the
    score alone put it at the end of the list)."""
    return (any(OWN_CATALOGS.get(a) in c.sources for a in for_apps or ())
            and any(isinstance(m, dict) and m.get("field") == "name" for m in c.matched or []))


def meaning(c: Candidate, prepared=None) -> float:
    """How strongly the candidate matches the phrases that found it: for each phrase of ``matched`` its strength
    in the candidate's own name, keywords and description (``matching.strength``, 0 to 1), else by the field the
    source named (``_FIELD_STRENGTH``); summed. ``prepared``: a cache of prepared phrases."""
    prepared = {} if prepared is None else prepared
    best: dict[str, float] = {}
    for m in c.matched if isinstance(c.matched, list) else []:
        if isinstance(m, dict) and isinstance(m.get("query"), str) and m.get("field") in _FIELD_STRENGTH:
            best[m["query"]] = max(best.get(m["query"], 0.0), _FIELD_STRENGTH[m["field"]])
    name = [c.name, c.subpath.rsplit("/", 1)[-1]] if c.subpath else [c.name]
    total = 0.0
    for q, fallback in best.items():
        if q not in prepared:
            prepared[q] = matching.prepare(q)
        own = matching.strength(prepared[q], {"name": name, "keywords": c.categories, "description": c.description})
        total += own or fallback  # the text the list holds decides; the source's word only where it says nothing
    return total


def rank(cands: list[Candidate], now: datetime, for_apps=None) -> list[Candidate]:
    """By relevance tier first (R36: meaning before popularity, and before "official"); inside a tier the strong
    matches first (at least ``STRONG_SHARE`` of the strongest ``meaning`` of the list), among them official ones
    first (R36b), then name matches of the own catalog of an app in ``for_apps``, then by descending score; ties by
    repository, subpath and name.  Inside a tier only the first ``MAX_PER_REPO`` of one repository keep their places,
    its others follow the rest of the tier: a large collection (one official repository gave 29 of 30 places for
    "sql") never fills the pages alone."""
    prepared: dict = {}
    strength = {id(c): meaning(c, prepared) for c in cands}
    top = max(strength.values(), default=0.0)

    def weak(c) -> bool:
        return top > 0 and strength[id(c)] < STRONG_SHARE * top

    scored = [(c, score(c, now)) for c in cands]
    scored.sort(key=lambda p: (tier(p[0]), weak(p[0]), weak(p[0]) or not p[0].official,
                               not _own_catalog(p[0], for_apps), -p[1],
                               p[0].repo.lower(), p[0].subpath.lower(), p[0].name.lower()))
    seen: dict[tuple, int] = {}
    placed = []
    for c, _s in scored:
        group = (tier(c), weak(c), c.repo.lower())
        seen[group] = seen.get(group, 0) + 1
        placed.append((group[:2], bool(c.repo) and seen[group] > MAX_PER_REPO, c))
    placed.sort(key=lambda p: p[:2])  # stable: the order above is kept on both sides
    return _known_first([c for _t, _over, c in placed])


def _known_first(ranked) -> list:
    """1.4.2 (full run of 1.4.1, 11.4): of several skills with one name the official one takes the best place of theirs, then
    the most used: a copy in a collection whose repository's name matched too stood above the skill that everybody means.
    Only they change places, and only inside a tier. A name of one word (sql, pdf) says nothing of whose skill it is."""
    def known(c) -> float:
        return max(math.log10(1 + (count_or_none(c.installs) or 0)), 0.8 * math.log10(1 + (count_or_none(c.stars) or 0)))
    places: dict = {}
    for i, c in enumerate(ranked):
        if len(matching.tokens(c.name)) > 1:
            places.setdefault((tier(c), c.kind, c.name.lower()), []).append(i)
    out = list(ranked)
    for at in places.values():
        for i, c in zip(at, sorted((ranked[i] for i in at), key=lambda c: (not c.official, -known(c)))):
            out[i] = c
    return out


def _cyrillic(text) -> bool:
    return isinstance(text, str) and any("\u0400" <= ch <= "\u04ff" for ch in text)


_NOT_RUSSIAN = frozenset("іїєґўђћљњџјќѓѕ")  # letters of Ukrainian, Belarusian, Serbian and Macedonian


def _in_the_users_language(ranked: list) -> list:
    """1.5.0 (live check of SkillsMP): a phrase in Russian is there for a Russian subject, and a skill whose own text says
    it in Russian was found by that one phrase, so it stood dozens of places below popular English ones. Of each
    ``PAGE`` places the third and the last go to the best of these, unless the page has as many already."""
    def own(c) -> bool:
        text = "%s %s" % (c.name, c.description)
        asked = [m["query"] for m in c.matched or [] if isinstance(m, dict) and m.get("field") in ("name", "description")
                 and _cyrillic(m.get("query"))]
        # 1.5.2: contracts under Ukrainian law stood above those under Russian law
        return bool(asked) and _cyrillic(text) and (not _NOT_RUSSIAN & set(text.lower()) or bool(_NOT_RUSSIAN & set("".join(asked).lower())))
    waiting = [c for c in ranked if own(c)]
    if not waiting:
        return ranked
    out, left, here = [], list(ranked), 0
    while left:
        at = len(out) % PAGE
        here = 0 if at == 0 else here
        due = {PAGE // 2: 1, PAGE - 1: 2}.get(at, 0)
        c = waiting[0] if waiting and here < due else left[0]
        out.append(c)
        left = [x for x in left if x is not c]
        if waiting and any(x is c for x in waiting):
            waiting = [x for x in waiting if x is not c]
            here += 1
    return out


# ---- run_search -----------------------------------------------------------------------------------
def _warning(code: str, message: str, **extra) -> dict:
    out = {"code": code, "message": message}
    out.update(extra)
    return out


def _describe(e: Exception) -> str:
    """The error's type and HTTP status; a request that got no answer also says why (a certificate check, a
    name lookup, a timeout). Only Http's own text is quoted, never a stranger's: other errors give their type."""
    status = getattr(e, "status", None)
    if isinstance(status, int):
        return type(e).__name__ + " (HTTP %d)" % status
    if not isinstance(e, HttpError):
        return type(e).__name__
    reason = str(e).replace("<urlopen error", " ").replace("<", " ").replace(">", " ")
    reason = clean_text(reason, MAX_REASON)
    return type(e).__name__ + (": " + reason if reason else "")


MAX_REASON = 160
MAX_SHORT = 320  # the one line of "why" in a list, when it is more than the fixed phrase of its first kind
NO_SOURCE_CAUSES = ("blocked", "tls", "network", "other")
# a socket the system refuses to open at all (Windows, then macOS and Linux): a sandbox without network, not a network
# that is down. The number comes first: Windows tells the rest in its own language
_BLOCKED = ("winerror 10013", "operation not permitted", "permission denied")


def failure_cause(warnings) -> str:
    """Why no source answered, from the ``source_failed`` warnings: ``blocked`` (a sandbox lets nothing reach the
    network), ``tls`` (this Python could not check the sites' certificates), ``network`` (no answer at all: no
    network, a sandbox without network, a proxy)
    or ``other`` (the sources answered with errors)."""
    texts = [w.get("message", "").lower() for w in warnings if isinstance(w, dict) and w.get("code") == "source_failed"
             and isinstance(w.get("message"), str)]
    if any("request failed" in t and any(sign in t for sign in _BLOCKED) for t in texts):
        return "blocked"
    if any("certificate" in t or "ssl:" in t for t in texts):
        return "tls"
    if any("request failed" in t for t in texts):
        return "network"
    return "other"


def _distinct_queries(queries) -> list[str]:
    out, seen = [], set()
    for q in queries if isinstance(queries, (list, tuple)) else []:
        text = " ".join(q.split())[:MAX_QUERY_LEN] if isinstance(q, str) else ""
        if text and text.lower() not in seen:
            seen.add(text.lower())
            out.append(text)
    return out


def _queries(queries) -> list[str]:
    """The phrases searched: blanks dropped, case-insensitive duplicates dropped, the first ``MAX_QUERIES``."""
    return _distinct_queries(queries)[:MAX_QUERIES]


def _partial(provider, pid, warnings) -> None:
    """Warnings a provider left after a partly failed search (its optional ``warnings`` attribute).
    A missing, malformed or raising attribute never costs the provider its results; the same
    ``(code, source)`` is reported once."""
    try:
        raw = getattr(provider, "warnings", None)
        items = list(raw[:5]) if isinstance(raw, list) else []
    except Exception:
        return
    for w in items:
        try:
            if not isinstance(w, dict) or w.get("code") not in PARTIAL_CODES:
                continue
            code = w["code"]
            if any(x["code"] == code and (code == "github_rate_limited" or x.get("source") == pid)
                   for x in warnings):
                continue
            message = RATE_LIMIT_HINT if code == "github_rate_limited" else clean_text(w.get("message"), 200)
            warnings.append(_warning(code, message, source=pid))
        except Exception:
            continue


def _matched(q: str, prepared, c: Candidate) -> list[dict]:
    """``matched`` for a candidate found by phrase ``q``: the fields its provider named (the phrase is
    always ours, never the provider's text), else the fields where the phrase matches here, else
    ``source`` (the source's own search found it in text we do not see)."""
    fields = [m["field"] for m in c.matched]
    if not fields:
        name = [c.name, c.subpath.rsplit("/", 1)[-1]] if c.subpath else [c.name]
        _points, fields = matching.match(prepared, {"name": name, "keywords": c.categories,
                                                    "description": c.description})
    query = clean_text(q, NAME_LIMIT)
    return [{"query": query, "field": f} for f in dict.fromkeys(fields or ["source"])][:MAX_MATCHED]


def _collect(queries, providers, limit, missing, warnings) -> list[Candidate]:
    """Every provider answers every query, or those that its ``phrases`` picks (a source with few requests a
    day); a failure ends that provider and lists it as missing."""
    found: list[Candidate] = []
    prepared = {q: matching.prepare(q) for q in queries}
    for provider in providers:
        pid = clean_text(getattr(provider, "id", ""), 40) or "unknown"
        hosts = tuple(h for h in (getattr(provider, "hosts", ()) or ()) if isinstance(h, str))
        pick = getattr(provider, "phrases", None)
        try:
            for q in pick(queries) if callable(pick) else queries:
                got = provider.search(q, per_source(limit))
                _partial(provider, pid, warnings)
                for c in (got if isinstance(got, list) else [])[:MAX_PER_PROVIDER]:
                    clean = sanitize_candidate(c, hosts)
                    if clean is not None:
                        found.append(replace(clean, sources=[pid], matched=_matched(q, prepared[q], clean)))
        except RateLimited:
            missing.append(pid)
            if not any(w["code"] == "github_rate_limited" for w in warnings):
                warnings.append(_warning("github_rate_limited", RATE_LIMIT_HINT, source=pid))
        except Exception as e:  # a provider is a stranger's API: its failure never ends the search
            missing.append(pid)
            warnings.append(_warning("source_failed", "%s did not answer: %s" % (pid, _describe(e)), source=pid))
    return found


def _mark_official(cands: list[Candidate], official_list) -> None:
    for c in cands:
        owner, repo = c.repo.split("/") if valid_repo(c.repo) else ("", "")
        try:
            c.official = bool(official_list is not None and owner
                              and is_official_repo(RepoRef(owner, repo), official_list))
        except Exception:
            c.official = False


def _apply_curated(cands: list[Candidate], curated) -> None:
    """``flags["curated"]`` from our own map only. Whatever a provider put under that key is dropped; a
    malformed map or entry (not a dict of lists of strings) counts as no lists."""
    table = curated if isinstance(curated, dict) else {}
    for c in cands:
        c.flags.pop("curated", None)
        ids = table.get(c.repo.lower())
        ids = [i for i in ids if isinstance(i, str) and i] if isinstance(ids, (list, tuple)) else []
        if ids:
            c.flags["curated"] = list(dict.fromkeys(ids))


def _check_result(result) -> dict | None:
    if not isinstance(result, dict) or result.get("mark") not in MARKS or not isinstance(result.get("reason"), str):
        return None
    out = {"mark": result["mark"], "reason": clean_text(result["reason"], 300)}
    if out["mark"] == "official" and result.get("official_catalog") in ("Anthropic", "OpenAI"):  # 1.1.1: whose
        out["official_catalog"] = result["official_catalog"]
    if out["mark"] in WARNINGS:  # yellow, orange and red (R39): the reasons of the quick check, our fixed warning
        given = result.get("explanation")
        why = given.get("why") if isinstance(given, dict) and isinstance(given.get("why"), list) else []
        ru = given.get("why_ru") if isinstance(given, dict) and isinstance(given.get("why_ru"), list) else []
        pairs = {}  # self-test of 0.9.0: the Russian reasons go with the English ones, one for one
        for en, line in (zip(why, ru) if len(ru) == len(why) else ((w, None) for w in why)):
            if isinstance(en, str) and en.strip():
                pairs.setdefault(clean_text(en, 240), clean_text(line, 240) if isinstance(line, str) else "")
        pairs = list(pairs.items())[:MAX_WHY_ALL]
        kinds = clean_categories(given.get("categories") if isinstance(given, dict) else None)
        shown = plain(kinds, out["mark"])  # R47: rebuilt from our table, whatever came in
        why_ru = [line for _en, line in pairs]
        out["explanation"] = {"why": [en for en, _line in pairs] or [out["reason"] or "the quick check gave no reason"],
                              "why_ru": why_ru if why_ru and all(why_ru) else [shown["short"]["ru"]],
                              "categories": kinds, "warning": warning(out["mark"], kinds), "plain": shown}
        short = given.get("short") if isinstance(given, dict) else None
        if isinstance(short, dict) and all(isinstance(short.get(k), str) and short[k].strip() for k in ("ru", "en")):
            out["explanation"]["short"] = {k: clean_text(short[k], MAX_SHORT) for k in ("ru", "en")}
    return out


def _other_services(c) -> None:
    """A green quick mark becomes yellow when a catalog of the search rates the candidate high or critical: a list
    never shows "rated critical" next to a green mark (self-test of 0.3.0). It only raises a mark; under another colour
    the rating is told after its reasons and named in the warning (1.4.2)."""
    ratings = c.flags.get("third_party_risk") if isinstance(c.flags, dict) else None
    bad = [r.partition(":") for r in (ratings if isinstance(ratings, list) else [])
           if isinstance(r, str) and r.rpartition(":")[2] in ("high", "critical", "malicious")]
    if not bad:
        return
    if c.quick_check["mark"] != "green":
        said = c.quick_check.get("explanation")
        if said and "third_party_rating" not in said["categories"]:
            en, ru = catalog_ratings_line([(source, level) for source, _sep, level in bad[:MAX_WHY]], found=True)
            most = MAX_WHY_ALL - 1
            c.quick_check = dict(c.quick_check, explanation=_check_result(dict(c.quick_check, explanation=dict(
                said, why=said["why"][:most] + [en], why_ru=said["why_ru"][:most] + [ru],
                categories=said["categories"][:MAX_CATEGORIES - 1] + ["third_party_rating"])))["explanation"])
        return
    en, ru = catalog_ratings_line([(source, level) for source, _sep, level in bad[:MAX_WHY]])
    c.quick_check = _check_result({"mark": "yellow", "reason": en[:1].upper() + en[1:], "explanation": {
        "why": [en], "why_ru": [ru], "short": {"ru": ru, "en": en}, "categories": ["third_party_rating"]}})


def _is_gone(e: Exception) -> bool:
    """The repository answered and has no such skill any more (or no longer exists)."""
    return getattr(e, "code", None) == "not_found" or (isinstance(e, HttpError) and getattr(e, "status", None) == 404)


def _check_one(c, fn, warnings, gone: set | None = None) -> bool:
    """Quick-check one candidate; False when GitHub has no more requests (then nothing more is asked). ``gone``
    collects the ids of candidates that are no longer in their repository."""
    try:
        result = fn(c)
    except LimitReserved:  # a few are left, for the one the user chooses
        warnings.append(_warning("github_limit_reserved", RESERVE_HINT))
        return False
    except RateLimited:  # no more requests
        if not any(w["code"] == "github_rate_limited" for w in warnings):
            warnings.append(_warning("github_rate_limited", RATE_LIMIT_HINT))
        return False
    except Exception as e:
        if gone is not None and _is_gone(e):
            gone.add(id(c))
            return True
        warnings.append(_warning("quick_check_failed", "The quick check failed: %s" % _describe(e), repo=c.repo))
        return True
    c.quick_check = _check_result(result)
    if c.quick_check is None:
        warnings.append(_warning("quick_check_failed", "The quick check gave no usable result", repo=c.repo))
        return True
    _other_services(c)
    rated = card.rated(result.get("findings"))
    if rated:  # 1.4.1 (openshorts): the warning named another service's rating and the card did not say whose
        c.quick_check["rated"] = rated
    if c.quick_check["mark"] != "official" and any(isinstance(w, dict) and w.get("code") == NOT_ASKED for w in (
            result.get("warnings") if isinstance(result.get("warnings"), list) else [])):
        c.quick_check["not_asked"] = True  # 1.4.1: its card says that nobody looked at the ratings of other services
    for w in result.get("warnings") if isinstance(result.get("warnings"), list) else []:
        source = w.get("source") if isinstance(w, dict) and w.get("code") == LOOKUP_FAILED else None
        if isinstance(source, str) and re.fullmatch(r"[a-z_]{1,40}", source):  # 1.1.4: a rating that could not be read
            warnings.append(_warning(LOOKUP_FAILED, clean_text(w.get("message") or "", 200), source=source))
    if result.get("mcp_server") is True:
        c.flags["mcp_server"] = True
    if valid_repo(result.get("moved_to")):  # 1.1.3: where its repository is now
        c.flags["moved_to"] = result["moved_to"]
    c.about = about.clean(result.get("about"))  # R48: the candidate's own words, cleaned again
    seen = result.get("formats")
    if isinstance(seen, (list, tuple)) and any(isinstance(f, str) and f in apps.FORMATS for f in seen):
        c.formats = apps.formats_of(c.kind, seen)  # what its files are beats what the sources say
        c.fits = apps.fits(c.kind, c.formats)
    repo = result.get("repo") if isinstance(result.get("repo"), dict) else {}
    stars = count_or_none(repo.get("stars"))
    if stars is not None:  # R49: the stars of its own repository, read by the quick check; 1.4.2: a catalog's number is an old one
        c.stars = stars
    if repo.get("archived") is True:
        c.flags["archived"] = True
    return True


def _new_address(c, ranked) -> "Candidate | None":
    """The candidate of ``ranked`` that is ``c`` under the address its repository moved to (full run of 1.1.2: one
    repository stood in a list twice, under its old and its new address, with two marks)."""
    new = c.flags.get("moved_to") if isinstance(c.flags, dict) else None
    if not new:
        return None
    key = (new.lower(), _key(c)[1])
    return next((t for t in ranked if t is not c and _key(t) == key), None)


def _once(ranked, tried) -> list:
    """``ranked`` with each repository that moved listed once: under its new address, at the better of the two
    places; under the old one when only that one was checked."""
    out = list(ranked)
    for c in ranked:
        new = _new_address(c, out)
        if new is None or not any(x is c for x in out):
            continue
        keep, drop = (new, c) if id(new) in tried else (c, new)
        place = min(next(i for i, x in enumerate(out) if x is y) for y in (c, new))
        out = [x for x in out if x is not c and x is not new]
        out.insert(place, keep)
    return out


STOP_WARNINGS = ("github_rate_limited", "github_limit_reserved")
LOOKUP_FAILED = "third_party_lookup_failed"
NOT_ASKED = "third_party_not_asked"  # 1.4.1


def _check_batch(batch, fn, gone, workers) -> list:
    """(whether GitHub answers more, the warnings of the check) of each candidate of ``batch``, in its order;
    with ``workers`` over 1 the checks run at the same time (each one waits for the network most of its time)."""
    def one(c):
        said: list[dict] = []
        return _check_one(c, fn, said, gone), said
    if workers <= 1 or len(batch) <= 1:
        return [one(c) for c in batch]
    with ThreadPoolExecutor(max_workers=min(workers, len(batch))) as pool:
        return list(pool.map(one, batch))


def _quick_checks(ranked, count, fn, warnings, *, budget=None, shown=None, gone=None,
                  workers: int = 1) -> tuple[set, bool]:
    """Quick-check ``ranked`` in order until ``count`` of the checked ones stay in the list (``shown(c)``, read
    after its check: the floor and hiding red ones can drop it) or ``budget`` checks were made (default
    ``count``). ``gone``: see ``_check_one``; such a candidate takes no place. Returns (ids of the candidates tried, whether a rate limit stopped the checks).

    ``workers``: how many checks run at once (DeepSeek Harness test of 0.3.4: five checks one after another took
    42 s of a search of 75 s). A batch is never larger than the places still to fill, so no more is checked than
    one by one; its marks and warnings go in rank order, and a limit of GitHub ends the checks after its batch."""
    budget = count if budget is None else budget
    workers = workers if isinstance(workers, int) and not isinstance(workers, bool) and workers > 1 else 1
    tried, kept, i = set(), 0, 0
    while i < len(ranked) and kept < count and len(tried) < budget:
        batch = ranked[i:i + min(count - kept, budget - len(tried), workers)]
        i += len(batch)
        stopped = False
        for c, (more, said) in zip(batch, _check_batch(batch, fn, gone, workers)):
            for w in said:  # one warning of a limit: the first, in rank order; one of each service that gave no rating
                if not (w["code"] in STOP_WARNINGS and any(x["code"] in STOP_WARNINGS for x in warnings)
                        or w["code"] == LOOKUP_FAILED and any(x["code"] == LOOKUP_FAILED and x.get("source") == w["source"]
                                                              for x in warnings)):
                    warnings.append(w)
            if not more:
                stopped = True
                continue
            tried.add(id(c))
            if not (gone and id(c) in gone) and (shown is None or shown(c)):
                kept += 1
        if stopped:
            return tried, True
    return tried, False


def run_search(queries: list[str], providers: list, *, limit: int = 10, quick_check: int = 0,
               quick_check_fn=None, extra_providers=(), hide_red: bool = False,
               now: datetime | None = None, official_list=None,
               curated: dict[str, list[str]] | None = None, floor: bool = True,
               quick_check_budget: int | None = None, for_apps=None, quick_check_workers: int = 1) -> SearchResult:
    """Ask the providers in order, merge, rank, run the quick check on the top ``quick_check`` that are shown
    (at most ``quick_check_budget`` checks, ``quick_check_workers`` at once; see ``finish``).

    ``extra_providers`` are asked only when the main ones found fewer than 5 distinct candidates.
    ``hide_red`` drops candidates whose quick check is red and counts them in ``hidden_red``.
    ``curated`` maps a lowercase ``owner/repo`` to the ids of the curated lists that name it (from
    ``curated_repos``): it alone sets ``flags["curated"]`` (a list of ids), so a provider's own
    ``curated`` flag never counts.  ``floor``: apply the popularity floor (R49; see ``finish``).
    ``for_apps``: app ids; only what fits all of them is listed (see ``finish``)."""
    now = now or datetime.now(timezone.utc)
    limit = limit if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0 else 10
    qs = _queries(queries)
    missing: list[str] = []
    warnings: list[dict] = []
    if len(_distinct_queries(queries)) > MAX_QUERIES:
        warnings.append(_warning("queries_capped", "Only the first %d phrases were searched; put the most "
                                                   "telling ones first" % MAX_QUERIES))
    found = _collect(qs, providers, limit, missing, warnings)
    merged = merge(found)
    if sum(_fits_apps(c, for_apps) for c in merged) < MIN_MAIN and extra_providers:
        merged = merge(found + _collect(qs, extra_providers, limit, missing, warnings))
    if official_list is None:
        try:
            official_list = load_official()
        except Exception:  # without the list nothing is official: the safe side
            official_list = None
    _mark_official(merged, official_list)
    _apply_curated(merged, curated)
    return finish(merged, now=now, limit=limit, quick_check=quick_check, quick_check_fn=quick_check_fn,
                  hide_red=hide_red, missing=missing, warnings=warnings, floor=floor,
                  quick_check_budget=quick_check_budget, for_apps=for_apps, quick_check_workers=quick_check_workers)


def _red(c: Candidate) -> bool:
    return bool(c.quick_check and c.quick_check["mark"] == "red")


def _mcp(c: Candidate) -> bool:
    return isinstance(c.flags, dict) and c.flags.get("mcp_server") is True


def _fits_apps(c: Candidate, for_apps) -> bool:
    return all(a in apps.fits(c.kind, c.formats) for a in for_apps or ())


def finish(merged: list[Candidate], *, now: datetime, limit: int, quick_check: int = 0, quick_check_fn=None,
           hide_red: bool = False, missing=None, warnings=None, floor: bool = True,
           quick_check_budget: int | None = None, for_apps=None, quick_check_workers: int = 1) -> SearchResult:
    """Rank merged candidates, quick-check them so that the first ``quick_check`` shown carry a mark, apply the
    popularity floor, hide the red ones (when asked) and cut to ``limit``. The tail of ``run_search``; the
    category search calls it on the merge of several runs (and its single runs with ``floor=False``).

    The floor (R49/R50, ``popularity``): only proven candidates stay in the list.  The quick checks go to
    the proven and the unknown ones only, in rank order, and settle the unknown ones; the rest (not proven,
    or still unknown) are counted in ``hidden_unproven`` and the first MAX_UNPROVEN, ranked, are listed in
    ``unproven``.  An unknown one that turns out unproven, or a red one that is hidden, does not use up a
    place: the checks go on in rank order until ``quick_check`` of the checked ones stay in the list, at most
    ``quick_check_budget`` checks in all (default ``quick_check``: GitHub's request limit is the caller's).
    When the budget ran out first, ``quick_check_unfinished`` says how many of the first shown have no mark.
    ``quick_check_workers``: how many checks run at once (``_quick_checks``); ``quick_check_fn`` must then be
    safe to call from several threads.

    ``for_apps``: a candidate that does not fit every one of these apps (``apps.fits``: a Claude Code plugin in
    Kilo Code, say) is neither listed nor quick-checked; the proven ones among them are counted in
    ``hidden_other_app`` and the first MAX_OTHER_APP, ranked, are listed in ``other_app``. The quick check can
    move one there too: what its files are beats what the sources say.

    A candidate that the quick check did not find in its repository (a catalog still lists it) is left out of every
    list and named in the warning ``candidates_gone``.

    0.4.0: a candidate that the quick check took for an MCP server takes no place in the list: the first
    MAX_MCP_SERVERS, ranked, go to ``mcp_servers`` (a red one is hidden and counted like the others).

    When GitHub's limit stopped the checks, every candidate listed still has a mark: ``official``, or ``unchecked``
    (the tool's only way to say "not looked at": never a good or a bad sign)."""
    warnings = warnings if warnings is not None else []
    ranked = rank(merged, now, for_apps)
    for c in ranked:
        c.formats = apps.formats_of(c.kind, c.formats)
        c.fits = apps.fits(c.kind, c.formats)
    listed = [c for c in ranked if _fits_apps(c, for_apps) and (not floor or popularity.of_candidate(c) is not False)]
    ids = {id(c) for c in listed}
    ranked = _in_the_users_language(listed) + [c for c in ranked if id(c) not in ids]  # the others go to lists of their own
    order = {id(c): i for i, c in enumerate(ranked)}
    tried, stopped, gone = None, False, set()
    if quick_check_fn is not None and quick_check > 0:
        eligible = [c for c in ranked if _fits_apps(c, for_apps)
                    and (not floor or popularity.of_candidate(c) is not False)]

        def stays(c):  # in the list after the app, the floor, hiding red ones and taking out MCP servers
            return (_fits_apps(c, for_apps) and (not floor or popularity.of_candidate(c) is True)
                    and not (hide_red and _red(c)) and not _mcp(c) and _new_address(c, eligible) is None)
        tried, stopped = _quick_checks(eligible, quick_check, quick_check_fn, warnings, budget=quick_check_budget,
                                       shown=stays, gone=gone, workers=quick_check_workers)
    if gone:
        lost = ["%s/%s" % (c.repo, c.subpath) if c.subpath else c.repo for c in ranked if id(c) in gone]
        warnings.append(_warning("candidates_gone", "Left out, a catalog lists them but their repositories no longer "
                                 "have them: %s" % ", ".join(lost[:MAX_GONE_NAMED])))
        ranked = [c for c in ranked if id(c) not in gone]
    if tried:
        ranked = _once(ranked, tried)
    # only a quick check says so, so each one has its mark; one below the floor stays with the hidden ones
    servers = [c for c in ranked if _mcp(c) and (not floor or popularity.of_candidate(c) is True)]
    ranked = [c for c in ranked if not any(c is s for s in servers)]
    risky = [c for c in servers if hide_red and _red(c)]
    hidden_servers = len(risky)
    servers = [c for c in servers if not (hide_red and _red(c))]
    others = [c for c in ranked if not _fits_apps(c, for_apps) and not (hide_red and _red(c))
              and (not floor or popularity.of_candidate(c) is True)]
    ranked = [c for c in ranked if _fits_apps(c, for_apps)]
    unproven: list[Candidate] = []
    if floor:
        shown = []
        for c in ranked:
            (shown if popularity.of_candidate(c) is True else unproven).append(c)
        ranked = shown
    hidden = hidden_servers
    if hide_red:  # a red quick mark is hidden from both lists
        kept, kept_unproven = [c for c in ranked if not _red(c)], [c for c in unproven if not _red(c)]
        risky = sorted(risky + [c for c in ranked + unproven if _red(c)], key=lambda c: order[id(c)])
        hidden += len(ranked) - len(kept) + len(unproven) - len(kept_unproven)
        ranked, unproven = kept, kept_unproven
    shown_list = ranked[:limit]
    if stopped:  # nothing more can be checked now: every one shown says so itself, an official one what it is
        for c in shown_list:
            if c.quick_check is None and id(c) not in tried:
                c.quick_check = ({"mark": "official", "reason": OFFICIAL_REASON % c.repo} if c.official else
                                 {"mark": UNCHECKED, "reason": "GitHub's request limit stopped the quick checks"})
    if tried is not None and not stopped:  # a rate limit has its own warning
        left = [c for c in shown_list[:quick_check] if id(c) not in tried]
        if left:
            warnings.append(_warning("quick_check_unfinished", (
                "%d of the first %d shown candidates have no quick check: the checks that GitHub's request limit "
                "allows went to candidates ranked above them that are hidden (below the popularity floor or red). "
                "Say they are not checked yet, or run meta on the ones you show" % (len(left),
                                                                                   min(quick_check, len(shown_list))))))
    return SearchResult(shown_list, list(missing or []), warnings, hidden, len(unproven), unproven[:MAX_UNPROVEN],
                        len(others), others[:MAX_OTHER_APP], servers[:MAX_MCP_SERVERS], risky)
