"""Main sources: skills.sh, GitHub topic search and the aggregators (skillselion,
claudeskills.info, aitmpl).

A provider only reads: it asks its catalog for the user's query and turns the answer into
Candidates, every one passed through ``sanitize_candidate`` (a catalog is a stranger). An empty or
unreadable answer gives an empty list; a failed request raises ``HttpError`` for ``run_search`` to
report as a missing source.
"""
from __future__ import annotations

import json
import math
import re
import urllib.parse

from ..http import HttpError, RateLimited
from ..models import Candidate
from ..targets import unquoted_path
from . import RATE_LIMIT_HINT, matching, merge
from .registry import (
    clean_text, count_or_none, normalize_repo, register, sanitize_candidate, valid_repo, valid_subpath,
)

SKILLS_SH_API = "https://www.skills.sh/api/search"
GITHUB_TOPICS = (("claude-skills", "skill"), ("agent-skills", "skill"), ("claude-code-plugin", "plugin"))
# GitHub repository search looks at name, description and topics by default; README text only when asked
# (docs.github.com "Searching for repositories", the in: qualifier, checked 2026-12-01).


def topics_for(for_apps, has_token: bool) -> tuple:
    """(topic, kind, plugin format or None) of the topic searches for these apps: the skills of every app, the
    Claude Code plugins for the apps that take them, and the app's own topics. Without a token at most three (see
    below), so for Antigravity its own plugins come before Claude Code's."""
    skills, plugins = tuple((t, k, None) for t, k in GITHUB_TOPICS[:2]), tuple((t, k, None) for t, k in GITHUB_TOPICS[2:])
    asked = set(for_apps or ())
    if not asked or asked & {"claude", "codex"}:
        return skills + plugins
    if "dsh" in asked:  # its skills list is ours already: its plugins get their stars here
        return skills[1:] + (("dsh-skill", "skill", None), ("dsh-plugin", "plugin", "dsh")) + (
            skills[:1] if has_token else ()) + ((("antigravity-plugin", "plugin", "antigravity"),)
                                                if has_token and "antigravity" in asked else ())
    out = skills
    if "antigravity" in asked:
        out += (("antigravity-plugin", "plugin", "antigravity"),)
        if has_token:
            out += plugins + (("antigravity-skills", "skill", None),)
    return out if has_token else out[:3]


GITHUB_IN = "in:name,description,topics,readme"
# Phrases one search run sends to GitHub: each costs len(GITHUB_TOPICS) = 3 searches, and GitHub allows 10
# searches a minute without a token (3 phrases = 9) and 30 with one (6 phrases = 18).
GITHUB_PHRASES_ANONYMOUS, GITHUB_PHRASES_TOKEN = 3, 6
GITHUB_CAPPED_HINT = ("GitHub was searched for the first %d phrases only, to stay within its search limit "
                      "without a token; sign in to GitHub (sign-in) or set GITHUB_TOKEN (or GH_TOKEN) to search more")
MAX_QUERY = 100


def skills_sh_url(query: str) -> str:
    return "%s?%s" % (SKILLS_SH_API, urllib.parse.urlencode({"q": query}))


def _json_or_none(text: str):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


@register("skills_sh")
class SkillsSh:
    """``GET https://www.skills.sh/api/search?q=...`` -> ``skills[]{source, skillId, name, installs}``."""

    id = "skills_sh"
    hosts = ("skills.sh",)

    def __init__(self, spec, http, gh):
        self.spec, self.http = spec, http

    def search(self, query: str, limit: int) -> list[Candidate]:
        """A wrong shape (not JSON, not an object, ``skills`` not a list) raises HttpError, so a changed
        API is a missing source and not "no results"; ``{"skills": []}`` is a real empty answer."""
        data = _json_or_none(self.http.get_text(skills_sh_url(query)))
        if not isinstance(data, dict) or not isinstance(data.get("skills"), list):
            raise HttpError("unexpected response", None, SKILLS_SH_API)
        return parse_skills_sh(data, limit, self.id, self.hosts)


def parse_skills_sh(data, limit: int, source_id: str = "skills_sh", hosts=("skills.sh",)) -> list[Candidate]:
    """The pure parser: anything that is not the documented shape gives ``[]``, never an exception."""
    skills = data.get("skills") if isinstance(data, dict) else None
    out: list[Candidate] = []
    if not isinstance(skills, list):
        return out
    for item in skills:
        if len(out) >= limit:
            break
        repo = normalize_repo(item.get("source")) if isinstance(item, dict) else None
        if repo is None or not isinstance(item.get("skillId"), str):
            continue
        skill = item["skillId"]
        c = sanitize_candidate(Candidate(
            name=item.get("name") if isinstance(item.get("name"), str) else skill, kind="skill", repo=repo,
            subpath=skill, url="https://skills.sh/%s/%s" % (repo, urllib.parse.quote(skill, safe="")),
            sources=[source_id], installs=item.get("installs")), hosts)
        if c is not None:
            out.append(c)
    return out


def _github_query(query: str) -> str:
    """The user's words as one quoted phrase: a quote or a qualifier cannot leave it."""
    return " ".join(clean_text(query, MAX_QUERY).replace('"', " ").split())


SHORT_WORD = 3  # a phrase of one word this long or shorter counts only in a repository's own name, topics or text


def _short_word(phrase: str) -> bool:
    """One word of at most ``SHORT_WORD`` characters ("vk", "1c", "bsl"): GitHub's README match of it is mostly noise
    (category run of 2026-12-17: the Business Source License for "bsl", hex codes and part numbers for "1c")."""
    words = phrase.split() if isinstance(phrase, str) else []
    return len(words) == 1 and len(words[0]) <= SHORT_WORD


@register("github")
class GitHubSearch:
    """Three topic searches (`"<q>" in:name,description,topics,readme topic:...`) through
    ``GitHub.search_repos``, most starred first. Archived repositories stay in the list with
    ``flags["archived"]`` (the score takes 2 points off). One instance (one search run) sends at most
    ``max_phrases`` different phrases: 3 without a token, 6 with one; later ones get no answer and a
    ``github_queries_capped`` warning."""

    id = "github"
    hosts = ()  # github.com is known to everyone

    def __init__(self, spec, http, gh):
        self.spec, self.http, self.gh = spec, http, gh
        # The Provider protocol returns only a list, so a partial failure is reported through this
        # attribute: ``run_search`` reads it right after each ``search`` call (warning dicts).
        self.warnings: list[dict] = []
        self.has_token = bool(getattr(http, "github_token", None))
        self.max_phrases = GITHUB_PHRASES_TOKEN if self.has_token else GITHUB_PHRASES_ANONYMOUS
        self._asked: list[str] = []
        self.for_apps = None  # set by registry.build_providers

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        phrase = _github_query(query)
        if not phrase:
            return []
        if phrase.lower() not in self._asked:
            if len(self._asked) >= self.max_phrases:
                self.warnings.append({"code": "github_queries_capped", "source": self.id,
                                      "message": GITHUB_CAPPED_HINT % self.max_phrases})
                return []
            self._asked.append(phrase.lower())
        prepared = matching.prepare(phrase)
        found: list[Candidate] = []
        failure: HttpError | None = None
        succeeded = 0
        for topic, kind, plugin_format in topics_for(self.for_apps, self.has_token):
            try:
                items = self.gh.search_repos('"%s" %s topic:%s' % (phrase, GITHUB_IN, topic), per_page=limit,
                                             sort="stars")
            except (ValueError, RecursionError):  # an unreadable body: nothing from this topic
                continue
            except HttpError as e:  # one topic failing keeps what the others found
                failure = failure or e
                if isinstance(e, RateLimited):
                    break  # the limit is shared: asking again only wastes requests
                continue
            succeeded += 1
            for item in items:
                c = self._candidate(item, kind, query, prepared)
                if c is not None:
                    c.formats = [plugin_format] if plugin_format else []
                    found.append(c)
        if failure is not None:
            if not succeeded:
                raise failure  # nothing at all: the whole source is missing
            if isinstance(failure, RateLimited):
                self.warnings.append({"code": "github_rate_limited", "message": RATE_LIMIT_HINT, "source": self.id})
            else:
                self.warnings.append({"code": "source_partial", "source": self.id,
                                      "message": "github: some topic searches failed, the list may be incomplete"})
        merged = merge(found)
        merged.sort(key=lambda c: -(c.stars or 0))  # stable: ties keep the order found
        return merged[:limit]

    def _candidate(self, item, kind: str, query: str = "", prepared=None) -> Candidate | None:
        repo = item.get("full_name")
        if not valid_repo(repo):
            return None
        flags = {"archived": item["archived"]} if isinstance(item.get("archived"), bool) else {}
        name = item.get("name") if isinstance(item.get("name"), str) else repo.split("/")[1]
        topics = item.get("topics") if isinstance(item.get("topics"), list) else []
        description = item.get("description") if isinstance(item.get("description"), str) else ""
        # where the phrase is: name, topics, description; else GitHub found it in the README
        _p, fields = matching.match(prepared, {"name": name, "keywords": topics, "description": description})
        if not fields and _short_word(query):
            return None  # one short word only in the README: a licence name (BSL), a piece of a code (1c), noise
        return sanitize_candidate(Candidate(
            name=name, kind=kind, repo=repo, url=item.get("html_url"), description=description,
            sources=[self.id], stars=item.get("stargazers_count"), updated_at=item.get("pushed_at"), flags=flags,
            matched=[{"query": query, "field": f} for f in fields or ["readme"]]), self.hosts)


# ---- aggregators ----------------------------------------------------------------------------------
# Everything below is third-party data. The risk and trust fields of a catalog go into ``flags`` as
# information only: they are never read as "safe", never set ``official`` or ``quick_check``, and the
# verdict (Task 19) can only be raised by them.
SKILLSELION_API = "https://skillselion.com/api/v1/listings"
CLAUDESKILLS_API = "https://claudeskills.info/api/v1/search"
CLAUDESKILLS_TYPES = ("skill", "plugin")
CLAUDESKILLS_LIMIT = 50
AITMPL_API = "https://www.aitmpl.com/api/v1/catalog.json"
AITMPL_MAX_BYTES = 20_000_000
MAX_ITEMS = 1000  # items read from one answer of a search API
MAX_CATALOG_ITEMS = 20_000  # items read from the aitmpl catalog (2,100 today)
ENVELOPE_KEYS = ("results", "data", "items", "listings", "components")
RISK_LEVELS = {"low": "low", "info": "low", "informational": "low", "medium": "medium", "moderate": "medium",
               "high": "high", "danger": "high", "dangerous": "high", "unsafe": "high", "fail": "high",
               "failed": "high", "critical": "critical", "severe": "critical",
               # an explicit malware label (R34): the one rating word that gives red on its own
               "malicious": "malicious", "malware": "malicious"}


def _items(data, depth: int = 0):
    """The list of entries of an answer: the answer itself, or the list under ``results``, ``data``,
    ``items``, ``listings`` or ``components`` (``data`` may wrap another envelope). None when the
    shape is something else; an empty list is a real empty answer."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and depth < 2:
        for key in ENVELOPE_KEYS:
            value = data.get(key)
            if isinstance(value, list):
                return value
            if isinstance(value, dict):
                found = _items(value, depth + 1)
                if found is not None:
                    return found
    return None


_PLAIN_REF = re.compile(r"(?:main|master|HEAD|trunk|develop|dev|[0-9a-f]{7,40}|v?\d[\w.]*)\Z", re.ASCII)


def _github_ref(value, any_branch: bool = False) -> tuple[str, str] | None:
    """``(owner/repo, subpath)`` from ``owner/repo``, a github.com address or an object holding one.

    A subpath comes only from ``https://github.com/o/r/tree/<ref>/<folder>`` and only when ``<ref>`` is
    one segment of an unambiguous kind (main, master, HEAD, trunk, develop, dev, a commit hash or a
    version tag): GitHub's address does not say where a branch name ends, so ``tree/feature/x/skills``
    could mean branch ``feature`` or ``feature/x``, and such an address is rejected (None) rather than
    guessed. ``any_branch``: the source names the default branch only, which is one segment whatever it is
    called (``canary``, ``next``). A ``blob`` address points at one file, not at a folder, so it is rejected as well. Other
    repository pages (issues, releases, ...) and a ``tree`` address without a folder mean the whole
    repository. The subpath must pass ``valid_subpath``; otherwise the result is None."""
    if isinstance(value, dict):
        value = value.get("repo") or value.get("full_name") or value.get("url")
    if not isinstance(value, str):
        return None
    text = value.strip()
    if normalize_repo(text):
        return normalize_repo(text), ""
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return None
    if parts.scheme != "https" or (parts.hostname or "").lower() not in ("github.com", "www.github.com"):
        return None
    segments = [x for x in parts.path.split("/") if x]
    if len(segments) < 2:
        return None
    repo = normalize_repo(segments[0] + "/" + segments[1])
    if repo is None:
        return None
    if len(segments) > 2 and segments[2] == "blob":
        return None
    if len(segments) > 4 and segments[2] == "tree":
        if not any_branch and not _PLAIN_REF.match(segments[3]):
            return None
        sub = unquoted_path("/".join(segments[4:]))
        return (repo, sub) if sub is not None and valid_subpath(sub) else None
    return repo, ""


def _kind(value, default):
    """``skill`` or ``plugin`` from a catalog's type word; ``default`` when there is none; None for
    anything else (an agent, a server, ...)."""
    if value is None:
        return default
    word = value.strip().lower() if isinstance(value, str) else ""
    return {"skill": "skill", "skills": "skill", "plugin": "plugin", "plugins": "plugin"}.get(word)


def _risk(source_id: str, value) -> list[str]:
    level = RISK_LEVELS.get(value.strip().lower()) if isinstance(value, str) else None
    return ["%s:%s" % (source_id, level)] if level else []


def _trust(value) -> int | None:
    """A trust score as a whole number from 0 to 100; anything else is left out."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or not 0 <= value <= 100:
        return None
    return int(value + 0.5)


def _query_text(query: str) -> str:
    return " ".join(clean_text(query, MAX_QUERY).split())


def _str(value) -> str:
    return value if isinstance(value, str) else ""


def _answer(text: str, url: str):
    """The decoded answer; a body that is not JSON or has no list of entries is a failed source."""
    data = _json_or_none(text)
    if _items(data) is None:
        raise HttpError("unexpected response", None, url)
    return data


# -- skillselion
def skillselion_url(query: str, limit: int) -> str:
    return "%s?%s" % (SKILLSELION_API, urllib.parse.urlencode([("q", query), ("type", "skill"), ("limit", limit)]))


@register("skillselion")
class Skillselion:
    """``GET https://skillselion.com/api/v1/listings?q=...&type=skill``: a list of listings (top level,
    or under ``listings``/``data``/``items``); ``riskLevel``, ``verifiedSafe``, ``trustScore`` and
    ``installs`` become flags and counts. Off by default: its robots.txt disallows ``/api``."""

    id = "skillselion"
    hosts = ("skillselion.com",)

    def __init__(self, spec, http, gh):
        self.spec, self.http = spec, http
        self.warnings: list[dict] = []

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        q = _query_text(query)
        if not q:
            return []
        url = skillselion_url(q, max(1, min(limit, 50)))
        return parse_skillselion(_answer(self.http.get_text(url), url), limit, self.id, self.hosts)


def parse_skillselion(data, limit: int, source_id: str = "skillselion", hosts=("skillselion.com",)) -> list[Candidate]:
    """The pure parser: anything that is not a list of listings gives ``[]``, never an exception."""
    out: list[Candidate] = []
    for item in (_items(data) or [])[:MAX_ITEMS]:
        if len(out) >= limit:
            break
        if not isinstance(item, dict):
            continue
        ref = next((r for r in (_github_ref(item.get(k)) for k in
                                ("repo", "repository", "source", "githubRepo", "github", "full_name")) if r), None)
        kind = _kind(item.get("type"), "skill")
        if ref is None or kind is None:
            continue
        repo, sub = ref
        for key in ("path", "subpath", "skillPath"):
            if isinstance(item.get(key), str):
                sub = item[key].strip("/")
                break
        flags: dict = {}
        risk = _risk(source_id, item.get("riskLevel"))
        if risk:
            flags["third_party_risk"] = risk
        if isinstance(item.get("verifiedSafe"), bool):
            flags["third_party_verified_safe"] = item["verifiedSafe"]  # information only, never a verdict
        trust = _trust(item.get("trustScore"))
        if trust is not None:
            flags["trust_score"] = trust
        c = sanitize_candidate(Candidate(
            name=_str(item.get("name")) or _str(item.get("title")) or sub.rsplit("/", 1)[-1] or repo.split("/")[1],
            kind=kind, repo=repo, subpath=sub, url=_str(item.get("url")), description=_str(item.get("description")),
            sources=[source_id], installs=item.get("installs"), stars=item.get("stars"),
            updated_at=_str(item.get("updatedAt")) or _str(item.get("updated_at")) or None, flags=flags), hosts)
        if c is not None:
            out.append(c)
    return out


# -- claudeskills.info
def claudeskills_url(query: str, kind: str, limit: int) -> str:
    return "%s?%s" % (CLAUDESKILLS_API, urllib.parse.urlencode([("q", query), ("type", kind), ("limit", limit)]))


@register("claudeskills_info")
class ClaudeSkillsInfo:
    """``GET https://claudeskills.info/api/v1/search?q=...&type=skill|plugin&limit=50``, one request per
    type. One type failing keeps the other and leaves a ``source_partial`` warning (as GitHub does).
    Off by default: its robots.txt disallows ``/api`` for agents it does not name."""

    id = "claudeskills_info"
    hosts = ("claudeskills.info",)

    def __init__(self, spec, http, gh):
        self.spec, self.http = spec, http
        self.warnings: list[dict] = []

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        q = _query_text(query)
        if not q:
            return []
        found: list[Candidate] = []
        failure: HttpError | None = None
        succeeded = 0
        for kind in CLAUDESKILLS_TYPES:
            url = claudeskills_url(q, kind, CLAUDESKILLS_LIMIT)
            try:
                data = _answer(self.http.get_text(url), url)
            except HttpError as e:  # a failed or malformed type keeps the other one
                failure = failure or e
                continue
            succeeded += 1
            found.extend(parse_claudeskills_info(data, kind, limit, self.id, self.hosts))
        if failure is not None:
            if not succeeded:
                raise failure  # nothing at all: the whole source is missing
            self.warnings.append({"code": "source_partial", "source": self.id,
                                  "message": "claudeskills_info: one type failed, the list may be incomplete"})
        merged = merge(found)
        merged.sort(key=lambda c: -(c.stars or 0))  # stable: ties keep the order found
        return merged[:limit]


def parse_claudeskills_info(data, kind: str, limit: int, source_id: str = "claudeskills_info",
                            hosts=("claudeskills.info",)) -> list[Candidate]:
    """The pure parser: ``results[]{slug, name, description, category, type, stars, source{repo, url}}``."""
    out: list[Candidate] = []
    for item in (_items(data) or [])[:MAX_ITEMS]:
        if len(out) >= limit:
            break
        if not isinstance(item, dict) or not isinstance(item.get("source"), dict):
            continue
        source = item["source"]
        ref = _github_ref(source.get("repo"))
        item_kind = _kind(item.get("type"), kind)
        if ref is None or item_kind is None:
            continue
        repo, sub = ref
        located = _github_ref(source.get("url"))
        if located and located[0] == repo:
            sub = located[1]
        elif source.get("url") and located is None:
            continue  # an address that names a place we cannot read exactly: no guess at the folder
        name = _str(item.get("name"))
        page = ""
        if name:
            page = "https://claudeskills.info/%ss/%s/%s/" % (item_kind, repo, urllib.parse.quote(name, safe=""))
        category = _str(item.get("category"))
        c = sanitize_candidate(Candidate(
            name=name, kind=item_kind, repo=repo, subpath=sub, url=page, description=_str(item.get("description")),
            sources=[source_id], stars=item.get("stars"), categories=[category] if category else []), hosts)
        if c is not None:
            out.append(c)
    return out


# -- aitmpl
@register("aitmpl")
class Aitmpl:
    """The static catalog ``https://www.aitmpl.com/api/v1/catalog.json`` (about 3 MB, ``components[]``)
    is fetched through ``Http`` (whose cache lasts a day, so the catalog is downloaded once a day) and
    searched here: every word of the query must occur in the name, description or category. Only skills
    and plugins are kept."""

    id = "aitmpl"
    hosts = ("www.aitmpl.com",)

    def __init__(self, spec, http, gh):
        self.spec, self.http = spec, http
        self.warnings: list[dict] = []
        self._data = None  # the parsed catalog, kept for the life of this instance (a failure is not kept)

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        if not _query_text(query):
            return []
        if self._data is None:
            self._data = _answer(self.http.get_text(AITMPL_API, max_bytes=AITMPL_MAX_BYTES), AITMPL_API)
        data = self._data
        return parse_aitmpl(data, query, limit, self.id, self.hosts)


def _aitmpl_location(item: dict) -> tuple[str, str] | None:
    """Where the component lives: its own upstream repository (``source``), else the catalog's copy of it
    (``urls.source``). A bare ``repo`` link has no folder, so it does not locate anything."""
    source = item.get("source")
    repo = normalize_repo(source.get("repo")) if isinstance(source, dict) else None
    if repo is not None and isinstance(source.get("path"), str):
        return repo, source["path"].strip("/")
    urls = item.get("urls")
    return _github_ref(urls.get("source")) if isinstance(urls, dict) else None


def parse_aitmpl(data, query: str, limit: int, source_id: str = "aitmpl", hosts=("www.aitmpl.com",)) -> list[Candidate]:
    """The pure parser and the local search by meaning (``matching``: every word of the phrase, or one of
    its synonyms, in the name, the category or the description; name 3, category 2, description 1).
    Ties by downloads, then id: the same order on every run. At most ``MAX_CATALOG_ITEMS`` entries are
    looked at."""
    prepared = matching.prepare(_query_text(query))
    if prepared is None:
        return []
    scored = []
    for item in (_items(data) or [])[:MAX_CATALOG_ITEMS]:
        if not isinstance(item, dict) or _kind(item.get("type"), None) is None:
            continue
        name, category = _str(item.get("name")), _str(item.get("category"))
        points, fields = matching.match(prepared, {"name": name, "keywords": category,
                                                   "description": _str(item.get("description"))[:2000]})
        if not points:
            continue
        scored.append((-points, -(count_or_none(item.get("downloads")) or 0), _str(item.get("id")), name.lower(),
                       item, fields))
    scored.sort(key=lambda t: t[:4])
    out: list[Candidate] = []
    for _p, _d, _i, _n, item, fields in scored:
        if len(out) >= limit:
            break
        where = _aitmpl_location(item)
        if where is None:
            continue
        urls = item.get("urls") if isinstance(item.get("urls"), dict) else {}
        scan = item.get("scan") if isinstance(item.get("scan"), dict) else {}
        risk = _risk(source_id, scan.get("severity"))
        category = _str(item.get("category"))
        c = sanitize_candidate(Candidate(
            name=_str(item.get("name")), kind=_kind(item.get("type"), "skill"), repo=where[0], subpath=where[1],
            url=_str(urls.get("page")), description=_str(item.get("description")), sources=[source_id],
            installs=item.get("downloads"), categories=[category] if category else [],
            flags={"third_party_risk": risk} if risk else {},
            matched=[{"query": query, "field": f} for f in fields]), hosts)
        if c is not None:
            out.append(c)
    return out
