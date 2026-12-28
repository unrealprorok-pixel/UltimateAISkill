"""Extra sources (SkillsMP, claude-plugins.dev, claudepluginhub, SkillsLLM, HOL) and the third-party
security signals (skills.sh audits, skillselion ``riskLevel``, SkillsLLM ``securityStatus``,
claudepluginhub ``repositoryMismatch``).

Everything here is data from strangers. Providers only read (GET), pass every candidate through
``sanitize_candidate`` and never set ``official``, ``quick_check`` or ``sources`` (ruling R27). A wrong
shape raises HttpError at provider level; the pure parsers return ``[]``.

Third-party ratings only raise risk (spec 6.3, ruling R28): ``third_party_findings`` turns a rating of
``high`` or ``critical`` into a finding and every other rating, "safe" and trust scores included, into
nothing. It never lowers or removes anything. Lookups are GET requests with the repository and skill
names only; nothing about the user, and no install or usage event, is ever sent.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..http import HttpError, NotAsked
from ..models import Candidate, Finding, Severity
from ..paths import uas_home
from . import matching, merge
from .card import own_scan_words
from .providers_main import (
    RISK_LEVELS, MAX_ITEMS, Skillselion, _answer, _github_ref, _items, _json_or_none, _kind, _query_text, _risk, _str,
)
from .providers_skills_sh import robots_rules, site_allows, skills_sh_get
from .registry import (
    clean_text, load_sources, normalize_repo, parse_time, register, sanitize_candidate, valid_repo, valid_subpath,
)

SKILLSMP_API = "https://skillsmp.com/api/v1/skills/search"
SKILLSMP_DAILY_BUDGET = 45  # the service allows 50 a day without a key; 5 are left for other uses
SKILLSMP_PER_MINUTE = 8  # the service allows 10
SKILLSMP_MAX_RESULTS = 50  # the most their API gives at once; ordered by stars, so the finds may be far down
# Seconds without a request to SkillsMP after it refused one, kept for later runs (their letter: honor Retry-After on
# 429, stop on 403). The Retry-After of a 429 is kept as it is, up to a day.
SKILLSMP_PAUSE = {429: 900, 403: 86400}
CLAUDE_PLUGINS_DEV_PLUGINS = "https://api.claude-plugins.dev/api/search"
CLAUDE_PLUGINS_DEV_SKILLS = "https://api.claude-plugins.dev/api/skills/search"
CLAUDEPLUGINHUB_API = "https://claudepluginhub.com/api/plugins"
SKILLSLLM_API = "https://discover.skillsllm.com/api/v1/search"  # their Discover API, offered to us on 2026-12-14
SKILLSLLM_PAGE = "https://skillsllm.com/skill/"
SKILLSLLM_MAX_RESULTS = 20  # the API refuses 50 (HTTP 400 on 2026-12-14)
# Seconds without a request to SkillsLLM after it refused one, kept for later runs (their terms: back off on 429/403)
SKILLSLLM_PAUSE = {429: 900, 403: 3600}
_SKILLSLLM_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z", re.ASCII)
# Their securityStatus words. PASSED says nothing: another service's rating only ever raises risk.
_SKILLSLLM_STATUS = {"passed": None, "pass": None, "warning": "medium", "warn": "medium", "failed": "high",
                     "fail": "high"}
HOL_API = "https://hol.org/registry/api/v1/search"
SKILLS_SH_AUDIT = "https://www.skills.sh/tele/audit"

AUDIT_MAX_BYTES = 200_000
AUDIT_MAX_DEPTH = 8  # nesting looked at in an audit answer
AUDIT_MAX_OBJECTS = 2000  # dicts and lists looked at in one audit answer
AUDIT_MAX_PER_NODE = 200  # children looked at per dict or list
AUDIT_MAX_FINDINGS = 20
MAX_SKILL_NAMES = 10
_SKILL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
_SOURCE_ID = re.compile(r"[a-z][a-z0-9_]{0,39}\Z", re.ASCII)
_AUDITOR = re.compile(r"[a-z][a-z0-9_-]{0,19}\Z", re.ASCII)
LOOKUP_WARNING = "third_party_lookup_failed"
NOT_ASKED = "third_party_not_asked"  # 1.4.1: no failure, a search asks about its first checks only (http.KeptAnswers)
# The services asked about every non-official candidate that is checked (its repository and skill names), in
# the order third_party_findings asks them; the README's privacy sentence names every enabled one (a test
# holds it to this list).
RATING_SOURCES = ("skills_sh_audit", "skillselion", "skillsllm", "claudepluginhub")


# ---- SkillsMP ----------------------------------------------------------------------------------------
def _today(now: datetime) -> str:
    return now.astimezone(timezone.utc).date().isoformat()


class DailyBudget:
    """A request counter kept in a JSON file, one count per UTC day: ``{"day": "YYYY-MM-DD", "count": n}``.

    ``take()`` records one request before it is made and says whether it may be made. A missing file is
    a new day. A file that cannot be read, is not what we wrote, names a day in the future or counts more
    than the limit means the budget is spent for today: the count is rewritten as spent, so the service's
    limit is never exceeded because of a damaged file. A file that cannot be written also refuses the
    request (an uncounted request could break the limit). The file is replaced atomically.

    With ``per_minute`` the file also keeps the times of the last requests (``"minute": [<unix seconds>]``) and
    refuses one that would be too many within 60 seconds; ``minute_full`` then says that the day has some left."""

    def __init__(self, path: Path, limit: int, now=None, per_minute: int | None = None):
        self.path, self.limit, self.per_minute = Path(path), limit, per_minute
        self._now = now or (lambda: datetime.now(timezone.utc))
        self.minute_full = False

    def _read(self, today: str) -> int:
        """Requests already made today; the limit itself when the file is damaged."""
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return 0
        except OSError:
            return self.limit
        try:
            doc = json.loads(raw.decode("utf-8"))
            day, count = doc["day"], doc["count"]
            if (not isinstance(day, str) or isinstance(count, bool) or not isinstance(count, int) or count < 0
                    or not re.fullmatch(r"\d{4}-\d\d-\d\d", day, re.ASCII)):
                return self.limit
        except (ValueError, KeyError, TypeError, RecursionError, UnicodeDecodeError):
            return self.limit
        if day > today:  # a date from the future is not a new day
            return self.limit
        return min(count, self.limit) if day == today else 0

    def _last_minute(self) -> list[int]:
        """The requests of the last 60 seconds; what is no time of that minute is left out."""
        now = self._now().timestamp()
        try:
            times = json.loads(self.path.read_bytes().decode("utf-8"))["minute"]
            return [t for t in times if isinstance(t, int) and not isinstance(t, bool) and now - 60 < t <= now]
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return []

    def _write(self, today: str, count: int, minute: list[int] | None = None) -> bool:
        tmp = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".budget-", suffix=".tmp", dir=str(self.path.parent))
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                json.dump({"day": today, "count": count} | ({"minute": minute} if minute else {}), fh)
            os.replace(tmp, self.path)
            return True
        except OSError:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            return False

    def take(self) -> bool:
        today = _today(self._now())
        used = self._read(today)
        if used >= self.limit:
            self._write(today, self.limit)  # a damaged file becomes a valid "spent today"
            return False
        if self.per_minute is None:
            return self._write(today, used + 1)
        minute = self._last_minute()
        self.minute_full = len(minute) >= self.per_minute
        return not self.minute_full and self._write(today, used + 1, minute + [int(self._now().timestamp())])

    def remaining(self) -> int:
        return max(0, self.limit - self._read(_today(self._now())))


def _unix_to_iso(value) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def skillsmp_url(query: str) -> str:
    return "%s?%s" % (SKILLSMP_API, urllib.parse.urlencode([("q", query), ("limit", SKILLSMP_MAX_RESULTS)]))


def _skillsmp_items(data):
    """``data.skills[]`` of the documented envelope (or ``skills[]`` at the top); None for another shape."""
    if not isinstance(data, dict):
        return None
    inner = data.get("data")
    skills = inner.get("skills") if isinstance(inner, dict) else data.get("skills")
    return skills if isinstance(skills, list) else None


def _cyrillic(phrase: str) -> bool:
    return any("\u0400" <= ch <= "\u04ff" for ch in phrase)


# What is done, not with what: a word that says nothing to a search that takes any one word of a phrase
_DOING = frozenset(matching.stem(w) for w in (
    "проверка", "проверить", "проверять", "анализ", "анализировать", "разбор", "разобрать", "создание", "создать",
    "создавать", "разработка", "разработать", "оформление", "оформить", "оформлять", "составление", "составить", "подготовка",
    "подготовить", "поиск", "найти", "работа", "работать", "обработка", "обработать", "написание", "написать", "писать",
    "генерация", "генератор", "генерировать", "редактирование", "редактировать", "редактор", "автоматизация",
    "автоматизировать", "настройка", "настроить", "управление", "управлять", "ведение", "помощь", "помощник", "инструмент",
    "сделать", "делать"))


def _telling(phrase: str) -> str:
    """The one word of a Russian phrase that names its subject ("договоров" of "проверка договоров"); empty when the
    phrase is not in Russian, or has none or several such words."""
    words = [w for w in re.findall(r"[^\W_]+", phrase.lower()) if w not in matching.STOPWORDS]
    words = [w for w in words if matching.stem(w) not in _DOING] if len(words) > 1 else words
    return words[0] if len(words) == 1 and _cyrillic(words[0]) else ""


def _asked(phrase: str) -> str:
    """What SkillsMP is asked for a phrase: the stem of the telling word of a Russian one, else the phrase."""
    return matching.stem(_telling(phrase)) or phrase


@register("skillsmp")
class SkillsMP:
    """``GET https://skillsmp.com/api/v1/skills/search?q=...``: a keyword search that SkillsMP allowed to this
    project by letter on 2026-12-27 (their robots.txt disallows ``/api/`` in general). Their terms: only searches
    that a user starts, no key, 10 requests a minute and 50 a day per address, a User-Agent with the project
    address, no bulk downloads, Retry-After kept, a stop on HTTP 403.

    So a search asks two of its phrases (``phrases``), an answer kept by the HTTP layer costs nothing, at most
    45 requests a day and 8 a minute are made (``uas_home()/cache/skillsmp_budget.json``, per UTC day; past
    them ``[]`` with a warning), and it is not asked for as long as they say after HTTP 429 (else for
    ``SKILLSMP_PAUSE[429]`` seconds) and for a day after 403, in later runs too (``skillsmp_stop.json`` beside it).

    Their search takes parts of words ("excel" gave logistics-exception-management) and orders by the stars of the
    repository, so a find is kept only when its own name or description holds every word of the phrase, as with
    SkillsLLM. It takes any one word of a phrase as well: "проверка договоров" gave 50 checkers of anything, and two of
    contracts. So of a Russian phrase its telling word is asked, by its stem ("договор": 50 of contracts). Copies of a skill in one repository (translations, folders of other apps) are one find."""

    id = "skillsmp"
    hosts = ("skillsmp.com",)

    def __init__(self, spec, http, gh, budget_path: Path | None = None, now=None, stop_path: Path | None = None):
        self.spec, self.http = spec, http
        self.warnings: list[dict] = []
        self._budget_path, self._now = budget_path, now
        self._pause = PauseMark(stop_path or uas_home() / "cache" / "skillsmp_stop.json", now, SKILLSMP_PAUSE)

    def budget(self) -> DailyBudget:
        return DailyBudget(self._budget_path or uas_home() / "cache" / "skillsmp_budget.json",
                           SKILLSMP_DAILY_BUDGET, self._now, SKILLSMP_PER_MINUTE)

    def phrases(self, queries: list[str]) -> list[str]:
        """Two phrases of a search: the first in Latin letters and a Russian one (their catalog has Russian skills,
        which only a Russian phrase finds); with one alphabet the first two. Of the Russian ones those with one
        telling word go first, and two that would ask the same are one."""
        russian = {_asked(q): q for q in reversed(sorted(filter(_cyrillic, queries), key=lambda q: not _telling(q)))}
        russian = list(russian.values())[::-1]
        latin = [q for q in queries if not _cyrillic(q)]
        return latin[:1] + russian[:1] if latin and russian else (latin or russian)[:2]

    def _answer(self, url: str) -> str | None:
        """Their answer: the one kept for the day, else a request within the limits (None and a warning past them)."""
        kept = self.http.cached_text(url) if hasattr(self.http, "cached_text") else None
        if kept is not None:
            return kept
        if self._pause.active():
            raise HttpError("SkillsMP refused a request a while ago: not asked until the pause is over", None, url)
        budget = self.budget()
        if not budget.take():
            self.warnings.append({"code": "source_partial", "source": self.id, "message": (
                "skillsmp: %d requests in the last minute are the most we make, this phrase was not asked"
                % SKILLSMP_PER_MINUTE)} if budget.minute_full else {
                    "code": "source_budget_exhausted", "source": self.id, "message": (
                        "skillsmp: the daily budget of %d requests is spent, it is asked again after 00:00 UTC"
                        % SKILLSMP_DAILY_BUDGET)})
            return None
        try:
            return self.http.get_text(url)
        except HttpError as e:
            status, asked = getattr(e, "status", None), getattr(e, "retry_after", None)
            if status == 429:
                self._pause.start(asked or SKILLSMP_PAUSE[429])
            elif status == 403:  # "stop on 403": never shorter than our own stop
                self._pause.start(SKILLSMP_PAUSE[403])
            raise

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        q = _query_text(query)
        if not q:
            return []
        url = skillsmp_url(_asked(q))
        text = self._answer(url)
        if text is None:
            return []
        data = _json_or_none(text)
        if _skillsmp_items(data) is None:
            raise HttpError("unexpected response", None, url)
        prepared, kept = matching.prepare(_telling(q) or q), {}
        for c in parse_skillsmp(data, MAX_ITEMS, self.id, self.hosts):
            name = [c.name, c.subpath.rsplit("/", 1)[-1]] if c.subpath else [c.name]
            _points, fields = matching.match(prepared, {"name": name, "description": c.description})
            if not fields:
                continue
            c.matched = [{"query": query, "field": f} for f in fields]
            key = (c.repo.lower(), c.name.lower())
            if key not in kept or _depth(c) < _depth(kept[key]):
                kept[key] = c  # a dict keeps the place of the first one
        return list(kept.values())[:limit]


def _depth(c: Candidate) -> tuple[int, int]:
    return c.subpath.count("/"), len(c.subpath)


def parse_skillsmp(data, limit: int, source_id: str = "skillsmp", hosts=("skillsmp.com",)) -> list[Candidate]:
    """The pure parser: ``data.skills[]{name, description, githubUrl, skillUrl, stars, updatedAt (unix)}``. Their
    ``githubUrl`` names the default branch of the repository."""
    out: list[Candidate] = []
    for item in (_skillsmp_items(data) or [])[:MAX_ITEMS]:
        if len(out) >= limit:
            break
        ref = _github_ref(item.get("githubUrl"), any_branch=True) if isinstance(item, dict) else None
        if ref is None:
            continue
        repo, sub = ref
        folder = sub.rsplit("/", 1)[-1]  # their names keep Latin letters only: a folder named in Russian was "python"
        c = sanitize_candidate(Candidate(
            name=_str(item.get("name")) if folder.isascii() else folder, kind="skill", repo=repo, subpath=sub,
            url=_str(item.get("skillUrl")),
            description=_str(item.get("description")), sources=[source_id], stars=item.get("stars"),
            updated_at=_unix_to_iso(item.get("updatedAt"))), hosts)
        if c is not None:
            out.append(c)
    return out


# ---- claude-plugins.dev ------------------------------------------------------------------------------
def claude_plugins_dev_url(base: str, query: str, limit: int) -> str:
    return "%s?%s" % (base, urllib.parse.urlencode([("q", query), ("limit", limit)]))


@register("claude_plugins_dev")
class ClaudePluginsDev:
    """Two requests: ``/api/search?q=`` (plugins) and ``/api/skills/search?q=`` (skills). One failing keeps
    the other and leaves a ``source_partial`` warning; both failing raises the first error."""

    id = "claude_plugins_dev"
    hosts = ("api.claude-plugins.dev",)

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
        for base, key, parse in ((CLAUDE_PLUGINS_DEV_PLUGINS, "plugins", parse_claude_plugins_dev_plugins),
                                 (CLAUDE_PLUGINS_DEV_SKILLS, "skills", parse_claude_plugins_dev_skills)):
            url = claude_plugins_dev_url(base, q, max(1, min(limit, 50)))
            try:
                data = _json_or_none(self.http.get_text(url))
                if not isinstance(data, dict) or not isinstance(data.get(key), list):
                    raise HttpError("unexpected response", None, url)
            except HttpError as e:
                failure = failure or e
                continue
            succeeded += 1
            found.extend(parse(data, limit, self.id, self.hosts))
        if failure is not None:
            if not succeeded:
                raise failure
            self.warnings.append({"code": "source_partial", "source": self.id,
                                  "message": "claude_plugins_dev: one of two requests failed, the list may be incomplete"})
        merged = merge(found)
        merged.sort(key=lambda c: -(c.stars or 0))
        return merged[:limit]


def parse_claude_plugins_dev_plugins(data, limit: int, source_id: str = "claude_plugins_dev",
                                     hosts=("api.claude-plugins.dev",)) -> list[Candidate]:
    """``plugins[]{name, gitUrl, description, stars, downloads, updatedAt}``: plugins."""
    items = data.get("plugins") if isinstance(data, dict) else None
    out: list[Candidate] = []
    for item in (items if isinstance(items, list) else [])[:MAX_ITEMS]:
        if len(out) >= limit:
            break
        ref = _github_ref(item.get("gitUrl")) if isinstance(item, dict) else None
        if ref is None:
            continue
        c = sanitize_candidate(Candidate(
            name=_str(item.get("name")), kind="plugin", repo=ref[0], subpath=ref[1],
            description=_str(item.get("description")), sources=[source_id], installs=item.get("downloads"),
            stars=item.get("stars"), updated_at=_str(item.get("updatedAt")) or None), hosts)
        if c is not None:
            out.append(c)
    return out


def parse_claude_plugins_dev_skills(data, limit: int, source_id: str = "claude_plugins_dev",
                                    hosts=("api.claude-plugins.dev",)) -> list[Candidate]:
    """``skills[]{name, sourceUrl, description, stars, installs, metadata{repoOwner, repoName, directoryPath}}``:
    skills. The folder comes from ``metadata`` when it is valid, else from ``sourceUrl``."""
    items = data.get("skills") if isinstance(data, dict) else None
    out: list[Candidate] = []
    for item in (items if isinstance(items, list) else [])[:MAX_ITEMS]:
        if len(out) >= limit:
            break
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        repo = normalize_repo("%s/%s" % (_str(meta.get("repoOwner")), _str(meta.get("repoName"))))
        sub = _str(meta.get("directoryPath")).strip("/")
        if repo is None or not valid_subpath(sub):
            ref = _github_ref(item.get("sourceUrl"))
            if ref is None:
                continue
            repo, sub = ref
        c = sanitize_candidate(Candidate(
            name=_str(item.get("name")), kind="skill", repo=repo, subpath=sub,
            description=_str(item.get("description")), sources=[source_id], installs=item.get("installs"),
            stars=item.get("stars"), updated_at=_str(item.get("updatedAt")) or None), hosts)
        if c is not None:
            out.append(c)
    return out


# ---- claudepluginhub ---------------------------------------------------------------------------------
def claudepluginhub_url(query: str) -> str:
    return "%s?%s" % (CLAUDEPLUGINHUB_API, urllib.parse.urlencode([("q", query)]))


@register("claudepluginhub")
class ClaudePluginHub:
    """``GET https://claudepluginhub.com/api/plugins?q=...`` -> ``items[]``. ``repositoryMismatch`` (the
    listing's repository is not the one the plugin names) is kept as ``flags["repository_mismatch"]`` and as a
    high ``third_party_risk``; ``hasBin`` as ``flags["has_bin"]`` (information: our own scan reports bin/)."""

    id = "claudepluginhub"
    hosts = ("claudepluginhub.com",)

    def __init__(self, spec, http, gh):
        self.spec, self.http = spec, http
        self.warnings: list[dict] = []

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        q = _query_text(query)
        if not q:
            return []
        url = claudepluginhub_url(q)
        return parse_claudepluginhub(_answer(self.http.get_text(url), url), limit, self.id, self.hosts)


def parse_claudepluginhub(data, limit: int, source_id: str = "claudepluginhub",
                          hosts=("claudepluginhub.com",)) -> list[Candidate]:
    out: list[Candidate] = []
    for item in (_items(data) or [])[:MAX_ITEMS]:
        if len(out) >= limit:
            break
        ref = _github_ref(item.get("repositoryUrl")) if isinstance(item, dict) else None
        if ref is None:
            continue
        flags: dict = {}
        if item.get("repositoryMismatch") is True:
            flags["repository_mismatch"] = True
            flags["third_party_risk"] = ["%s:high" % source_id]
        if item.get("hasBin") is True:
            flags["has_bin"] = True
        if item.get("isVerifiedOrg") is True:
            flags["verified_org"] = True  # information only, never a verdict
        slug = _str(item.get("slug"))
        c = sanitize_candidate(Candidate(
            name=_str(item.get("displayName")) or _str(item.get("name")), kind="plugin", repo=ref[0],
            subpath=ref[1], url="https://claudepluginhub.com/plugins/" + urllib.parse.quote(slug, safe="") if slug else "",
            description=_str(item.get("description")), sources=[source_id], installs=item.get("installCount"),
            stars=item.get("starCount"), updated_at=_str(item.get("lastCommitDate")) or None, flags=flags), hosts)
        if c is not None:
            out.append(c)
    return out


# ---- SkillsLLM ---------------------------------------------------------------------------------------
def skillsllm_url(query: str, limit: int) -> str:
    return "%s?%s" % (SKILLSLLM_API, urllib.parse.urlencode(
        [("q", query), ("limit", max(1, min(limit, SKILLSLLM_MAX_RESULTS)))], quote_via=urllib.parse.quote))


class PauseMark:
    """A pause kept in a JSON file for later runs: ``{"until": "<ISO time>"}``. A file that cannot be read, is
    not what we wrote, or names a time further away than the longest of ``pauses`` counts as a pause of
    ``pauses[429]`` from now and is rewritten so: a damaged file neither stops the source for good nor
    lets a source that refused us be asked at once. The file is replaced atomically."""

    def __init__(self, path: Path, now=None, pauses: dict[int, int] = SKILLSLLM_PAUSE):
        self.path, self.pauses = Path(path), pauses
        self._now = now or (lambda: datetime.now(timezone.utc))

    def active(self) -> bool:
        now = self._now()
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return False
        except OSError:
            return True
        try:
            doc = json.loads(raw.decode("utf-8"))
            until = parse_time(doc.get("until")) if isinstance(doc, dict) else None
        except (ValueError, UnicodeDecodeError, RecursionError):
            until = None
        if until is None or until - now > timedelta(seconds=max(self.pauses.values()) + 60):
            self.start(self.pauses[429])
            return True
        return now < until

    def start(self, seconds: float) -> None:
        tmp = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".pause-", suffix=".tmp", dir=str(self.path.parent))
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                json.dump({"until": (self._now() + timedelta(seconds=seconds)).isoformat()}, fh)
            os.replace(tmp, self.path)
        except OSError:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass


@register("skillsllm")
class SkillsLlm:
    """``GET https://discover.skillsllm.com/api/v1/search?q=...&limit=...``: SkillsLLM's Discover API, which
    SkillsLLM offered to us on 2026-12-14 (no key; 30 requests a minute per address; a search asks it once per
    phrase, at most 6, and the day cache of the HTTP layer answers a repeated one). After HTTP 429 or 403 it is
    not asked for ``SKILLSLLM_PAUSE`` seconds, in later runs too (``uas_home()/cache/skillsllm_stop.json``).
    Their old ``skillsllm.com/api/skills`` is never asked: its robots.txt disallows it.

    Their search takes any one word of the phrase (category run of 2026-12-17: a music player for "linux server
    administration", every "api" repository for "vk api"), so a find is kept only when its own name or
    description holds the whole phrase (``matching.match``), and ``matched`` names that field."""

    id = "skillsllm"
    hosts = ("skillsllm.com",)

    def __init__(self, spec, http, gh, stop_path: Path | None = None, now=None):
        self.spec, self.http = spec, http
        self.warnings: list[dict] = []
        self._pause = PauseMark(stop_path or uas_home() / "cache" / "skillsllm_stop.json", now)

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        q = _query_text(query)
        if not q:
            return []
        url = skillsllm_url(q, limit)
        kept_text = None
        if self._pause.active():
            # 1.1.4 (full run of 1.1.3): the rating of a skill, read minutes before, was gone in the pause
            kept_text = self.http.cached_text(url) if hasattr(self.http, "cached_text") else None
            if kept_text is None:
                raise HttpError("SkillsLLM refused a request a short while ago: not asked until the pause is over",
                                None, url)
        try:
            data = _json_or_none(self.http.get_text(url) if kept_text is None else kept_text)
        except HttpError as e:
            if getattr(e, "status", None) in SKILLSLLM_PAUSE:
                self._pause.start(SKILLSLLM_PAUSE[e.status])
            raise
        if _skillsllm_items(data) is None:
            raise HttpError("unexpected response", None, url)
        prepared, kept = matching.prepare(q), []
        for c in parse_skillsllm(data, MAX_ITEMS, self.id, self.hosts):
            name = [c.name, c.subpath.rsplit("/", 1)[-1]] if c.subpath else [c.name]
            _points, fields = matching.match(prepared, {"name": name, "keywords": c.categories,
                                                       "description": c.description})
            if fields:
                c.matched = [{"query": query, "field": f} for f in fields]
                kept.append(c)
        return kept[:limit]


def _skillsllm_items(data):
    """The list ``skills[]`` of a Discover answer; None for another shape."""
    skills = data.get("skills") if isinstance(data, dict) else None
    return skills if isinstance(skills, list) else None


def _skillsllm_page(item: dict) -> str:
    """Their page of the entry (``skillsllm.com/skill/<slug>``) from ``skillsllmUrl`` or ``slug``; empty when
    neither is such a page with a plain slug."""
    url = item.get("skillsllmUrl")
    slug = url[len(SKILLSLLM_PAGE):] if isinstance(url, str) and url.startswith(SKILLSLLM_PAGE) else item.get("slug")
    if not isinstance(slug, str) or len(slug) > 60 or not _SKILLSLLM_SLUG.match(slug):
        return ""
    return SKILLSLLM_PAGE + slug


def _skillsllm_status(value) -> tuple[str, str] | None:
    """``(their word in capitals, our level)`` for a status word we know that says something, else None."""
    if not isinstance(value, str) or len(value) > 40:
        return None
    word = value.strip().lower()
    level = _SKILLSLLM_STATUS[word] if word in _SKILLSLLM_STATUS else RISK_LEVELS.get(word)
    return (word.upper(), level) if level else None


def _scan_date(value) -> str:
    stamp = parse_time(value) if isinstance(value, str) and len(value) <= 40 else None
    return stamp.astimezone(timezone.utc).strftime("%Y-%m-%d") if stamp else ""


def parse_skillsllm(data, limit: int, source_id: str = "skillsllm", hosts=("skillsllm.com",)) -> list[Candidate]:
    """The pure parser of a Discover answer: ``skills[]{slug, name, description, repoUrl, skillsllmUrl, stars,
    category, securityStatus, lastSecurityCheck}``. Entries are whole repositories, MCP servers among them: what
    a repository holds is for the scan to say. ``url`` and ``flags.skillsllm_page`` are their page (each result
    links to it, by their terms; the flag outlives a merge); a status that says something adds
    ``third_party_risk`` and ``skillsllm_scan`` (their word and the date of their scan: "FAILED, 2026-11-11")."""
    out: list[Candidate] = []
    for item in (_skillsllm_items(data) or [])[:MAX_ITEMS]:
        if len(out) >= limit:
            break
        if not isinstance(item, dict):
            continue
        ref = _github_ref(item.get("repoUrl"))
        if ref is None:
            continue
        page = _skillsllm_page(item)
        flags = {"skillsllm_page": page} if page else {}
        status = _skillsllm_status(item.get("securityStatus"))
        if status is not None:
            date = _scan_date(item.get("lastSecurityCheck"))
            flags["third_party_risk"] = ["%s:%s" % (source_id, status[1])]
            flags["skillsllm_scan"] = "%s, %s" % (status[0], date) if date else status[0]
        c = sanitize_candidate(Candidate(
            name=_str(item.get("name")), kind="skill", repo=ref[0], subpath=ref[1], url=page,
            description=_str(item.get("description")), sources=[source_id], stars=item.get("stars"),
            flags=flags), hosts)
        if c is not None:
            out.append(c)
    return out


# ---- HOL ---------------------------------------------------------------------------------------------
def hol_url(query: str) -> str:
    return "%s?%s" % (HOL_API, urllib.parse.urlencode([("q", query)]))


@register("hol")
class Hol:
    """``GET https://hol.org/registry/api/v1/search?q=...`` -> ``hits[]``. The registry lists agents and MCP
    servers; only a hit whose ``metadata.type`` says ``skill`` or ``plugin`` and that names a GitHub repository
    is a candidate (in three probes there was none, so the source is off)."""

    id = "hol"
    hosts = ()

    def __init__(self, spec, http, gh):
        self.spec, self.http = spec, http
        self.warnings: list[dict] = []

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        q = _query_text(query)
        if not q:
            return []
        url = hol_url(q)
        data = _json_or_none(self.http.get_text(url))
        if not isinstance(data, dict) or not isinstance(data.get("hits"), list):
            raise HttpError("unexpected response", None, url)
        return parse_hol(data, limit, self.id, self.hosts)


def parse_hol(data, limit: int, source_id: str = "hol", hosts=()) -> list[Candidate]:
    hits = data.get("hits") if isinstance(data, dict) else None
    out: list[Candidate] = []
    for item in (hits if isinstance(hits, list) else [])[:MAX_ITEMS]:
        if len(out) >= limit:
            break
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        endpoints = item.get("endpoints") if isinstance(item.get("endpoints"), dict) else {}
        kind = _kind(meta.get("type"), None)
        ref = next((r for r in (_github_ref(v) for v in (endpoints.get("repository"), meta.get("repository"))) if r), None)
        if kind is None or ref is None:
            continue
        c = sanitize_candidate(Candidate(
            name=_str(item.get("name")), kind=kind, repo=ref[0], subpath=ref[1],
            description=_str(item.get("description")), sources=[source_id]), hosts)
        if c is not None:
            out.append(c)
    return out


# ---- third-party security signals ---------------------------------------------------------------------
def risk_level(value) -> str | None:
    """The level word of a rating (``low``, ``medium``, ``high``, ``critical`` or ``malicious``), or None
    when it is not a string we know. "safe" and "verified" are not levels: they say nothing."""
    if not isinstance(value, str) or len(value) > 40:
        return None
    return RISK_LEVELS.get(value.strip().lower())


def audit_ratings(data) -> list[tuple[str, str, str]]:
    """``(skill, auditor, level)`` for every object with a string ``risk`` key in a skills.sh audit answer
    (``{skill: {auditor: {"risk": ...}}}`` today). The walk is iterative and bounded in depth, in objects
    and in children per object, so a hostile answer cannot cost time or memory. A ``risk`` that is not a
    string, or is not a level we know, is skipped."""
    out: list[tuple[str, str, str]] = []
    stack = [(data, ())]
    seen = 0
    while stack and seen < AUDIT_MAX_OBJECTS:
        node, path = stack.pop()
        seen += 1
        if isinstance(node, dict):
            if "risk" in node:
                level = risk_level(node["risk"])
                if level is not None:
                    out.append((path[0] if path else "", path[1] if len(path) > 1 else "", level))
            children = [(v, path + (k if isinstance(k, str) else "",)) for k, v in list(node.items())[:AUDIT_MAX_PER_NODE]
                        if isinstance(v, (dict, list))]
        elif isinstance(node, list):
            children = [(v, path) for v in node[:AUDIT_MAX_PER_NODE] if isinstance(v, (dict, list))]
        else:
            continue
        if len(path) < AUDIT_MAX_DEPTH:
            stack.extend(children)
    return out


def _auditor_id(raw: str) -> str:
    """A stable id for one auditor key: the key in lower case when it is a plain word, else ``x`` and a short
    hash of the raw key, so two different keys are never one service (R34)."""
    low = raw.strip().lower()
    if _AUDITOR.match(low):
        return low
    return "x" + hashlib.sha1(low.encode("utf-8", "replace")).hexdigest()[:10]


def audit_url(repo: str, names: list[str]) -> str:
    return "%s?%s" % (SKILLS_SH_AUDIT, urllib.parse.urlencode([("source", repo), ("skills", ",".join(names))]))


def clean_skill_names(names) -> list[str]:
    """The names that are safe to put into a request: ``[A-Za-z0-9._-]`` up to 64 characters, no
    duplicates, at most ``MAX_SKILL_NAMES``."""
    out: list[str] = []
    for n in names if isinstance(names, (list, tuple)) else []:
        if isinstance(n, str) and _SKILL_NAME.match(n) and n not in out:
            out.append(n)
        if len(out) >= MAX_SKILL_NAMES:
            break
    return out


def parse_risk_flags(flags) -> list[tuple[str, str]]:
    """``(source, level)`` from ``flags["third_party_risk"]``, a list of ``"<source>:<level>"``. Anything
    else in the list is skipped."""
    items = flags.get("third_party_risk") if isinstance(flags, dict) else None
    out = []
    for item in items if isinstance(items, list) else []:
        source, _sep, level = item.partition(":") if isinstance(item, str) else ("", "", "")
        if _SOURCE_ID.match(source) and level in ("low", "medium", "high", "critical", "malicious"):
            out.append((source, level))
    return out


_SEVERITY = {"high": Severity.HIGH, "critical": Severity.CRITICAL, "malicious": Severity.CRITICAL}
_RULE = {"high": "UAS-EXT-001", "critical": "UAS-EXT-002", "malicious": "UAS-EXT-002"}


def _rating_finding(source: str, level: str, subject: str = "", service: str | None = None) -> Finding | None:
    """A finding for a ``high`` or ``critical`` rating; None for everything else (ruling R28). ``service`` is
    the structured identity of who said it (R34); the verdict counts distinct services, never message text."""
    if level not in _SEVERITY:
        return None
    return Finding(_RULE[level], _SEVERITY[level], "third_party",
                   "%s rates this %s as %s risk" % (source, "skill" if source != "claudepluginhub" else "plugin",
                                                    "high" if level == "high" else "very high")
                   + (" and calls it malicious" if level == "malicious" else ""),
                   evidence=clean_text(subject, 120),
                   rating={"service": service or source, "level": "critical" if level == "malicious" else level,
                           "malicious": level == "malicious"})


def third_party_findings(repo: str, skill_names, http, *, specs=None, warnings: list | None = None) -> list[Finding]:
    """What other services say about ``repo`` (``owner/repo``) and its skills, as findings.

    Only ``high`` becomes a high finding and only ``critical`` a critical one; nothing else is reported,
    so these ratings can raise a verdict and never lower it. Sources: the skills.sh audit (needs skill
    names), skillselion ``riskLevel``, SkillsLLM ``securityStatus`` and claudepluginhub ``repositoryMismatch``.
    A source that is off in ``sources.json`` (robots.txt, ``enabled: false``) is not asked. ``hasBin`` is not
    a finding: the scanner already reports a bin/ folder as an autorun component. A lookup that fails
    (network, a wrong answer) adds one ``third_party_lookup_failed`` entry (``third_party_not_asked`` when ``http``
    gives kept answers only) to ``warnings`` (when it is a
    list) and never raises. Only GET requests are made, with the repository and skill names."""
    repo = normalize_repo(repo)
    if repo is None:
        return []
    names = clean_skill_names(skill_names)
    try:
        spec_by_id = {s.id: s for s in (specs if specs is not None else load_sources()) if s.enabled}
    except Exception:
        return []
    enabled = set(spec_by_id)
    findings: list[Finding] = []

    def failed(source: str, e: Exception) -> None:
        if isinstance(warnings, list) and not any(w.get("source") == source for w in warnings):
            if isinstance(e, NotAsked):
                warnings.append({"code": NOT_ASKED, "source": source, "message": "%s: not asked yet" % source})
                return
            status = getattr(e, "status", None)
            warnings.append({"code": LOOKUP_WARNING, "source": source, "message": (
                "%s: the security rating could not be read (%s%s)" % (
                    source, type(e).__name__, ", HTTP %d" % status if isinstance(status, int) else ""))})

    if "skills_sh_audit" in enabled and names:
        try:
            # the same request path as the catalog: the site's robots.txt read live and obeyed, no denied
            # path, no redirect followed (a 30x fails)
            if not site_allows(robots_rules(http), urllib.parse.urlsplit(SKILLS_SH_AUDIT).path):
                raise HttpError("robots.txt of skills.sh disallows the audit path", None, SKILLS_SH_AUDIT)
            body = skills_sh_get(http, audit_url(repo, names), allow_query=True, max_bytes=AUDIT_MAX_BYTES)
            data = _json_or_none(body.decode("utf-8", errors="replace"))
            if not isinstance(data, dict):
                raise HttpError("unexpected response", None, SKILLS_SH_AUDIT)
            seen = set()
            for skill, auditor, level in audit_ratings(data):
                auditor = _auditor_id(auditor)
                key = (skill, auditor, level)
                if level not in _SEVERITY or key in seen or len(seen) >= AUDIT_MAX_FINDINGS:
                    continue
                seen.add(key)
                f = _rating_finding("skills.sh audit (%s)" % auditor, level, skill if skill in names else "",
                                    service="skills_sh_audit/%s" % auditor)
                if f is not None:
                    findings.append(f)
        except Exception as e:
            failed("skills_sh_audit", e)

    short = repo.split("/")[1]
    catalogs = {"skillselion": Skillselion, "skillsllm": SkillsLlm, "claudepluginhub": ClaudePluginHub}
    for source in RATING_SOURCES:
        provider_cls = catalogs.get(source)
        if provider_cls is None or source not in enabled:
            continue
        try:
            for c in provider_cls(spec_by_id[source], http, None).search(short, 50):
                if c.repo.lower() != repo.lower():
                    continue
                if c.subpath and names and c.subpath.rsplit("/", 1)[-1] not in names:
                    continue  # another skill of the same repository
                for src, level in parse_risk_flags(c.flags):
                    label = src
                    if src == "skillsllm":  # their terms: their status is "SkillsLLM catalog scan", with its date
                        scan = c.flags.get("skillsllm_scan")
                        label = "SkillsLLM catalog scan" + (" (%s)" % own_scan_words(scan)
                                                            if isinstance(scan, str) and scan else "")
                    # full run of 1.0.3: an entry named as the repository is about the repository, not one skill
                    subject = c.name if c.subpath or (c.name or "").lower() != short.lower() else ""
                    f = _rating_finding(label, level, subject, service=src) if src != "claudepluginhub" else None
                    if f is not None:  # claudepluginhub's own high rating is the mismatch finding below
                        findings.append(f)
                if c.flags.get("repository_mismatch") is True:
                    findings.append(Finding(
                        "UAS-EXT-003", Severity.HIGH, "third_party",
                        "claudepluginhub reports that the plugin's repository does not match the listing",
                        evidence=clean_text(c.name, 120)))
        except Exception as e:
            failed(source, e)
    return _dedupe(findings)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        key = (f.rule, f.message, f.evidence, (f.rating or {}).get("service"))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def skill_names_from_paths(paths, subpath: str = "", root_name: str = "") -> list[str]:
    """Skill folder names from the relative paths of a repository (``skills/<name>/SKILL.md``,
    ``<name>/SKILL.md``), plus the last segment of ``subpath`` and, for a SKILL.md at the root, the
    repository name (``root_name``): what to ask the audit about."""
    names = [subpath.rsplit("/", 1)[-1]] if subpath else []
    for p in paths:
        parts = p.split("/") if isinstance(p, str) else []
        if parts == ["SKILL.md"] and root_name:
            names.append(root_name)
        elif len(parts) >= 2 and parts[-1] == "SKILL.md":
            names.append(parts[-2])
        if len(names) > 200:
            break
    return clean_skill_names(names)
