"""Main sources: skills.sh and GitHub topic search.

A provider only reads: it asks its catalog for the user's query and turns the answer into
Candidates, every one passed through ``sanitize_candidate`` (a catalog is a stranger). An empty or
unreadable answer gives an empty list; a failed request raises ``HttpError`` for ``run_search`` to
report as a missing source.
"""
from __future__ import annotations

import json
import urllib.parse

from ..http import HttpError, RateLimited
from ..models import Candidate
from . import RATE_LIMIT_HINT, merge
from .registry import clean_text, register, sanitize_candidate, valid_repo

SKILLS_SH_API = "https://skills.sh/api/search"
GITHUB_TOPICS = (("claude-skills", "skill"), ("agent-skills", "skill"), ("claude-code-plugin", "plugin"))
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
    """``GET https://skills.sh/api/search?q=...`` -> ``skills[]{source, skillId, name, installs}``."""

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
        if (not isinstance(item, dict) or not valid_repo(item.get("source"))
                or not isinstance(item.get("skillId"), str)):
            continue
        repo, skill = item["source"], item["skillId"]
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


@register("github")
class GitHubSearch:
    """Three topic searches (`"<q>" topic:...`) through ``GitHub.search_repos``, most starred first.
    Archived repositories stay in the list with ``flags["archived"]`` (the score takes 2 points off)."""

    id = "github"
    hosts = ()  # github.com is known to everyone

    def __init__(self, spec, http, gh):
        self.spec, self.http, self.gh = spec, http, gh
        # The Provider protocol returns only a list, so a partial failure is reported through this
        # attribute: ``run_search`` reads it right after each ``search`` call (warning dicts).
        self.warnings: list[dict] = []

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        phrase = _github_query(query)
        if not phrase:
            return []
        found: list[Candidate] = []
        failure: HttpError | None = None
        succeeded = 0
        for topic, kind in GITHUB_TOPICS:
            try:
                items = self.gh.search_repos('"%s" topic:%s' % (phrase, topic), per_page=limit, sort="stars")
            except (ValueError, RecursionError):  # an unreadable body: nothing from this topic
                continue
            except HttpError as e:  # one topic failing keeps what the others found
                failure = failure or e
                if isinstance(e, RateLimited):
                    break  # the limit is shared: asking again only wastes requests
                continue
            succeeded += 1
            for item in items:
                c = self._candidate(item, kind)
                if c is not None:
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

    def _candidate(self, item, kind: str) -> Candidate | None:
        repo = item.get("full_name")
        if not valid_repo(repo):
            return None
        flags = {"archived": item["archived"]} if isinstance(item.get("archived"), bool) else {}
        return sanitize_candidate(Candidate(
            name=item.get("name") if isinstance(item.get("name"), str) else repo.split("/")[1], kind=kind,
            repo=repo, url=item.get("html_url"), description=item.get("description"), sources=[self.id],
            stars=item.get("stargazers_count"), updated_at=item.get("pushed_at"), flags=flags), self.hosts)
