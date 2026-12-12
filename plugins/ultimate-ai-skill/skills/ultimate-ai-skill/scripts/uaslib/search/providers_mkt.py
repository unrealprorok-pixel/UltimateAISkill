"""Community marketplaces, the sickn33 skills index and the curated lists.

Everything read here is a stranger's file (spec 6.5). A marketplace is only a way to find a GitHub
repository: a plugin's ``source`` is turned into ``(owner/repo, subpath)`` by the strict rules below
or the entry is dropped, and the text fields reach the user only through ``sanitize_candidate``.
Nothing here ever sets ``official`` or ``quick_check``: a community marketplace is never official,
not even ``anthropics/claude-plugins-community`` (a mirror whose plugins passed automatic checks).

Files are read from ``raw.githubusercontent.com`` through ``Http`` (a day of cache, a byte cap, no
token: the token goes only to api.github.com). That host serves no robots.txt (404, checked
2026-12-01), so GitHub's raw host has no crawl policy that applies to a single file read.
"""
from __future__ import annotations

import re
import urllib.parse

from ..http import HttpError
from ..models import Candidate
from . import matching
from .providers_main import _github_ref, _json_or_none, _query_text, _risk, _str
from .registry import normalize_repo, register, sanitize_candidate, valid_repo, valid_subpath

RAW_HOST = "https://raw.githubusercontent.com"
MARKETPLACE_MAX_BYTES = 10_000_000  # the largest real file is 2.5 MB (sickn33's index)
README_MAX_BYTES = 2_000_000  # the largest real README is 250 KB
MAX_ENTRIES = 20_000  # entries read from one file (the biggest has 3,200)
MAX_LINKS = 20_000  # links read from one README
CODEX_MARKETPLACES = frozenset({"hashgraph-online/awesome-ai-plugins"})  # .agents/plugins/marketplace.json
MARKETPLACE_IDS = (
    "mkt_claude_plugins_community", "mkt_wshobson_agents", "mkt_alirezarezvani_claude_skills",
    "mkt_trailofbits_skills", "mkt_jeremylongshore_tons_of_skills", "mkt_obra_superpowers",
    "mkt_hashgraph_awesome_ai_plugins",
)
# A marketplace an app's own team keeps: a place in it counts like a place in a curated list (the stars of a
# collection say nothing about one entry, see popularity)
APP_MARKETPLACES = ("mkt_kilo",)
SICKN33_ID = "mkt_sickn33_agentic_awesome_skills"
HOSTS = ("raw.githubusercontent.com",)


# ---- addresses ------------------------------------------------------------------------------------
def _checked(repo) -> str:
    if not valid_repo(repo):
        raise ValueError("not an owner/repo name")
    return repo


def marketplace_url(repo: str, codex: bool = False) -> str:
    """The marketplace file of ``repo`` on the raw host; ValueError unless ``repo`` is a valid owner/repo."""
    where = ".agents/plugins/marketplace.json" if codex else ".claude-plugin/marketplace.json"
    return "%s/%s/HEAD/%s" % (RAW_HOST, _checked(repo), where)


def sickn33_index_url(repo: str) -> str:
    return "%s/%s/HEAD/skills_index.json" % (RAW_HOST, _checked(repo))


def curated_readme_url(repo: str) -> str:
    return "%s/%s/HEAD/README.md" % (RAW_HOST, _checked(repo))


def _spec_repo(url) -> str:
    """``owner/repo`` of a source's page ``https://github.com/<owner>/<repo>`` (exactly those two
    segments); ValueError for anything else."""
    parts = urllib.parse.urlsplit(url) if isinstance(url, str) else None
    if parts is None or parts.scheme != "https" or (parts.hostname or "").lower() not in ("github.com", "www.github.com"):
        raise ValueError("not a github.com repository address")
    segments = [x for x in parts.path.split("/") if x]
    if len(segments) != 2 or parts.path.rstrip("/").count("/") != 2:
        raise ValueError("not a github.com repository address")
    return _checked("/".join(segments))


# ---- plugin source -> (repo, subpath) -------------------------------------------------------------
def _folder(value, *, need_dot_slash: bool) -> str | None:
    """A folder inside a repository as a clean relative path (``""`` is the root), or None.

    ``./plugins/x`` and ``plugins/x/`` become ``plugins/x``. Parent steps, ``.`` in the middle, empty
    segments, absolute paths, backslashes, odd characters and over-long paths give None (``valid_subpath``).
    A string ``source`` must start with ``./`` (or be ``.``): anything else is not a path."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if need_dot_slash and text != "." and not text.startswith("./"):
        return None
    if text == ".":
        return ""
    if text.startswith("./"):
        text = text[2:]
    if text.endswith("/"):
        text = text[:-1]
    return text if valid_subpath(text) else None


def _whole_repo(value) -> str | None:
    """The repository of a github.com address or ``owner/repo`` that names a whole repository."""
    ref = _github_ref(value)
    return ref[0] if ref and ref[1] == "" else None


def _source_location(entry: dict, repo: str, codex: bool) -> tuple[str, str] | None:
    """Where a marketplace entry's plugin lives, or None (the entry is skipped).

    - ``"./plugins/x"``: that folder of the marketplace's own repository.
    - ``{"source": "github", "repo": "a/b"[, "path": ...]}``: that repository (the ``ref`` is ignored:
      what is fetched later is scanned and pinned to a commit anyway).
    - ``{"source": "git-subdir", "url": ..., "path": ...}`` and ``{"source": "url", "url": ...}``: only
      when the address is ``owner/repo`` or on github.com (``_github_ref``); other hosts are skipped.
    - ``{"source": "local", "path": ...}`` (Codex): a folder of the marketplace's own repository.
    - ``npm``, ``pip``, ``archive``, ``command`` and everything else: skipped.
    - Codex marketplaces that give ``owner`` and ``repo`` fields (HOL): that repository. The string
      ``source`` of such a file is a label, not a path, and is not read."""
    source = entry.get("source")
    if codex and isinstance(entry.get("owner"), str) and isinstance(entry.get("repo"), str):
        full = normalize_repo("%s/%s" % (entry["owner"], entry["repo"]))
        if full is not None:
            return full, ""
    if isinstance(source, str):
        sub = _folder(source, need_dot_slash=True)
        return None if sub is None else (repo, sub)
    if not isinstance(source, dict):
        return None
    kind = source.get("source")
    if kind == "local":
        sub = _folder(source.get("path"), need_dot_slash=False)
        return None if not isinstance(source.get("path"), str) or sub is None else (repo, sub)
    if kind == "github":
        target = normalize_repo(source.get("repo"))
        if target is None:
            return None
        sub = _folder(source["path"], need_dot_slash=False) if "path" in source else ""
        return None if sub is None else (target, sub)
    if kind == "git-subdir":
        target = _whole_repo(source.get("url"))
        sub = _folder(source["path"], need_dot_slash=False) if "path" in source else ""
        return None if target is None or sub is None else (target, sub)
    if kind == "url":
        target = _whole_repo(source.get("url"))
        return None if target is None else (target, "")
    return None


# ---- matching -------------------------------------------------------------------------------------
def _words(query) -> list[str]:
    return _query_text(query).lower().split()[:8]


def _keywords(entry: dict) -> str:
    out = []
    for key in ("keywords", "tags"):
        value = entry.get(key)
        if isinstance(value, list):
            out += [v for v in value[:30] if isinstance(v, str)]
    return " ".join(out)[:500]


def _points(prepared, name: str, category: str, desc: str, keys: str) -> tuple[float, list[str]]:
    """``(points, matched fields)`` by meaning (``matching``): every word of the phrase, or a synonym, in
    the name (3), the category or keywords (2) or the description (1); ``(0.0, [])`` otherwise."""
    return matching.match(prepared, {"name": name, "keywords": [category, keys], "description": desc})


def _finish(scored: list, limit: int) -> list[Candidate]:
    """Best first (ties by name, then place: the same order on every run), one entry per place."""
    scored.sort(key=lambda t: (-t[0], t[1].name.lower(), t[1].repo.lower(), t[1].subpath))
    out, seen = [], set()
    for _points_, c in scored:
        key = (c.repo.lower(), c.subpath.lower())
        if key not in seen and len(out) < limit:
            seen.add(key)
            out.append(c)
    return out


def _candidate(entry: dict, repo: str, sub: str, kind: str, source_id: str, market: str, flags=None,
               matched=()) -> Candidate | None:
    category = _str(entry.get("category"))
    where = "https://github.com/%s%s" % (repo, "/tree/HEAD/" + sub if sub else "")
    return sanitize_candidate(Candidate(
        name=_str(entry.get("name")) or _str(entry.get("displayName")), kind=kind, repo=repo, subpath=sub, url=where,
        description=_str(entry.get("description"))[:2000], sources=[source_id],
        categories=[category] if category else [],
        flags=dict(flags or {}, community_marketplace=market), matched=list(matched)), HOSTS)


# HOL's "ecosystems": what each of them is here. The others (MCP servers, other programs) are not installed here.
ECOSYSTEMS = {"codex": "codex", "claude-code": "claude", "agent-skills": "skill", "deepseek-harness": "dsh"}


def _ecosystem_formats(entry) -> list:
    """The formats of an entry of a Codex marketplace; [] when it names only ecosystems we cannot use."""
    named = entry.get("ecosystems")
    if not isinstance(named, list) or not named:
        return ["codex"]
    return list(dict.fromkeys(ECOSYSTEMS[e] for e in named if isinstance(e, str) and e in ECOSYSTEMS))


# ---- marketplace.json -----------------------------------------------------------------------------
def _plugins(data):
    """The ``plugins`` list of a marketplace file, or None when the shape is something else."""
    plugins = data.get("plugins") if isinstance(data, dict) else None
    return plugins if isinstance(plugins, list) else None


def parse_marketplace(data, query: str, limit: int, source_id: str, market: str, codex: bool = False) -> list[Candidate]:
    """The pure parser and the local search over one marketplace file; anything odd gives ``[]``."""
    prepared = matching.prepare(_query_text(query))
    plugins = _plugins(data)
    if prepared is None or plugins is None or not valid_repo(market):
        return []
    scored = []
    for entry in plugins[:MAX_ENTRIES]:
        if not isinstance(entry, dict):
            continue
        name, category = _str(entry.get("name")), _str(entry.get("category"))
        pts, fields = _points(prepared, name, category, _str(entry.get("description"))[:2000], _keywords(entry))
        if not pts:
            continue
        policy = entry.get("policy")
        if isinstance(policy, dict) and policy.get("installation") == "NOT_AVAILABLE":
            continue  # the Codex marketplace says it cannot be installed
        where = _source_location(entry, market, codex)
        formats = _ecosystem_formats(entry) if codex else []
        if where is None or codex and not formats:
            continue
        c = _candidate(entry, where[0], where[1], "skill" if formats == ["skill"] else "plugin", source_id, market,
                       matched=[{"query": query, "field": f} for f in fields])
        if c is not None:
            c.formats = formats
            scored.append((pts, c))
    return _finish(scored, limit)


class MarketplaceProvider:
    """One community marketplace: ``<repo>/.claude-plugin/marketplace.json`` (for HOL's repository
    ``.agents/plugins/marketplace.json``, the Codex format), read through ``Http`` (a day of cache)
    with a byte cap and parsed once per instance. A file that is not a marketplace (not JSON, no
    ``plugins`` list) raises HttpError, so a changed layout is a missing source and not "no results"."""

    hosts = HOSTS

    def __init__(self, spec, http, gh):
        self.spec, self.http = spec, http
        self.id = spec.id
        self.repo = _spec_repo(spec.url)
        self.codex = self.repo.lower() in CODEX_MARKETPLACES
        self.url = marketplace_url(self.repo, self.codex)
        self.warnings: list[dict] = []
        self._data = None

    def _load(self):
        if self._data is None:
            data = _json_or_none(self.http.get_text(self.url, max_bytes=MARKETPLACE_MAX_BYTES))
            if _plugins(data) is None:
                raise HttpError("unexpected response", None, self.url)
            self._data = data
        return self._data

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        if not _words(query):
            return []
        return parse_marketplace(self._load(), query, limit, self.id, self.repo, self.codex)


# ---- sickn33's skills_index.json ------------------------------------------------------------------
def _index_entries(data):
    if isinstance(data, list):
        return data
    skills = data.get("skills") if isinstance(data, dict) else None
    return skills if isinstance(skills, list) else None


def parse_sickn33_index(data, query: str, limit: int, source_id: str, market: str) -> list[Candidate]:
    """``skills_index.json``: a list of ``{id, path, category, name, description, risk, tags}`` whose
    ``path`` is a folder of the repository itself. ``category`` becomes ``categories``; the index's own
    ``risk`` word is kept as ``third_party_risk`` information (it can only raise caution)."""
    prepared = matching.prepare(_query_text(query))
    entries = _index_entries(data)
    if prepared is None or entries is None or not valid_repo(market):
        return []
    scored = []
    for entry in entries[:MAX_ENTRIES]:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            continue
        name, category = (_str(entry.get("name")) or _str(entry.get("id"))), _str(entry.get("category"))
        pts, fields = _points(prepared, name, category, _str(entry.get("description"))[:2000], _keywords(entry))
        sub = _folder(entry["path"], need_dot_slash=False)
        if not pts or not sub:  # an empty path would be the whole repository, not one skill
            continue
        risk = _risk(source_id, entry.get("risk"))
        c = _candidate(dict(entry, name=_str(entry.get("name")) or _str(entry.get("id"))), market, sub, "skill",
                       source_id, market, {"third_party_risk": risk} if risk else None,
                       matched=[{"query": query, "field": f} for f in fields])
        if c is not None:
            scored.append((pts, c))
    return _finish(scored, limit)


class Sickn33Provider:
    """``skills_index.json`` in the repository root. When the index is gone (404) the provider behaves
    as ``MarketplaceProvider`` for the same repository, and keeps that choice for the rest of the run.
    Any other failure is the source's failure."""

    hosts = HOSTS

    def __init__(self, spec, http, gh):
        self.spec, self.http, self.gh = spec, http, gh
        self.id = spec.id
        self.repo = _spec_repo(spec.url)
        self.url = sickn33_index_url(self.repo)
        self.warnings: list[dict] = []
        self._data = None
        self._fallback: MarketplaceProvider | None = None

    def _load(self):
        if self._data is None:
            data = _json_or_none(self.http.get_text(self.url, max_bytes=MARKETPLACE_MAX_BYTES))
            if _index_entries(data) is None:
                raise HttpError("unexpected response", None, self.url)
            self._data = data
        return self._data

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        if self._fallback is None:
            try:
                data = self._load()
            except HttpError as e:
                if e.status != 404:
                    raise
                self._fallback = MarketplaceProvider(self.spec, self.http, self.gh)
            else:
                return parse_sickn33_index(data, query, limit, self.id, self.repo)
        return self._fallback.search(query, limit)


for _sid in MARKETPLACE_IDS:
    register(_sid)(MarketplaceProvider)
register(SICKN33_ID)(Sickn33Provider)


# ---- curated lists --------------------------------------------------------------------------------
# GitHub paths that look like owner/repo but are site pages (https://github.com/orgs/x, /topics/y, ...).
RESERVED_OWNERS = frozenset({
    "orgs", "topics", "features", "sponsors", "marketplace", "apps", "settings", "user-attachments", "users",
    "login", "logout", "join", "signup", "sessions", "about", "pricing", "collections", "trending", "explore",
    "search", "notifications", "issues", "pulls", "new", "enterprise", "site", "security", "customer-stories",
    "readme", "codespaces", "contact", "organizations", "stars", "watching", "copilot", "account", "assets",
    "login", "sitemap", "solutions", "resources", "partners", "premium-support", "mobile", "projects",
    "discussions", "events", "education", "team", "nonprofit", "support", "topics", "stories", "models",
})
# A link into one of these parts of a repository is a reference to an issue, a badge, a workflow...: it
# does not list the repository. Links to the repository itself, /tree/..., /blob/... and /releases do.
NON_LISTING = frozenset({
    "issues", "pull", "pulls", "discussions", "actions", "commit", "commits", "compare", "wiki", "stargazers",
    "network", "graphs", "labels", "milestones", "pulse", "projects", "security", "forks", "watchers", "badges",
    "workflows", "runs", "suites", "branches", "tags", "settings", "contributors", "activity",
})
_LINK = re.compile(
    r"(?:^|(?<=[\s(<\[\"'])|(?<=\]:))https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]{1,39})/([A-Za-z0-9_.-]{1,100})([^\s)\]>\"'<]*)",
    re.IGNORECASE | re.ASCII | re.MULTILINE)


def readme_repos(text: str, own: str = "") -> list[str]:
    """The ``owner/repo`` names (lowercase, in order of first appearance) a README links to on github.com.

    Tails are ignored (``/tree/main/skills/x``, ``/blob/...``, ``#anchor``, ``?query``, ``.git``, a
    sentence's closing dot); a link into issues, pulls, actions, badges and the like does not count;
    reserved site paths, the list's own repository and anything that is not a valid owner/repo are left out."""
    out: list[str] = []
    seen = set()
    for n, m in enumerate(_LINK.finditer(text if isinstance(text, str) else "")):
        if n >= MAX_LINKS:
            break
        owner, repo, tail = m.group(1), m.group(2).rstrip("."), m.group(3)
        if repo.lower().endswith(".git"):
            repo = repo[:-4]
        name = ("%s/%s" % (owner, repo)).lower()
        first = re.split(r"[/?#]", tail.lstrip("/"), maxsplit=1)[0].lower() if tail.startswith("/") else ""
        if (not repo or owner.lower() in RESERVED_OWNERS or not valid_repo(name) or name == own.lower()
                or first in NON_LISTING or name in seen):
            continue
        seen.add(name)
        out.append(name)
    return out


def curated_repos(http, specs, warnings: list | None = None) -> dict[str, list[str]]:
    """``"owner/repo"`` (lowercase) -> the ids of the curated lists that link to it, in the order of
    ``specs``. Reads ``README.md`` of every enabled ``curated`` source through ``Http`` (a day of cache,
    capped). A list that cannot be read is skipped and, when ``warnings`` is a list, reported there as a
    ``source_failed`` warning; the other lists are not affected."""
    found: dict[str, list[str]] = {}
    for spec in specs if isinstance(specs, (list, tuple)) else []:
        if getattr(spec, "id", None) in APP_MARKETPLACES and getattr(spec, "enabled", False):
            found.setdefault(_spec_repo(spec.url).lower(), []).append(spec.id)
        if getattr(spec, "tier", None) != "curated" or not getattr(spec, "enabled", False):
            continue
        try:
            own = _spec_repo(spec.url)
            text = http.get_text(curated_readme_url(own), max_bytes=README_MAX_BYTES)
        except (HttpError, ValueError) as e:
            if isinstance(warnings, list):
                status = getattr(e, "status", None)
                warnings.append({"code": "source_failed", "source": spec.id, "message": "%s did not answer: %s%s" % (
                    spec.id, type(e).__name__, " (HTTP %d)" % status if isinstance(status, int) else "")})
            continue
        for name in readme_repos(text, own):
            ids = found.setdefault(name, [])
            if spec.id not in ids:
                ids.append(spec.id)
    return found

