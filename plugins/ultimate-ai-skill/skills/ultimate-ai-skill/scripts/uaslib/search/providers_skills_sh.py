"""The skills.sh catalog through its public sitemap (R31), with descriptions and install counts.

What is requested, and why it is allowed. robots.txt of www.skills.sh (checked 2026-12-01) says, for every
agent: ``Allow: /``; ``Disallow: /internal/``, ``/debug-security/``, ``/search``, ``/api/``; and it
advertises ``Sitemap: https://www.skills.sh/sitemap.xml``. So, in this order:

- ``/robots.txt``, and afterwards nothing it disallows for our User-Agent (``robots.robots_allows``). When
  it cannot be read normally (missing, refused, unreachable, or without any rules) the source is skipped
  for the run. Whatever it says, ``DENIED_PREFIXES`` (``/api``, ``/search``, ``/internal``,
  ``/debug-security``) are never requested, and no redirect is followed on www.skills.sh;
- ``/sitemap.xml`` and the ``/sitemap-skills-<n>.xml`` files it lists (``Http`` keeps them a day; size and
  entry caps; a DTD or an entity is refused);
- for the best few matches of a search only, the public skill page ``/<owner>/<repo>/<skill>``: its own
  HTML carries a schema.org JSON-LD block with the install count and the description (server-rendered;
  checked with one real page on 2026-12-01). The first refusal (403 or 429) stops page reads for a day.
  The switch ``skills_sh_pages`` in sources.json turns page reads off;
- when a page gives no description, the skill's ``SKILL.md`` from raw.githubusercontent.com (no GitHub API
  budget), at a few likely places.

Never ``/api/`` or ``/search``. The user's phrase never leaves this machine: it is matched here against the
slugs and the descriptions read before (``DescriptionCache``, so coverage grows over time). Everything read
is a stranger's data (spec 6.5): addresses are validated, text is cleaned, and nothing here sets
``official``, ``quick_check`` or ``sources``.
"""
from __future__ import annotations

import json
import math
import os
import re
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from .. import frontmatter
from ..http import HttpError, RateLimited, TooLarge
from ..models import Candidate
from ..paths import uas_home
from ..robots import read_robots, robots_allows
from . import matching
from .registry import DESCRIPTION_LIMIT, clean_text, count_or_none, load_sources, register, sanitize_candidate, valid_repo

SOURCE_ID = "skills_sh_sitemap"
PAGES_ID = "skills_sh_pages"  # its own switch in sources.json: install counts and descriptions from pages
HOST = "www.skills.sh"  # skills.sh itself answers 308 with this host
SITE = "https://" + HOST
ROBOTS_URL = SITE + "/robots.txt"
SITEMAP_URL = SITE + "/sitemap.xml"
RAW = "https://raw.githubusercontent.com"
SITEMAP_NS = "http://www.sitemaps.org/schemas/sitemap/0.9"

# robots.txt of skills.sh disallows these (checked 2026-12-01); they are never requested whatever robots.txt
# says now, on the lowercased path. /api, /internal and /debug-security: the folder itself and everything in
# it (an owner such as apify or internalai is a real publisher). /search: any path that starts with it, as
# robots.txt's "Disallow: /search" means (/searchkit/... too).
DENIED_FOLDERS = ("/api", "/internal", "/debug-security")
DENIED_PREFIXES = ("/search",)
ROBOTS_MAX_BYTES = 500_000
INDEX_MAX_BYTES = 200_000  # 416 bytes today
FILE_MAX_BYTES = 5_000_000  # 0.9 MB each today
TOTAL_MAX_BYTES = 10_000_000  # all skills sitemaps together
MAX_FILES = 10  # 2 today
MAX_URLS_PER_FILE = 50_000  # the sitemap protocol's own limit (10,000 per file today)
MAX_ENTRIES = 100_000  # 20,000 today
MAX_DEPTH = 3  # <urlset><url><loc>: deeper elements (<image:image><image:loc>, ...) are skipped
MAX_NESTING = 16  # nesting past this refuses the file (no sitemap nests that deep): memory stays bounded
MAX_ELEMENTS = 300_000  # elements in one sitemap file (50,000 URLs with loc, lastmod, changefreq, priority)
PAGE_MAX_BYTES = 1_000_000  # 84 KB today
MAX_LD_BLOCKS, MAX_LD_CHARS = 10, 100_000
SKILL_MD_MAX_BYTES = 256_000
PAGES_PER_QUERY, PAGES_PER_RUN = 5, 10  # skill pages read per phrase and per search run
RAW_PER_RUN = 20  # SKILL.md requests per search run
RAW_GUESSES = ("skills/{s}/SKILL.md", "{s}/SKILL.md", "SKILL.md")  # 19 of 25 real skills sit at one of these
DESCRIPTION_TTL = 7 * 86400
MISS_TTL = 86400  # no description found: ask again after a day
INSTALLS_TTL = 86400
PAGE_BLOCK_SECONDS = 86400  # after a refusal, no page reads for a day
CACHE_NAME = "skills_sh_descriptions.json"
CACHE_MAX_ENTRIES = 3000
CACHE_MAX_BYTES = 4_000_000
CLOCK_SKEW = 600
_CHUNK = 65536

_OWNER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\Z", re.ASCII)
_SLUG_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9_-])?\Z", re.ASCII)
_CHILD_RE = re.compile(r"/sitemap-skills-[0-9]{1,3}\.xml\Z", re.ASCII)
_MARKUP = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.I)
_KEY_RE = re.compile(r"[a-z0-9._-]{1,100}/[a-z0-9._-]{1,100}/[a-z0-9._-]{1,100}\Z", re.ASCII)


# ---- addresses ------------------------------------------------------------------------------------
def _split(url, allow_query: bool = False):
    """``urlsplit`` of a plain https address on our host, or None. Userinfo, a port, a fragment, odd
    characters, other hosts, and a path with ``%``, ``//`` or a ``.``/``..`` segment are refused; a query only
    with ``allow_query`` (the audit lookup, whose query is built by ``urlencode``)."""
    if not isinstance(url, str) or not url or len(url) > (2000 if allow_query else 400) or "#" in url:
        return None
    if not allow_query and "?" in url:
        return None
    if any(ord(c) <= 32 or ord(c) >= 127 or c in "\\<>\"'`{}|^" for c in url):
        return None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme != "https" or parts.netloc.lower() != HOST or "%" in parts.path or "//" in parts.path:
        return None
    if any(seg in (".", "..") for seg in parts.path.split("/")):
        return None
    return parts


def _valid(owner: str, repo: str, skill: str) -> bool:
    return (isinstance(skill, str) and _OWNER_RE.match(owner or "") is not None and valid_repo("%s/%s" % (owner, repo))
            and _SLUG_RE.match(skill) is not None and ".." not in skill)


def skill_from_url(url) -> tuple[str, str, str] | None:
    """``(owner, repo, skill)`` of ``https://www.skills.sh/<owner>/<repo>/<skill>``, or None."""
    parts = _split(url)
    segments = parts.path.split("/") if parts else []
    if len(segments) != 4 or segments[0] != "":
        return None
    owner, repo, skill = segments[1:]
    return (owner, repo, skill) if _valid(owner, repo, skill) else None


def page_url(owner: str, repo: str, skill: str) -> str:
    """The public page of one skill, built only from validated parts (ValueError otherwise)."""
    if not _valid(owner, repo, skill):
        raise ValueError("not a skills.sh skill")
    return "%s/%s/%s/%s" % (SITE, owner, repo, skill)


def _site_path(url, allow_query: bool = False) -> str | None:
    parts = _split(url, allow_query)
    return parts.path if parts and parts.path.startswith("/") else None


def denied(path) -> bool:
    """True for a path we never request on skills.sh, whatever its robots.txt says: ``DENIED_FOLDERS`` and
    what is in them, anything starting with ``DENIED_PREFIXES``, and any path with ``//`` or a ``.``/``..``
    segment, or with ``%`` (it could be read as another path; none of our addresses has one)."""
    if not isinstance(path, str) or not path.startswith("/") or "//" in path or "%" in path:
        return True
    if any(seg in (".", "..") for seg in path.split("/")):
        return True
    low = path.lower()
    return low.startswith(DENIED_PREFIXES) or any(low == d or low.startswith(d + "/") for d in DENIED_FOLDERS)


def robots_rules(http) -> list:
    """The robots.txt rules of skills.sh for us, read live. Stricter than RFC 9309 on purpose: robots.txt
    missing (any 4xx), unreachable, refused, or without any user-agent group (an HTML page in its place)
    raises ``HttpError``: the site is asked for nothing else without its rules in hand."""
    text = skills_sh_get(http, ROBOTS_URL, max_bytes=ROBOTS_MAX_BYTES).decode("utf-8", errors="replace")
    rules, has_groups = read_robots(text)
    if not has_groups:
        raise HttpError("robots.txt of skills.sh has no rules", None, ROBOTS_URL)
    return rules


def site_allows(rules, path) -> bool:
    """May ``path`` of skills.sh be requested: not on our own deny list, and allowed by its robots.txt."""
    return not denied(path) and robots_allows(rules, path)


def skill_installs(http, owner: str, repo: str, skill: str, *, cache=None, pages=None) -> "int | None":
    """The skills.sh install count of one skill, the same for the list's quick check, ``meta`` and the deep
    check (issue #15), in this order: a fresh count in the skills.sh cache (``DescriptionCache``: what the
    list read from the skill's page, or an earlier lookup); otherwise, with ``http``, the skill's public page
    -- only when page reads are on (``skills_sh_pages``, or ``pages``), not stopped for the day after a
    refusal, and allowed by the live robots.txt -- and the count it gives is kept in that cache for the
    next one. None when not listed, not allowed, or on any failure; never raises."""
    try:
        url = page_url(owner, repo, skill)
        key = ("%s/%s/%s" % (owner, repo, skill)).lower()
        cache = cache if cache is not None else DescriptionCache()
        fresh, count = cache.installs(key)
        if fresh:
            return count
        if http is None or not (_pages_switch() if pages is None else pages) or cache.pages_blocked():
            return None
        if not site_allows(robots_rules(http), _site_path(url)):
            return None
        try:
            text = skills_sh_get(http, url, use_cache=False, max_bytes=PAGE_MAX_BYTES).decode("utf-8", errors="replace")
        except HttpError as err:
            if isinstance(err, RateLimited) or err.status in (403, 429):  # the site said stop: for everyone, a day
                cache.block_pages()
                cache.save()
            return None
        count = parse_skill_page(text, url)[0]
        cache.set_installs(key, count)
        cache.save()
        return count
    except Exception:
        return None


def skills_sh_get(http, url: str, *, allow_query: bool = False, **kw) -> bytes:
    """Every request to www.skills.sh (the catalog and the audit lookup): never a denied path, never a
    redirect (a 30x is an ``HttpError`` with its status)."""
    if denied(_site_path(url, allow_query)):
        raise HttpError("a path skills.sh does not allow", None, str(url)[:200])
    return http.get_bytes(url, follow_redirects=False, **kw)


# ---- sitemaps (XML) -------------------------------------------------------------------------------
def _local(tag: str) -> tuple[str, str]:
    if tag.startswith("{"):
        ns, _sep, name = tag[1:].partition("}")
        return ns, name
    return "", tag


def _locs(body, root_name: str, item_name: str, limit: int, max_bytes: int) -> list[str]:
    """The ``<loc>`` texts of ``<root><item><loc>`` (at most ``limit``). A body over ``max_bytes``, with a
    NUL, not UTF-8, with a document type or entity declaration, not well-formed, with another root, nested
    deeper than ``MAX_NESTING`` or with more than ``MAX_ELEMENTS`` elements is refused with ValueError.
    Elements deeper than ``MAX_DEPTH`` (sitemap extensions such as images) are skipped, and every finished
    element below an item is dropped at once, so memory stays bounded. The parser is fed in pieces and
    stops at the limit."""
    if not isinstance(body, (bytes, bytearray)) or not body or len(body) > max_bytes or b"\x00" in body:
        raise ValueError("bad sitemap body")
    try:
        text = bytes(body).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("sitemap is not UTF-8") from None
    if _MARKUP.search(text):
        raise ValueError("a sitemap with a DTD or entities is refused")
    parser = ET.XMLPullParser(events=("start", "end"))
    out: list[str] = []
    stack: list = []  # (local name, element) of the open elements, the root first
    root = None
    elements = 0
    try:
        for i in range(0, len(text), _CHUNK):
            parser.feed(text[i:i + _CHUNK])
            for event, elem in parser.read_events():
                if event == "start":
                    elements += 1
                    if len(stack) >= MAX_NESTING or elements > MAX_ELEMENTS:
                        raise ValueError("sitemap nested too deep or with too many elements")
                    ns, name = _local(elem.tag)
                    if not stack:
                        if name != root_name or ns not in ("", SITEMAP_NS):
                            raise ValueError("not a %s" % root_name)
                        root = elem
                    stack.append((name, elem))
                    continue
                if (len(stack) == MAX_DEPTH and stack[1][0] == item_name and stack[2][0] == "loc"):
                    out.append((elem.text or "").strip())
                    if len(out) >= limit:
                        return out
                stack.pop()
                if len(stack) >= 2:
                    del stack[-1][1][-1]  # a finished element below an item (loc, image:image, ...): dropped
                elif len(stack) == 1 and root is not None:
                    root.clear()  # a finished item is not kept: memory stays flat
        parser.close()
    except ET.ParseError:
        raise ValueError("sitemap is not well-formed XML") from None
    if root is None:
        raise ValueError("empty sitemap")
    return out


def parse_sitemap_index(body) -> list[str]:
    """The skills sitemaps a sitemap index lists: ``https://www.skills.sh/sitemap-skills-<n>.xml`` only, at
    most ``MAX_FILES``; other sitemaps (misc, owners) and other hosts are ignored."""
    out: list[str] = []
    for url in _locs(body, "sitemapindex", "sitemap", MAX_FILES * 50, INDEX_MAX_BYTES):
        parts = _split(url)
        if parts and _CHILD_RE.match(parts.path) and url not in out:
            out.append(url)
            if len(out) >= MAX_FILES:
                break
    return out


def parse_skills_sitemap(body, limit: int | None = None) -> list[tuple[str, str, str]]:
    """``(owner, repo, skill)`` of every valid skill address in one skills sitemap; anything else is
    dropped. At most ``limit`` (``MAX_URLS_PER_FILE``) addresses are read."""
    cap = MAX_URLS_PER_FILE if limit is None else limit
    found = (skill_from_url(u) for u in _locs(body, "urlset", "url", cap, FILE_MAX_BYTES))
    return [f for f in found if f is not None]


# ---- skill pages and SKILL.md ---------------------------------------------------------------------
def _ld_objects(data) -> list[dict]:
    items = data if isinstance(data, list) else [data]
    out = []
    for item in items[:50]:
        if isinstance(item, dict):
            out.append(item)
            graph = item.get("@graph")
            out += [g for g in (graph[:50] if isinstance(graph, list) else []) if isinstance(g, dict)]
    return out


def _installs(obj: dict) -> int | None:
    stats = obj.get("interactionStatistic")
    for stat in (stats if isinstance(stats, list) else [stats])[:10]:
        kind = stat.get("interactionType") if isinstance(stat, dict) else None
        if isinstance(kind, str) and kind.endswith("InstallAction"):
            return count_or_none(stat.get("userInteractionCount"))
    return None


def parse_skill_page(text, url: str) -> tuple[int | None, str]:
    """``(installs, description)`` from the JSON-LD block of a skill page whose own ``url`` is ``url``;
    ``(None, "")`` when there is none. The count must be a plain whole number; the description is cleaned."""
    if not isinstance(text, str):
        return None, ""
    text = text[:PAGE_MAX_BYTES]
    want = url.rstrip("/").lower()
    pos = 0
    for _n in range(MAX_LD_BLOCKS):
        start = text.find('type="application/ld+json"', pos)
        opened = text.find(">", start) if start >= 0 else -1
        close = text.find("</script>", opened) if opened >= 0 else -1
        if close < 0:
            break
        pos = close + len("</script>")
        block = text[opened + 1:close]
        if len(block) > MAX_LD_CHARS:
            continue
        try:
            data = json.loads(block)
        except (ValueError, RecursionError):
            continue
        for obj in _ld_objects(data):
            page = obj.get("url")
            if obj.get("@type") == "SoftwareApplication" and isinstance(page, str) and page.rstrip("/").lower() == want:
                return _installs(obj), clean_text(obj.get("description"), DESCRIPTION_LIMIT)
    return None, ""


def skill_md_description(data, slug: str, need_name: bool = False) -> str | None:
    """The cleaned ``description`` of a SKILL.md front matter; None when there is none. ``need_name``: the
    file must also say ``name: <slug>`` (a SKILL.md at the repository root may be another skill)."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    fields, _body = frontmatter.parse(bytes(data[:SKILL_MD_MAX_BYTES]).decode("utf-8", errors="replace"))
    name = fields.get("name")
    if need_name and not (isinstance(name, str) and name.strip().lower() == slug.lower()):
        return None
    text = clean_text(fields.get("description"), DESCRIPTION_LIMIT)
    return text or None


# ---- the description and install-count cache ------------------------------------------------------
def cache_path() -> Path:
    return uas_home() / "cache" / CACHE_NAME


def _stamp(value, now: float, ahead: float = CLOCK_SKEW) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) and 0 < value <= now + ahead else None


class DescriptionCache:
    """``{"v": 1, "blocked_until": t, "entries": {"owner/repo/skill": {"d", "dt", "i", "it"}}}`` in
    ``uas_home()/cache``: descriptions a week (an empty one, "none found", a day), install counts a day, and
    the time until which skill pages are not read after a refusal. Read lazily; a missing, oversized or
    damaged file, or a damaged entry, counts as empty; entries are cleaned again when read. Written
    atomically (temp file + replace), at most ``CACHE_MAX_ENTRIES`` newest entries; a failed write is
    ignored (it is only a cache)."""

    def __init__(self, path: Path | None = None, clock=None):
        self.path = Path(path) if path is not None else cache_path()
        self._clock = clock or time.time
        self._entries: dict[str, dict] | None = None
        self._blocked_until = 0.0
        self._dirty = False

    def _load(self) -> dict[str, dict]:
        if self._entries is not None:
            return self._entries
        self._entries = {}
        now = self._clock()
        try:
            with open(self.path, "rb") as fh:
                raw = fh.read(CACHE_MAX_BYTES + 1)
            doc = json.loads(raw.decode("utf-8")) if len(raw) <= CACHE_MAX_BYTES else None
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            return self._entries
        if not isinstance(doc, dict):
            return self._entries
        self._blocked_until = _stamp(doc.get("blocked_until"), now, PAGE_BLOCK_SECONDS + CLOCK_SKEW) or 0.0
        entries = doc.get("entries")
        for key, item in list(entries.items())[:CACHE_MAX_ENTRIES * 2] if isinstance(entries, dict) else []:
            if not isinstance(key, str) or not _KEY_RE.match(key) or not isinstance(item, dict):
                continue
            entry: dict = {}
            dt = _stamp(item.get("dt"), now)
            if isinstance(item.get("d"), str) and dt is not None:
                entry.update(d=clean_text(item["d"], DESCRIPTION_LIMIT), dt=dt)
            it, count = _stamp(item.get("it"), now), item.get("i")
            if it is not None and (count is None or count_or_none(count) is not None):
                entry.update(i=count, it=it)
            if entry:
                self._entries[key] = entry
        return self._entries

    def description(self, key: str) -> str | None:
        """A fresh description, ``""`` for a fresh "none found", None when unknown or stale."""
        entry = self._load().get(key)
        if not entry or "d" not in entry:
            return None
        ttl = DESCRIPTION_TTL if entry["d"] else MISS_TTL
        return entry["d"] if self._clock() - entry["dt"] < ttl else None

    def installs(self, key: str) -> tuple[bool, int | None]:
        """``(fresh, count)``; a fresh entry may hold None (the page had no count)."""
        entry = self._load().get(key)
        if entry and "it" in entry and self._clock() - entry["it"] < INSTALLS_TTL:
            return True, entry.get("i")
        return False, None

    def described(self) -> dict[str, str]:
        """Every fresh, non-empty description (for the local search)."""
        return {k: d for k in self._load() if (d := self.description(k))}

    def set_description(self, key: str, text: str) -> None:
        self._load().setdefault(key, {}).update(d=clean_text(text, DESCRIPTION_LIMIT) if text else "",
                                                dt=self._clock())
        self._dirty = True

    def set_installs(self, key: str, count) -> None:
        self._load().setdefault(key, {}).update(i=count_or_none(count), it=self._clock())
        self._dirty = True

    def pages_blocked(self) -> bool:
        self._load()
        return self._clock() < self._blocked_until

    def block_pages(self) -> None:
        self._load()
        self._blocked_until = self._clock() + PAGE_BLOCK_SECONDS
        self._dirty = True

    def save(self) -> None:
        if not self._dirty or self._entries is None:
            return
        now = self._clock()
        live = {k: e for k, e in self._entries.items()
                if now - e.get("dt", 0) < DESCRIPTION_TTL or now - e.get("it", 0) < INSTALLS_TTL}
        newest = sorted(live, key=lambda k: -max(live[k].get("dt", 0), live[k].get("it", 0)))[:CACHE_MAX_ENTRIES]
        while True:
            doc = {"v": 1, "blocked_until": self._blocked_until, "entries": {k: live[k] for k in newest}}
            data = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(data) <= CACHE_MAX_BYTES or not newest:
                break
            newest = newest[: len(newest) * 3 // 4]
        tmp = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".skills-sh-", suffix=".tmp", dir=str(self.path.parent))
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp, self.path)
            self._dirty = False
        except OSError:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass


def stop_mark_only(path: Path, clock=None) -> "bytes | None":
    """For ``clean --cache``: the cache file reduced to a stop mark that is still in force (skills.sh refused a
    page, so no skill page is read until it runs out), or None when there is none and the file may go. The
    cached answers are not in it: clearing the cache must not clear the site's "stop"."""
    cache = DescriptionCache(path, clock)
    if not cache.pages_blocked():
        return None
    return json.dumps({"v": 1, "blocked_until": cache._blocked_until, "entries": {}},
                      separators=(",", ":")).encode("utf-8")


# ---- the provider ---------------------------------------------------------------------------------
@dataclass
class _Entry:
    owner: str
    repo: str
    skill: str
    pos: int  # place in the sitemap (skills.sh lists popular skills first): breaks ties
    key: str  # owner/repo/skill, lowercase
    low: str  # "skill owner/repo", lowercase: the cheap first filter


def _pages_switch() -> bool:
    return any(s.id == PAGES_ID and s.enabled for s in load_sources())


@register(SOURCE_ID)
class SkillsShSitemap:
    """Local search over the skills.sh sitemap (see the module notes). The sitemap is read once per
    instance; skill pages and SKILL.md files are read for the best matches of each phrase, within
    ``PAGES_PER_QUERY``/``PAGES_PER_RUN`` and ``RAW_PER_RUN``. Candidates: ``kind`` skill, ``repo``
    owner/repo, ``subpath`` the skill slug (resolved to its folder by name at fetch time), ``url`` the
    skills.sh page, ``flags["skills_sh_listed"]``."""

    id = SOURCE_ID
    hosts = (HOST,)

    def __init__(self, spec, http, gh, *, pages=None, cache=None, synonyms=None, clock=None):
        self.spec, self.http = spec, http
        self.index_url = getattr(spec, "url", SITEMAP_URL)
        self.pages = _pages_switch() if pages is None else bool(pages)
        self.clock = clock or time.time
        self.cache = cache if cache is not None else DescriptionCache(cache_path(), clock=self.clock)
        self.synonyms = synonyms
        self.warnings: list[dict] = []
        self._entries: list[_Entry] | None = None
        self._rules: list = []
        self._files_failed = False
        self._refused: int | None = None
        self._redirected: int | None = None
        self._pages_stopped = self._raw_stopped = False
        self._pages_used = self._raw_used = 0
        self._tried: set[str] = set()

    # -- the sitemap
    def _get(self, url: str, **kw):
        """Every skills.sh request of the catalog goes through ``skills_sh_get``."""
        return skills_sh_get(self.http, url, **kw)

    def _robots(self) -> list:
        """The rules for us. Stricter than RFC 9309 on purpose: robots.txt missing (any 4xx), unreachable,
        refused, or without any user-agent group (an HTML page in its place) skips the source for this run
        (``HttpError``): the catalog is read only with the site's rules in hand."""
        return robots_rules(self.http)

    def _allowed(self, path) -> bool:
        return site_allows(self._rules, path)

    def _load(self) -> list[_Entry]:
        if self._entries is not None:
            return self._entries
        path = _site_path(self.index_url)
        if path is None or denied(path):
            raise HttpError("not a www.skills.sh sitemap address", None, str(self.index_url)[:100])
        self._rules = self._robots()
        if not self._allowed(path):
            raise HttpError("robots.txt disallows the sitemap", None, self.index_url)
        try:
            children = parse_sitemap_index(self._get(self.index_url, max_bytes=INDEX_MAX_BYTES))
        except ValueError:
            raise HttpError("unexpected response", None, self.index_url) from None
        entries: list[_Entry] = []
        seen: set[str] = set()
        failed = total = 0
        for url in children:
            remaining = TOTAL_MAX_BYTES - total
            if remaining <= 0 or not self._allowed(_site_path(url)):
                failed += 1
                continue
            try:
                body = self._get(url, max_bytes=min(FILE_MAX_BYTES, remaining))
                total += len(body)
                found = parse_skills_sitemap(body)
            except (HttpError, ValueError):
                failed += 1
                continue
            for owner, repo, skill in found:
                key = ("%s/%s/%s" % (owner, repo, skill)).lower()
                if key not in seen and len(entries) < MAX_ENTRIES:
                    seen.add(key)
                    entries.append(_Entry(owner, repo, skill, len(entries), key,
                                          ("%s %s/%s" % (skill, owner, repo)).lower()))
        if not children or failed == len(children):
            raise HttpError("no skills sitemap could be read", None, self.index_url)
        self._files_failed = failed > 0
        self._entries = entries
        return entries

    # -- pages and SKILL.md
    def _page_ok(self, e: _Entry) -> bool:
        return (self.pages and not self._pages_stopped and self._pages_used < PAGES_PER_RUN
                and not self.cache.pages_blocked() and self._allowed("/%s/%s/%s" % (e.owner, e.repo, e.skill)))

    def _raw_ok(self) -> bool:
        return not self._raw_stopped and self._raw_used < RAW_PER_RUN

    def _read_page(self, e: _Entry) -> bool:
        """Install count and description from the skill's page; True when a description came with it."""
        url = page_url(e.owner, e.repo, e.skill)
        self._pages_used += 1
        try:
            text = self._get(url, use_cache=False, max_bytes=PAGE_MAX_BYTES).decode("utf-8", errors="replace")
        except HttpError as err:
            if isinstance(err, RateLimited) or err.status in (403, 429):  # the site said stop: stop for a day
                self._pages_stopped = True
                self._refused = err.status or 429
                self.cache.block_pages()
            elif err.status is None and not isinstance(err, TooLarge):
                self._pages_stopped = True  # timeout or network failure: no more pages this run
            elif isinstance(err.status, int) and 300 <= err.status < 400:
                self._redirected = err.status  # not followed: reported with the warnings
            return False
        except Exception:  # noqa: BLE001  (a page is extra: its failure never fails the search)
            self._pages_stopped = True
            return False
        installs, description = parse_skill_page(text, url)
        self.cache.set_installs(e.key, installs)
        if description:
            self.cache.set_description(e.key, description)
            return True
        return False

    def _read_skill_md(self, e: _Entry) -> None:
        """The description from SKILL.md at the likely places; "none found" is remembered for a day, an
        interrupted search (budget, refusal, error) is not remembered."""
        for guess in RAW_GUESSES:
            if not self._raw_ok():
                return
            path = guess.format(s=e.skill)
            url = "%s/%s/%s/HEAD/%s" % (RAW, e.owner, e.repo,
                                        "/".join(urllib.parse.quote(p, safe="") for p in path.split("/")))
            self._raw_used += 1
            try:
                data = self.http.get_bytes(url, use_cache=False, max_bytes=SKILL_MD_MAX_BYTES)
            except HttpError as err:
                if err.status == 404:
                    continue
                if (isinstance(err, RateLimited) or err.status in (403, 429)
                        or err.status is None and not isinstance(err, TooLarge)):
                    self._raw_stopped = True  # refused, or a timeout / network failure: no more this run
                return
            except Exception:  # noqa: BLE001
                self._raw_stopped = True
                return
            root = path == "SKILL.md"
            description = skill_md_description(data, e.skill, need_name=root)
            if description or not root:
                self.cache.set_description(e.key, description or "")
                return
        self.cache.set_description(e.key, "")

    def _enrich(self, top: list[_Entry]) -> None:
        attempts = 0
        for e in top:
            if attempts >= PAGES_PER_QUERY:
                return
            if e.key in self._tried:
                continue
            known = self.cache.description(e.key) is not None
            fresh, _count = self.cache.installs(e.key)
            want_page = not fresh and self._page_ok(e)
            want_raw = not known and self._raw_ok()
            if not want_page and not want_raw:
                continue
            self._tried.add(e.key)
            attempts += 1
            described = self._read_page(e) if want_page else False
            if not described and self.cache.description(e.key) is None and self._raw_ok():
                self._read_skill_md(e)

    # -- search
    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        prepared = matching.prepare(query, self.synonyms)
        if prepared is None:
            return []
        entries = self._load()
        described = self.cache.described()
        hits = []
        for e in entries:
            desc = described.get(e.key, "")
            low = e.low + " " + desc.lower().replace("ё", "е") if desc else e.low
            if not all(any(p in low for p in probes) for probes in prepared.probes):
                continue
            points, _f = matching.match(prepared, {"name": e.skill, "repo": "%s/%s" % (e.owner, e.repo),
                                                   "description": desc})
            if points:
                hits.append((-points, e.pos, e))
        hits.sort(key=lambda h: (h[0], h[1]))
        top = [h[2] for h in hits[:max(1, limit)]]
        self._enrich(top)
        out: list[Candidate] = []
        for e in top:
            desc = self.cache.description(e.key) or ""
            fresh, installs = self.cache.installs(e.key)
            _p, fields = matching.match(prepared, {"name": e.skill, "repo": "%s/%s" % (e.owner, e.repo),
                                                   "description": desc})
            c = sanitize_candidate(Candidate(
                name=e.skill, kind="skill", repo="%s/%s" % (e.owner, e.repo), subpath=e.skill,
                url=page_url(e.owner, e.repo, e.skill), description=desc, sources=[self.id],
                installs=installs if fresh else None, flags={"skills_sh_listed": True},
                matched=[{"query": query, "field": f} for f in fields]), self.hosts)
            if c is not None:
                out.append(c)
        self.cache.save()
        notes = []
        if self._files_failed:
            notes.append("a skills sitemap could not be read, the list may be incomplete")
        if self._refused is not None:
            notes.append("skills.sh refused a skill page (HTTP %d): no install counts from pages for a day"
                         % self._refused)
        if self._redirected is not None:
            notes.append("skills.sh answered a skill page with a redirect (HTTP %d), which is not followed: "
                         "no install count for it" % self._redirected)
        if notes:
            self.warnings.append({"code": "source_partial", "source": self.id,
                                  "message": "skills_sh_sitemap: " + "; ".join(notes)})
        return out
