"""Reviews and complaints about a candidate (spec 6.3): Habr, vc.ru, Hacker News, dev.to, GitHub issues.

Reputation only changes the order and the description of a candidate; it never changes the security
verdict, and nothing here returns one. Everything a source sends is data from a stranger (spec 6.5):
titles and comment texts pass ``clean_review_text`` (HTML removed, invisible characters shown as
``\\u{XXXX}``, one flat line, at most 500 characters) and addresses are kept only when they are https on
a known host of the source.

Only the candidate's name (and its owner, when the name is generic) is sent to these hosts. A source
that fails goes into ``missing_sources`` and never stops the others; a source switched off in
``data/sources.json`` is not asked and is listed in ``disabled_sources``. Habr is asked at most once in
10 seconds by ``Http``, so one run with Habr takes about a minute (one RSS request, one comment request
per article, five articles).
"""
from __future__ import annotations

import html
import re
import urllib.parse
import xml.etree.ElementTree as ET

from .http import RateLimited
from .scanner import evasion
from .search import RATE_LIMIT_HINT
from .search.registry import clean_text, count_or_none, load_sources, safe_url, valid_repo
from .targets import sub_ok

REVIEW_TEXT_LIMIT = 500
TITLE_LIMIT = 200
MAX_ARTICLES = 5
MAX_COMMENTED = 2  # 1.1.4: articles of Habr with comments: it wants 10 seconds between requests, and five took a minute
MAX_COMMENTS = 10
MAX_TITLES = 10
GENERIC_NAME_LENGTH = 6  # a shorter name is too common to search for alone: the owner is added
RSS_MAX_BYTES = 1_000_000
JSON_MAX_BYTES = 3_000_000
SOURCE_IDS = ("habr_rss", "habr_comments", "vcru", "hn", "devto", "github_issues")
ISSUE_WORDS = "malware OR stealer OR virus OR steal OR вредонос OR вирус"
VCRU_HOSTS = ("vc.ru", "www.vc.ru")
DEVTO_HOSTS = ("dev.to",)

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z", re.ASCII)
_ID_RE = re.compile(r"[0-9]{1,12}\Z", re.ASCII)
_HABR_PATH_RE = re.compile(r"/articles/([0-9]{1,12})/?\Z", re.ASCII)
_HTML_TAG_RE = re.compile(r"<[^<>]{0,2000}>")
_ISSUE_RE = re.compile(r"(.*) - https://\S+\Z", re.S)
_MARKUP = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.I)


# ---- text -----------------------------------------------------------------------------------------
def clean_review_text(value, limit: int = REVIEW_TEXT_LIMIT) -> str:
    """Untrusted review text as one plain line: markup removed, hidden characters revealed, cut."""
    if not isinstance(value, str):
        return ""
    text = html.unescape(_HTML_TAG_RE.sub(" ", value[: limit * 8]))
    return clean_text(evasion.reveal(text), limit)


def _title(value) -> str:
    return clean_review_text(value, TITLE_LIMIT)


def _count(value) -> int:
    n = count_or_none(value)
    return n if n is not None else 0


# ---- queries and addresses ------------------------------------------------------------------------
def build_query(name: str, owner: str) -> str:
    """The search words: the name, plus the owner when the name is generic (shorter than 6)."""
    if not isinstance(name, str) or _NAME_RE.match(name) is None and not (  # 1.5.2: letters of other languages too
            not name.isascii() and len(name) <= 100 and "/" not in name and sub_ok(name)):
        raise ValueError("bad name: %r" % (name,))
    if not valid_repo("%s/x" % owner if isinstance(owner, str) else ""):
        raise ValueError("bad owner: %r" % (owner,))
    return name if len(name) >= GENERIC_NAME_LENGTH else "%s %s" % (name, owner)


def _id(value) -> str:
    text = str(value) if isinstance(value, int) and not isinstance(value, bool) else value
    if not isinstance(text, str) or _ID_RE.match(text) is None:
        raise ValueError("bad id: %r" % (value,))
    return text


def habr_rss_url(query: str) -> str:
    return "https://habr.com/ru/rss/search/?" + urllib.parse.urlencode(
        {"q": query, "target_type": "posts", "order": "relevance"})


def habr_comments_url(article_id: str) -> str:
    return "https://habr.com/kek/v2/articles/%s/comments/" % _id(article_id)


def vcru_search_url(query: str) -> str:
    return "https://api.vc.ru/v2.31/search?" + urllib.parse.urlencode({"query": query})


def vcru_comments_url(content_id) -> str:
    return "https://api.vc.ru/v2.31/comments?" + urllib.parse.urlencode({"contentId": _id(content_id)})


def hn_url(query: str) -> str:
    return "https://hn.algolia.com/api/v1/search?" + urllib.parse.urlencode(
        {"query": query, "tags": "story", "hitsPerPage": MAX_ARTICLES})


def devto_url(query: str) -> str:
    return "https://dev.to/api/articles/search?" + urllib.parse.urlencode({"q": query, "per_page": MAX_ARTICLES})


# ---- Habr -----------------------------------------------------------------------------------------
def parse_habr_rss(body: bytes) -> list[tuple[str, str]]:
    """(article id, title) of at most 5 articles. A document type declaration or an entity (an XML
    bomb), a NUL, bad UTF-8 or a broken document is refused with ValueError."""
    if not isinstance(body, bytes) or len(body) > RSS_MAX_BYTES or b"\x00" in body:
        raise ValueError("bad RSS body")
    text = body.decode("utf-8")  # parsed as text below, so the check and the parser see the same characters
    if _MARKUP.search(text):
        raise ValueError("RSS with a DTD or entities refused")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError("RSS is not valid XML: %s" % e) from None
    out, seen = [], set()
    for item in root.findall("./channel/item"):
        for tag in ("guid", "link"):
            node = item.find(tag)
            article_id = _habr_article_id(node.text if node is not None else None)
            if article_id:
                break
        else:
            continue
        title = item.find("title")
        title = _title(title.text if title is not None else "")
        if article_id not in seen and title:
            seen.add(article_id)
            out.append((article_id, title))
        if len(out) >= MAX_ARTICLES:
            break
    return out


def _habr_article_id(link) -> str | None:
    if not isinstance(link, str):
        return None
    try:
        parts = urllib.parse.urlsplit(link.strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or (parts.hostname or "").lower() != "habr.com" or port not in (None, 443) \
            or "@" in parts.netloc:
        return None
    m = _HABR_PATH_RE.search(parts.path)
    return m.group(1) if m else None


def _top_comments(items, text_key, score_of) -> list[dict]:
    out = []
    for c in items:
        if not isinstance(c, dict) or c.get("status", "published") != "published":
            continue
        score = score_of(c)
        text = clean_review_text(c.get(text_key))
        if score is not None and text:
            out.append({"score": score, "text": text})
    out.sort(key=lambda c: -c["score"])  # stable: equal scores keep the source order
    return out[:MAX_COMMENTS]


def _habr_comments(http, article_id: str) -> list[dict]:
    data = http.get_json(habr_comments_url(article_id), max_bytes=JSON_MAX_BYTES)
    comments = data.get("comments") if isinstance(data, dict) else None
    if isinstance(comments, dict):
        comments = list(comments.values())
    if not isinstance(comments, list):
        raise ValueError("no comments object")
    return _top_comments(comments, "message", lambda c: c["score"] if isinstance(c.get("score"), int)
                         and not isinstance(c.get("score"), bool) else None)


def _habr(http, query: str, with_comments: bool, missing: list) -> list[dict]:
    articles = parse_habr_rss(http.get_bytes(habr_rss_url(query), max_bytes=RSS_MAX_BYTES))
    out, comments_failed = [], False
    for n, (article_id, title) in enumerate(articles):
        comments = []
        if with_comments and n < MAX_COMMENTED:
            try:
                comments = _habr_comments(http, article_id)
            except Exception:  # the article stays; its comments are missing
                comments_failed = True
        out.append({"title": title, "url": "https://habr.com/ru/articles/%s/" % article_id,
                    "comments": comments})
    if comments_failed:
        missing.append("habr_comments")
    return out


# ---- vc.ru ----------------------------------------------------------------------------------------
def _result_items(data) -> list:
    node = data.get("result", data) if isinstance(data, dict) else data
    if isinstance(node, dict):
        node = node.get("items")
    return node if isinstance(node, list) else []


def _likes(c: dict):
    likes = c.get("likes")
    if isinstance(likes, dict):
        likes = likes.get("summ")
    if likes is None:
        likes = c.get("score")
    return likes if isinstance(likes, int) and not isinstance(likes, bool) else None


def _vcru(http, query: str, missing: list) -> list[dict]:
    out, comments_failed = [], False
    for item in _result_items(http.get_json(vcru_search_url(query), max_bytes=JSON_MAX_BYTES)):
        data = item.get("data", item) if isinstance(item, dict) else None
        if not isinstance(data, dict):
            continue
        title, url = _title(data.get("title")), safe_url(data.get("url"), VCRU_HOSTS)
        try:
            content_id = _id(data.get("id"))
        except ValueError:
            continue
        if not title or not url:
            continue
        comments = []
        try:
            comments = _top_comments(_result_items(http.get_json(vcru_comments_url(content_id),
                                                                 max_bytes=JSON_MAX_BYTES)), "text", _likes)
        except Exception:
            comments_failed = True
        likes = data.get("likes")
        out.append({"title": title, "url": url, "comments_count": _count(data.get("commentsCount")),
                    "likes": _count(likes.get("summ") if isinstance(likes, dict) else None),
                    "comments": comments})
        if len(out) >= MAX_ARTICLES:
            break
    if comments_failed:
        missing.append("vcru_comments")
    return out


# ---- Hacker News and dev.to -----------------------------------------------------------------------
def _hn(http, query: str) -> list[dict]:
    data = http.get_json(hn_url(query), max_bytes=JSON_MAX_BYTES)
    hits = data.get("hits") if isinstance(data, dict) else None
    out = []
    for hit in hits if isinstance(hits, list) else []:
        if not isinstance(hit, dict):
            continue
        title = _title(hit.get("title"))
        try:
            story = _id(hit.get("objectID"))
        except ValueError:
            continue
        if title:
            out.append({"title": title, "url": "https://news.ycombinator.com/item?id=" + story,
                        "points": _count(hit.get("points")), "num_comments": _count(hit.get("num_comments"))})
        if len(out) >= MAX_ARTICLES:
            break
    return out


def _devto(http, query: str) -> list[dict]:
    data = http.get_json(devto_url(query), max_bytes=JSON_MAX_BYTES)
    out = []
    for a in data if isinstance(data, list) else []:
        if not isinstance(a, dict):
            continue
        title, url = _title(a.get("title")), safe_url(a.get("url"), DEVTO_HOSTS)
        if title and url:
            reactions = a.get("public_reactions_count", a.get("positive_reactions_count"))
            out.append({"title": title, "url": url, "comments_count": _count(a.get("comments_count")),
                        "reactions": _count(reactions)})
        if len(out) >= MAX_ARTICLES:
            break
    return out


# ---- GitHub issues --------------------------------------------------------------------------------
def _issues(gh, repo: str) -> dict:
    total, titles = gh.search_issues("repo:%s is:issue %s" % (repo, ISSUE_WORDS))
    complaints = count_or_none(total)
    if complaints is None or not isinstance(titles, (list, tuple)):
        raise ValueError("bad issue answer")
    out = []
    for t in titles:
        if not isinstance(t, str):
            continue
        m = _ISSUE_RE.match(t[:3000])  # the client appends " - <html_url>"
        text = _title(m.group(1) if m else t)
        if text:
            out.append(text[:REVIEW_TEXT_LIMIT])
        if len(out) >= MAX_TITLES:
            break
    return {"complaints": complaints, "titles": out}


# ---- the whole collection -------------------------------------------------------------------------
def _raise_intervals(http, specs) -> None:
    """Make sure the ``Http`` pauses at least as long as sources.json asks (Habr: 10 seconds)."""
    intervals = getattr(http, "min_interval", None)
    if not isinstance(intervals, dict):
        return
    for s in specs:
        host = urllib.parse.urlsplit(s.url).hostname
        if host and s.min_interval > intervals.get(host, 0):
            intervals[host] = s.min_interval


def collect_reviews(repo: str, name: str, http, gh, *, specs=None) -> dict:
    """Reviews and complaints about ``repo`` ("owner/repo"), found by ``name``.

    Keys: ``habr``, ``vcru``, ``hn``, ``devto`` (lists), ``github_issues`` (``{"complaints", "titles"}``;
    ``complaints`` is None when the source failed or is off), ``missing_sources`` (asked and failed),
    ``disabled_sources`` (switched off in sources.json, not asked), ``warnings``. ValueError for a bad
    repository or name, before any request. ``specs`` default to the ``reviews`` tier of sources.json."""
    if not valid_repo(repo):
        raise ValueError("bad repository: %r" % (repo,))
    query = build_query(name, repo.split("/")[0])
    if specs is None:
        specs = load_sources()
    specs = [s for s in specs if s.tier == "reviews"]
    on = {s.id: s.enabled for s in specs}
    _raise_intervals(http, [s for s in specs if s.enabled])
    result: dict = {"habr": [], "vcru": [], "hn": [], "devto": [],
                    "github_issues": {"complaints": None, "titles": []},
                    "missing_sources": [], "disabled_sources": [], "warnings": []}
    missing = result["missing_sources"]
    result["disabled_sources"] = [sid for sid in SOURCE_IDS if not on.get(sid, False)]

    def run(key, fn):
        try:
            result[key] = fn()
        except RateLimited:
            missing.append(key)
            result["warnings"].append({"code": "github_rate_limited", "source": key, "message": RATE_LIMIT_HINT})
        except Exception:  # one source never breaks the others
            missing.append(key)

    if on.get("habr_rss"):
        run("habr", lambda: _habr(http, query, on.get("habr_comments", False), missing))
    if on.get("vcru"):
        run("vcru", lambda: _vcru(http, query, missing))
    if on.get("hn"):
        run("hn", lambda: _hn(http, query))
    if on.get("devto"):
        run("devto", lambda: _devto(http, query))
    if on.get("github_issues"):
        run("github_issues", lambda: _issues(gh, repo))
    return result
