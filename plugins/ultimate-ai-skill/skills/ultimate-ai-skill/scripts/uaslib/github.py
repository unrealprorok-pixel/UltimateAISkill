"""GitHub client: REST v3 (api.github.com), raw.githubusercontent.com, codeload.github.com.

URLs are built only from validated owner/repo, a 40-hex sha or a validated ref, and
percent-encoded path segments. The token (added by ``Http`` for api.github.com only) never
reaches raw/codeload. A truncated tree raises ``TreeTruncated`` (fail closed: no partial tree).
"""
from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass

from .http import HttpError
from .targets import _OWNER, _REF_OK, _REPO

API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
CODELOAD = "https://codeload.github.com"

_OWNER_RE = re.compile(rf"^{_OWNER}$", re.ASCII)
_REPO_RE = re.compile(rf"^{_REPO}$", re.ASCII)
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_ON_DEFAULT = {"identical", "behind"}
LINK_MODE = "120000"  # git file mode of a symbolic link (TreeEntry.mode)


class TreeTruncated(HttpError):
    """GitHub truncated the recursive tree listing; the caller must fail closed."""


@dataclass
class RepoInfo:
    full_name: str
    owner_login: str
    owner_type: str
    stars: int
    forks: int
    created_at: str
    pushed_at: str
    archived: bool
    fork: bool
    default_branch: str
    description: str


@dataclass
class TreeEntry:
    path: str
    type: str
    size: int | None
    mode: str | None = None  # git file mode: "120000" is a symbolic link, "160000" a submodule


def _bad(what: str, url: str = "") -> HttpError:
    return HttpError("unexpected GitHub response: " + what, None, url)


def _field(obj, key: str, typ, url: str = ""):
    value = obj.get(key) if isinstance(obj, dict) else None
    if isinstance(value, bool) != (typ is bool) or not isinstance(value, typ):
        raise _bad("bad or missing '%s'" % key, url)
    return value


def _owner(value) -> str:
    if not isinstance(value, str) or len(value) > 39 or not _OWNER_RE.fullmatch(value):
        raise ValueError("invalid GitHub owner/login: %r" % (value,))
    return value


def _repo_name(value) -> str:
    if (not isinstance(value, str) or len(value) > 100 or not _REPO_RE.fullmatch(value)
            or value in (".", "..")):
        raise ValueError("invalid GitHub repository name: %r" % (value,))
    return value


def _sha(value) -> str:
    if not isinstance(value, str) or not _SHA_RE.fullmatch(value.lower()):
        raise ValueError("expected a 40-hex commit sha: %r" % (value,))
    return value.lower()


def _ref(value, *, from_api: bool = False) -> str:
    """User-supplied refs use the strict character set; names GitHub itself returned (the default
    branch) only need to be safe once each segment is percent-encoded."""
    if (not isinstance(value, str) or not value or len(value) > 250 or ".." in value
            or value.startswith("-") or any(seg in ("", ".", "..") for seg in value.split("/"))):
        raise ValueError("invalid git ref: %r" % (value,))
    if from_api:
        if any(ord(c) < 32 or ord(c) == 127 or c == "\\" for c in value):
            raise ValueError("invalid git ref: %r" % (value,))
    elif not _REF_OK.fullmatch(value):
        raise ValueError("invalid git ref: %r" % (value,))
    return value


def _quote_ref(ref: str) -> str:
    return "/".join(urllib.parse.quote(seg, safe="") for seg in ref.split("/"))


def _path(value) -> str:
    if not isinstance(value, str) or not value or len(value) > 1000:
        raise ValueError("invalid repository path: %r" % (value,))
    if "\\" in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("invalid repository path: %r" % (value,))
    segs = value.split("/")
    if any(seg in ("", ".", "..") for seg in segs):
        raise ValueError("invalid repository path: %r" % (value,))
    return "/".join(urllib.parse.quote(seg, safe="") for seg in segs)


class GitHub:
    def __init__(self, http):
        self.http = http

    def _json(self, url: str, **kw):
        return self.http.get_json(url, **kw)

    def repo(self, owner: str, repo: str) -> RepoInfo:
        url = "%s/repos/%s/%s" % (API, _owner(owner), _repo_name(repo))
        d = self._json(url)
        own = _field(d, "owner", dict, url)
        desc = d.get("description")
        if desc is not None and not isinstance(desc, str):
            raise _bad("bad 'description'", url)
        return RepoInfo(
            full_name=_field(d, "full_name", str, url),
            owner_login=_field(own, "login", str, url),
            owner_type=_field(own, "type", str, url),
            stars=_field(d, "stargazers_count", int, url),
            forks=_field(d, "forks_count", int, url),
            created_at=_field(d, "created_at", str, url),
            pushed_at=_field(d, "pushed_at", str, url),
            archived=_field(d, "archived", bool, url),
            fork=_field(d, "fork", bool, url),
            default_branch=_field(d, "default_branch", str, url),
            description=desc or "")

    def user_created_at(self, login: str) -> str | None:
        url = "%s/users/%s" % (API, _owner(login))
        try:
            d = self._json(url)
        except HttpError as e:
            if e.status == 404:
                return None
            raise
        return _field(d, "created_at", str, url)

    def resolve_ref(self, owner: str, repo: str, ref: str | None, *,
                    default_branch: str | None = None) -> str:
        """Commit sha for a branch/tag/sha; None means the default branch (``default_branch``: the
        one ``repo()`` already returned, which saves a second request).

        Contract for an official-source target (T12): resolve once, then call
        ``on_default_branch(owner, repo, sha)`` with the exact sha that is downloaded, never
        re-resolve, and treat False or any exception as not official."""
        from_api = ref is None
        if from_api:
            ref = default_branch if default_branch is not None else self.repo(owner, repo).default_branch
        elif isinstance(ref, str) and _SHA_RE.fullmatch(ref.lower()):
            _owner(owner), _repo_name(repo)
            return ref.lower()
        url = "%s/repos/%s/%s/commits/%s" % (
            API, _owner(owner), _repo_name(repo), _quote_ref(_ref(ref, from_api=from_api)))
        # never from the day cache: a branch moves, and a check repeated after the author's fix must see
        # the new commit
        sha = _field(self._json(url, use_cache=False), "sha", str, url)
        if not _SHA_RE.fullmatch(sha):
            raise _bad("bad commit sha", url)
        return sha

    def tree(self, owner: str, repo: str, sha: str) -> list[TreeEntry]:
        url = "%s/repos/%s/%s/git/trees/%s?recursive=1" % (
            API, _owner(owner), _repo_name(repo), _sha(sha))
        d = self._json(url)
        if isinstance(d, dict) and d.get("truncated"):
            raise TreeTruncated("tree listing truncated by GitHub", None, url)
        items = _field(d, "tree", list, url)
        out = []
        for item in items:
            size = item.get("size") if isinstance(item, dict) else None
            mode = item.get("mode") if isinstance(item, dict) else None
            if (not isinstance(item, dict) or not isinstance(item.get("path"), str)
                    or not isinstance(item.get("type"), str)
                    or (size is not None and (isinstance(size, bool) or not isinstance(size, int)))
                    or (mode is not None and not isinstance(mode, str))):
                raise _bad("bad tree entry", url)
            out.append(TreeEntry(item["path"], item["type"], size, mode))
        return out

    def on_default_branch(self, owner: str, repo: str, sha: str, *, default_branch: str | None = None) -> bool:
        """True when the commit is in the default branch's history (compare: identical/behind).

        False for diverged/ahead (e.g. a fork commit opened through the official URL) and when
        GitHub cannot compare (404/422: the commit is not reachable from this repository)."""
        sha = _sha(sha)
        branch = default_branch if default_branch is not None else self.repo(owner, repo).default_branch
        base = _quote_ref(_ref(branch, from_api=True))
        url = "%s/repos/%s/%s/compare/%s...%s" % (API, _owner(owner), _repo_name(repo), base, sha)
        try:
            d = self._json(url)
        except HttpError as e:
            if e.status in (404, 422):
                return False
            raise
        return _field(d, "status", str, url) in _ON_DEFAULT

    def raw(self, owner: str, repo: str, sha: str, path: str, *, max_bytes: int = 50_000_000) -> bytes:
        """One file at ``sha``; more than ``max_bytes`` raises http.TooLarge."""
        url = "%s/%s/%s/%s/%s" % (RAW, _owner(owner), _repo_name(repo), _sha(sha), _path(path))
        return self.http.get_bytes(url, max_bytes=max_bytes)

    def tarball(self, owner: str, repo: str, sha: str, max_bytes: int = 50_000_000) -> bytes:
        """Compressed archive; ``max_bytes`` caps the download (quarantine limits the extracted size)."""
        url = "%s/%s/%s/tar.gz/%s" % (CODELOAD, _owner(owner), _repo_name(repo), _sha(sha))
        return self.http.get_bytes(url, use_cache=False, max_bytes=max_bytes)

    @staticmethod
    def search_repos_url(q: str, per_page: int = 20, sort: str | None = None) -> str:
        """The repository search URL; ``sort="stars"`` asks for the most starred first."""
        params = {"q": q, "per_page": max(1, min(100, int(per_page)))}
        if sort == "stars":
            params.update(sort="stars", order="desc")
        elif sort is not None:
            raise ValueError("unsupported sort: %r" % (sort,))
        return "%s/search/repositories?%s" % (API, urllib.parse.urlencode(params))

    def search_repos(self, q: str, per_page: int = 20, sort: str | None = None) -> list[dict]:
        url = self.search_repos_url(q, per_page, sort)
        items = _field(self._json(url), "items", list, url)
        if not all(isinstance(i, dict) for i in items):
            raise _bad("bad search item", url)
        return items

    def search_issues(self, q: str) -> tuple[int, list[str]]:
        """(total_count, ["<title> - <html_url>", ...]) for the first 10 hits."""
        url = "%s/search/issues?%s" % (API, urllib.parse.urlencode({"q": q, "per_page": 10}))
        d = self._json(url)
        total = _field(d, "total_count", int, url)
        out = []
        for item in _field(d, "items", list, url):
            title, link = (item.get("title"), item.get("html_url")) if isinstance(item, dict) else (None, None)
            if not isinstance(title, str) or not isinstance(link, str):
                raise _bad("bad issue item", url)
            out.append("%s - %s" % (title, link))
        return total, out
