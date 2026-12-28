"""Sources (data/sources.json), provider registration, and the cleaning of provider output.

Everything a catalog or GitHub returns is data from a stranger (spec 6.5): ``sanitize_candidate``
is the single gate. It strips control, bidi and zero-width characters, caps lengths, flattens text to
one line without markup structure, accepts a repository only if it passes the target validators and
an address only if it is https on a known host.
"""
from __future__ import annotations

import importlib
import json
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from .. import apps
from ..models import Candidate
from ..paths import data_dir
from ..targets import _OWNER, _REPO, _safe_path, sub_ok, tree_link

TIERS = ("main", "marketplace", "extra", "curated", "reviews")
KNOWN_HOSTS = frozenset({"github.com", "www.github.com", "skills.sh"})

NAME_LIMIT = 100
DESCRIPTION_LIMIT = 300
REASON_LIMIT = 300
MAX_CATEGORIES = 10
MAX_FLAG_ITEMS = 20
MAX_FLAGS = 20
MAX_MATCHED = 8  # (query, field) pairs kept per candidate
MATCH_FIELDS = ("name", "keywords", "repo", "description", "readme", "source")  # search.matching.FIELDS

_ID_RE = re.compile(r"[a-z0-9_]{1,40}\Z", re.ASCII)
_OWNER_RE = re.compile(_OWNER, re.ASCII)
_REPO_RE = re.compile(_REPO, re.ASCII)
_FLAG_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,39}\Z", re.ASCII)
_TAG_RE = re.compile(r"<[^<>]{0,300}>")
_RUN_RE = re.compile(r"([=~`#*_-])\1{2,}")  # ===, ```, ###: frame and fence markers lose their structure
_LEAD_RE = re.compile(r"^[#>*\s-]+")
_URL_BAD = frozenset("<>\"'`\\^{}|")
_TIME_RE = re.compile(
    r"(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?)?\s*(Z|[+-]\d\d:?\d\d)?\Z", re.ASCII)
_MAX_COUNT = 10 ** 12


@dataclass
class SourceSpec:
    id: str
    tier: str  # "main" | "marketplace" | "extra" | "curated" | "reviews"
    url: str
    documented: bool
    enabled: bool
    min_interval: float = 0.0
    apps: tuple = ()  # the only apps its entries suit: asked for them only (empty: for every app)


class Provider(Protocol):
    """A source of candidates. Optional attribute ``warnings``: a list of ``{"code", "source",
    "message"}`` dicts a provider sets when one ``search`` call only partly worked (it still returns
    what it found). It is reset at the start of every ``search`` call; ``run_search`` reads it right
    after each call and ignores anything malformed."""

    id: str

    def search(self, query: str, limit: int) -> list[Candidate]: ...


# ---- sources.json ---------------------------------------------------------------------------------
def _spec(item) -> SourceSpec | None:
    if not isinstance(item, dict):
        return None
    sid, tier, url = item.get("id"), item.get("tier"), item.get("url")
    documented, enabled = item.get("documented"), item.get("enabled", True)
    interval, only = item.get("min_interval", 0), item.get("apps")
    if only is not None and (not isinstance(only, list) or not only or any(a not in apps.IDS for a in only)):
        return None
    if (not isinstance(sid, str) or not _ID_RE.match(sid) or tier not in TIERS
            or not isinstance(url, str) or not url.startswith("https://")
            or not isinstance(documented, bool) or not isinstance(enabled, bool)
            or isinstance(interval, bool) or not isinstance(interval, (int, float)) or not 0 <= interval <= 3600):
        return None
    return SourceSpec(sid, tier, url, documented, enabled, float(interval), tuple(only or ()))


def load_sources(path: Path | None = None) -> list[SourceSpec]:
    """The sources of ``data/sources.json`` (invalid entries and duplicate ids are skipped)."""
    try:
        doc = json.loads((path or data_dir() / "sources.json").read_text(encoding="utf-8"))
        items = doc["sources"]
        if not isinstance(items, list):
            return []
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return []
    out, seen = [], set()
    for item in items:
        spec = _spec(item)
        if spec is not None and spec.id not in seen:
            seen.add(spec.id)
            out.append(spec)
    return out


# ---- provider registration ------------------------------------------------------------------------
PROVIDER_CLASSES: dict[str, type] = {}
# Modules that register providers on import; later tasks add theirs here.
_PROVIDER_MODULES = ("providers_main", "providers_mkt", "providers_extra", "providers_skills_sh", "providers_apps")


def register(source_id: str):
    def deco(cls):
        PROVIDER_CLASSES[source_id] = cls
        return cls
    return deco


def _load_builtin() -> None:
    for name in _PROVIDER_MODULES:
        importlib.import_module("%s.%s" % (__package__, name))


def build_providers(specs: list[SourceSpec], http, gh, *, tiers: set[str], for_apps=None) -> list[Provider]:
    """Providers of the enabled sources in ``tiers``, in the order of ``specs``. A source without a
    registered provider class is skipped silently, and so is one whose entries suit only apps that are not in
    ``for_apps`` (None: the app is not known, so the catalogs of one app are not asked). A provider that searches
    by the app has an attribute ``for_apps``, set here."""
    _load_builtin()
    out = []
    for spec in specs:
        cls = PROVIDER_CLASSES.get(spec.id)
        if spec.enabled and spec.tier in tiers and cls is not None and (
                not spec.apps or set(spec.apps) & set(for_apps or ())):
            provider = cls(spec, http, gh)
            if hasattr(provider, "for_apps"):
                provider.for_apps = for_apps
            out.append(provider)
    return out


# ---- cleaning provider output ---------------------------------------------------------------------
def clean_text(value, limit: int) -> str:
    """One plain line of at most ``limit`` characters: no control, bidi, zero-width, tag or private
    characters, no line structure, no markup tags, no fence or frame markers."""
    if not isinstance(value, str) or limit <= 0:
        return ""
    chars = []
    for ch in value[: limit * 8 + 64]:  # a megabyte description is cut before it is looked at
        cat = unicodedata.category(ch)
        if ch.isspace() or cat in ("Zl", "Zp", "Zs"):
            chars.append(" ")
        elif cat not in ("Cc", "Cf", "Cs", "Co", "Cn"):  # control, bidi, zero-width, tag, private: dropped
            chars.append(ch)
    text = " ".join("".join(chars).split())
    text = " ".join(_TAG_RE.sub(" ", text).split())
    text = _RUN_RE.sub(lambda m: m.group(1), text)
    text = _LEAD_RE.sub("", text)
    if len(text) > limit:
        text = text[: max(0, limit - 1)].rstrip() + "\u2026"
    return text


def valid_repo(value) -> bool:
    """A canonical ``owner/repo``: no trailing ``.`` and no ``.git`` suffix (see ``normalize_repo``), so one
    repository has exactly one spelling and the merge can deduplicate it."""
    if not isinstance(value, str) or value.count("/") != 1:
        return False
    owner, repo = value.split("/")
    return (0 < len(owner) <= 39 and 0 < len(repo) <= 100 and repo not in (".", "..")
            and not repo.endswith(".") and not repo.lower().endswith(".git")
            and _OWNER_RE.fullmatch(owner) is not None and _REPO_RE.fullmatch(repo) is not None)


def normalize_repo(value) -> str | None:
    """``owner/repo`` as read from a source: one trailing ``.git`` is removed, then ``valid_repo`` decides.
    ``a/b.git`` gives ``a/b``; ``a/b.`` and ``a/b.git.git`` give None. Every place that accepts a repository
    from a catalog goes through this, so ``a/b.git`` and ``a/b`` are the same candidate."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.lower().endswith(".git"):
        text = text[:-4]
    return text if valid_repo(text) else None


def valid_subpath(value) -> bool:
    if not isinstance(value, str):
        return False
    if value == "":
        return True
    return len(value) <= 200 and _safe_path(value, sub_ok)


def safe_url(url, hosts) -> str:
    """``url`` when it is https on one of ``hosts`` (no userinfo, default port, no odd characters),
    else an empty string."""
    if not isinstance(url, str) or not url or len(url) > 500:
        return ""
    if any(ord(c) <= 32 or ord(c) >= 127 or c in _URL_BAD for c in url):
        return ""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    if (parts.scheme != "https" or "@" in parts.netloc or port not in (None, 443)
            or host not in {h.lower() for h in hosts}):
        return ""
    return url


def parse_time(value) -> datetime | None:
    """An ISO 8601 stamp as an aware datetime (no offset means UTC), or None."""
    if not isinstance(value, str):
        return None
    m = _TIME_RE.match(value.strip())
    if not m:
        return None
    y, mo, d, h, mi, s, tz = m.groups()
    try:
        zone = timezone.utc
        if tz and tz != "Z":
            digits = tz[1:].replace(":", "")
            delta = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
            zone = timezone(-delta if tz[0] == "-" else delta)
        return datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(s or 0), tzinfo=zone)
    except (ValueError, OverflowError):
        return None


def count_or_none(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_COUNT:
        return None
    return value


def _flags(flags) -> dict:
    out: dict = {}
    if not isinstance(flags, dict):
        return out
    for key, value in flags.items():
        if len(out) >= MAX_FLAGS or not isinstance(key, str) or not _FLAG_KEY_RE.match(key):
            continue
        if isinstance(value, bool):
            out[key] = value
        elif key == "archived":
            continue  # only a real boolean counts
        elif isinstance(value, int):
            if count_or_none(value) is not None:
                out[key] = value
        elif isinstance(value, str):
            text = clean_text(value, NAME_LIMIT)
            if text:
                out[key] = text
        elif isinstance(value, (list, tuple)):
            items = [t for t in (clean_text(v, NAME_LIMIT) for v in value[:MAX_FLAG_ITEMS * 2]
                                 if isinstance(v, str)) if t][:MAX_FLAG_ITEMS]
            if items:
                out[key] = items
    return out


def clean_matched(items) -> list[dict]:
    """``[{"query", "field"}]`` with a known field and a short one-line query; duplicates and anything
    else dropped, at most ``MAX_MATCHED``."""
    out: list[dict] = []
    for m in (items if isinstance(items, (list, tuple)) else [])[:MAX_MATCHED * 4]:
        if not isinstance(m, dict) or m.get("field") not in MATCH_FIELDS:
            continue
        entry = {"query": clean_text(m.get("query"), NAME_LIMIT), "field": m["field"]}
        if entry not in out:
            out.append(entry)
        if len(out) >= MAX_MATCHED:
            break
    return out


def sanitize_candidate(c, extra_hosts=()) -> Candidate | None:
    """A cleaned copy of ``c``, or None when it cannot be trusted as an installable repository.

    Official status and the quick check are never taken from a provider. An address that is not
    https on a known host (github.com, skills.sh, the source's own host) is replaced by the plain
    GitHub address of the repository; the address of the folder itself may hold the letters of its name."""
    if not isinstance(c, Candidate) or not valid_repo(c.repo) or not valid_subpath(c.subpath):
        return None
    hosts = set(KNOWN_HOSTS) | {h for h in extra_hosts if isinstance(h, str)}
    name = clean_text(c.name, NAME_LIMIT) or clean_text(c.subpath.rsplit("/", 1)[-1] or c.repo.split("/")[1],
                                                        NAME_LIMIT)
    sources, categories = [], []
    for s in (c.sources if isinstance(c.sources, (list, tuple)) else [])[:50]:
        if isinstance(s, str) and _ID_RE.match(s) and s not in sources:
            sources.append(s)
    for cat in (c.categories if isinstance(c.categories, (list, tuple)) else [])[:50]:
        text = clean_text(cat, 50) if isinstance(cat, str) else ""
        if text and text not in categories and len(categories) < MAX_CATEGORIES:
            categories.append(text)
    stamp = c.updated_at if isinstance(c.updated_at, str) and len(c.updated_at) <= 40 \
        and parse_time(c.updated_at) is not None else None
    return Candidate(
        name=name, kind="plugin" if c.kind == "plugin" else "skill", repo=c.repo, subpath=c.subpath,
        url=safe_url(c.url, hosts) or (c.url if c.url == tree_link(c.repo, c.subpath) else tree_link(c.repo)),
        description=clean_text(c.description, DESCRIPTION_LIMIT), sources=sources,
        installs=count_or_none(c.installs), stars=count_or_none(c.stars), updated_at=stamp, official=False,
        categories=categories, flags=_flags(c.flags), quick_check=None, matched=clean_matched(c.matched),
        formats=apps.formats_of("", c.formats) if c.formats and isinstance(c.formats, (list, tuple)) and any(
            isinstance(f, str) and f in apps.FORMATS for f in c.formats) else [])
