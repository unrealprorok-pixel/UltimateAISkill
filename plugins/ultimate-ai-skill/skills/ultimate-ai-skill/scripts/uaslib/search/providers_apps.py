"""Catalogs of one app or of one maker: Google's own skills, the Gemini CLI extensions (Antigravity loads them), the
skills and plugins of DeepSeek Harness, and Kilo Code's marketplace.

Each is one public file, read whole through ``Http`` (a day of cache, a byte cap) and searched here: what the user
asked is never sent. Google's is asked for every app; the others only for their own app (``apps`` in
data/sources.json, ``registry.build_providers``), so nobody downloads a catalog whose entries do not suit them.
Everything in them is a stranger's data: an entry is only a way to a GitHub repository, and its text goes through
``sanitize_candidate``. None of them makes anything "official" or safe.
"""
from __future__ import annotations

import re

from ..http import HttpError
from ..models import Candidate
from . import matching
from .providers_main import _github_ref, _json_or_none, _query_text, _str
from .providers_mkt import (MARKETPLACE_MAX_BYTES, MAX_ENTRIES, RAW_HOST, _folder, _plugins, _points,
                            _spec_repo, marketplace_url, parse_marketplace)
from .registry import count_or_none, register, sanitize_candidate

CATALOG_MAX_BYTES = 20_000_000  # the largest real one is 6.6 MB
GOOGLE_INDEX_URL = RAW_HOST + "/google/skills/HEAD/index.json"
EXTENSIONS_URL = "https://geminicli.com/extensions.json"
DSH_SKILLS_URL = RAW_HOST + "/yzfly/awesome-dsh-skills/HEAD/data/skills.json"
DSH_PLUGINS_URL = "https://awesome-dsh-plugin.com/index.json"
KILO_URL = RAW_HOST + "/Kilo-Org/kilo-marketplace/HEAD/skills/marketplace.yaml"
GOOGLE_FORMATS = ("claude", "codex", "antigravity")  # its plugins carry a manifest for each (checked 2026-12-11)
MAX_SKILL_FILES = 50


def _made(source_id, query, name, kind, repo, sub="", description="", fields=(), keywords=(), formats=(), **known):
    where = "https://github.com/%s%s" % (repo, "/tree/HEAD/" + sub if sub else "")
    return sanitize_candidate(Candidate(
        name=name, kind=kind, repo=repo, subpath=sub, url=where, description=_str(description)[:2000],
        sources=[source_id], categories=[k for k in keywords if k], formats=list(formats),
        matched=[{"query": query, "field": f} for f in fields], **known))


class _Catalog:
    """One file at ``url``: ``read`` makes its list of entries (None: another shape, a missing source) and
    ``found`` the candidate of one entry with its points, or None."""

    url = ""
    hosts = ()
    max_bytes = CATALOG_MAX_BYTES

    def __init__(self, spec, http, gh):
        self.spec, self.http, self.id = spec, http, spec.id
        self.warnings: list[dict] = []
        self._entries = None

    def read(self, text):
        raise NotImplementedError

    def found(self, entry, query, prepared):
        raise NotImplementedError

    def load(self):
        if self._entries is None:
            entries = self.read(self.http.get_text(self.url, max_bytes=self.max_bytes))
            if not isinstance(entries, list) or not entries:
                raise HttpError("unexpected response", None, self.url)
            self._entries = entries[:MAX_ENTRIES]
        return self._entries

    def search(self, query: str, limit: int) -> list[Candidate]:
        self.warnings = []
        prepared = matching.prepare(_query_text(query))
        if prepared is None:
            return []
        scored = []
        for entry in self.load():
            got = self.found(entry, query, prepared) if isinstance(entry, dict) else None
            if got is not None and got[1] is not None:
                scored.append(got)
        # among equals the repository with more stars first
        scored.sort(key=lambda t: -(count_or_none(t[1].stars) or 0))
        return _best(scored, limit)


def _best(scored, limit):
    scored.sort(key=lambda t: -t[0])  # stable: the order by stars stays within equal points
    out, seen = [], set()
    for _points_, c in scored:
        key = (c.repo.lower(), c.subpath.lower())
        if key not in seen and len(out) < limit:
            seen.add(key)
            out.append(c)
    return out


# ---- Google ---------------------------------------------------------------------------------------
@register("mkt_google_skills")
class GoogleSkills(_Catalog):
    """``google/skills``: the skills of index.json, and the plugins of its marketplace file. One of the two
    missing is a partial answer."""

    url = GOOGLE_INDEX_URL
    max_bytes = MARKETPLACE_MAX_BYTES

    def __init__(self, spec, http, gh):
        super().__init__(spec, http, gh)
        self.repo, self._market = _spec_repo(spec.url), None

    def read(self, text):
        data = _json_or_none(text)
        return data.get("skills") if isinstance(data, dict) else None

    def found(self, entry, query, prepared):
        where, start, end = _str(entry.get("entrypoint")), "%s/%s/" % (RAW_HOST, self.repo), "/SKILL.md"
        inside = where[len(start):-len(end)] if where.startswith(start) and where.endswith(end) else ""
        sub = _folder(inside.partition("/")[2], need_dot_slash=False)  # after the branch
        name, about = _str(entry.get("name")), _str(entry.get("description"))
        pts, fields = _points(prepared, name, "", about[:2000], "")
        if not sub or not name or not pts:
            return None
        return pts, _made(self.id, query, name, "skill", self.repo, sub, about, fields)

    def _market_plugins(self, query, limit):
        if self._market is None:
            data = _json_or_none(self.http.get_text(marketplace_url(self.repo, True), max_bytes=self.max_bytes))
            if _plugins(data) is None:
                raise HttpError("unexpected response", None, marketplace_url(self.repo, True))
            self._market = data
        out = parse_marketplace(self._market, query, limit, self.id, self.repo, codex=True)
        for c in out:
            c.formats = list(GOOGLE_FORMATS)
        return out

    def search(self, query: str, limit: int) -> list[Candidate]:
        out, failed = [], []
        for part in (super().search, self._market_plugins):
            try:
                out += part(query, limit)
            except HttpError as e:
                failed.append(e)
        if len(failed) == 2:
            raise failed[0]
        self.warnings = [{"code": "source_partial", "source": self.id, "message": "%s: one of its two lists could "
                          "not be read, so the answer may be incomplete" % self.id}] if failed else []
        return out[:limit]


# ---- the Gemini CLI ---------------------------------------------------------------------------------
@register("gemini_extensions")
class GeminiExtensions(_Catalog):
    """The gallery of Gemini CLI extensions: each is the root of a GitHub repository, with its stars."""

    url = EXTENSIONS_URL

    def read(self, text):
        data = _json_or_none(text)
        return data if isinstance(data, list) else None

    def found(self, entry, query, prepared):
        ref = _github_ref(entry.get("fullName"))
        name = _str(entry.get("extensionName")) or (ref[0].split("/")[1] if ref else "")
        about = _str(entry.get("extensionDescription")) or _str(entry.get("repoDescription"))
        pts, fields = _points(prepared, name, "", about[:2000], "")
        if ref is None or ref[1] or not pts:
            return None
        return pts, _made(self.id, query, name, "plugin", ref[0], "", about, fields, formats=["antigravity"],
                          stars=count_or_none(entry.get("stars")), updated_at=entry.get("lastUpdated"))


# ---- DeepSeek Harness -------------------------------------------------------------------------------
@register("dsh_skills")
class HarnessSkills(_Catalog):
    """A list of repositories with skills for DeepSeek Harness. An entry names up to eight SKILL.md files: the
    folder whose name matches is the candidate, else the repository (its one skill, when it has one)."""

    url = DSH_SKILLS_URL

    def read(self, text):
        data = _json_or_none(text)
        return data if isinstance(data, list) else None

    def found(self, entry, query, prepared):
        ref, files = _github_ref(entry.get("repo")), entry.get("skill_files")
        if ref is None or ref[1] or not isinstance(files, list):
            return None
        folders = []
        for f in files[:MAX_SKILL_FILES]:
            if isinstance(f, str) and (f == "SKILL.md" or f.endswith("/SKILL.md")):
                sub = "" if f == "SKILL.md" else _folder(f[:-len("/SKILL.md")], need_dot_slash=False)
                if sub is not None:
                    folders.append(sub)
        if not folders:
            return None
        topics = entry.get("topics") if isinstance(entry.get("topics"), list) else []
        about = _str(entry.get("description"))
        known = {"stars": count_or_none(entry.get("stars")), "updated_at": entry.get("pushed_at")}
        best = None
        for sub in folders:
            name = sub.rsplit("/", 1)[-1]
            pts, fields = _points(prepared, name, "", "", "") if sub else (0, [])
            if pts and (best is None or pts > best[0]):
                best = pts, _made(self.id, query, name, "skill", ref[0], sub, about, fields, **known)
        if best is not None:
            return best
        name = ref[0].split("/")[1]
        pts, fields = _points(prepared, name, "", about[:2000], " ".join(t for t in topics[:30] if isinstance(t, str)))
        if not pts:
            return None
        sub = folders[0] if len(folders) == 1 else ""
        return pts, _made(self.id, query, name, "skill", ref[0], sub, about, fields, **known)


@register("dsh_plugins")
class HarnessPlugins(_Catalog):
    """The community index of DeepSeek Harness plugins. A plugin is an npm package: it is found and its
    repository checked here, but DeepSeek Harness installs it (``installer.install`` says so)."""

    url = DSH_PLUGINS_URL

    def read(self, text):
        return _plugins(_json_or_none(text))

    def found(self, entry, query, prepared):
        source, about, meta = entry.get("repository"), entry.get("description"), entry.get("metadata")
        ref = _github_ref(source.get("url")) if isinstance(source, dict) else None
        name = _str(entry.get("name"))
        about = _str(about.get("en")) if isinstance(about, dict) else _str(about)
        meta = meta if isinstance(meta, dict) else {}
        words = meta.get("keywords") if isinstance(meta.get("keywords"), list) else []
        pts, fields = _points(prepared, name, _str(meta.get("category")), about[:2000],
                              " ".join(w for w in words[:30] if isinstance(w, str)))
        if ref is None or not name or not pts:
            return None
        return pts, _made(self.id, query, name, "plugin", ref[0], ref[1], about, fields, [_str(meta.get("category"))],
                          ["dsh"], flags={"npm_package": name})


# ---- Kilo Code --------------------------------------------------------------------------------------
_YAML_ITEM = re.compile(r"  - id:[ \t]*(.*)\Z")
_YAML_FIELD = re.compile(r"    ([A-Za-z_]+):[ \t]*(.*)\Z")


def parse_kilo_yaml(text) -> list[dict]:
    """The items of Kilo's marketplace.yaml as ``{field: text}``: only the plain shape that file has (two spaces
    and a dash, fields at four, folded text below them). Anything else is left out, never guessed."""
    out, key = [], None
    for line in (text if isinstance(text, str) else "").splitlines():
        item, field = _YAML_ITEM.match(line), _YAML_FIELD.match(line)
        if item:
            out.append({"id": _scalar(item.group(1))})
            key = None
        elif field and out:
            key, value = field.groups()
            out[-1][key] = "" if value[:1] in (">", "|") else _scalar(value)
            key = key if value[:1] in (">", "|") else None
        elif key and line.startswith("      ") and out:
            out[-1][key] = (out[-1][key] + " " + line.strip()).strip()
        elif line.strip():
            key = None
    return out


def _scalar(value):
    value = value.strip()
    return value[1:-1] if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'" else value


@register("mkt_kilo")
class KiloMarketplace(_Catalog):
    """The skills Kilo's team keeps in its own repository (read from GitHub, not from Kilo's site)."""

    url = KILO_URL
    max_bytes = MARKETPLACE_MAX_BYTES

    def read(self, text):
        return parse_kilo_yaml(text)

    def found(self, entry, query, prepared):
        repo = _spec_repo(self.spec.url)
        ref = _github_ref(entry.get("githubUrl"))
        if ref is None or ref[0].lower() != repo.lower() or not ref[1]:
            return None
        name, category = entry.get("id", ""), entry.get("category", "")
        pts, fields = _points(prepared, name, category, entry.get("description", "")[:2000], "")
        return (pts, _made(self.id, query, name, "skill", repo, ref[1], entry.get("description", ""), fields,
                           [category])) if pts else None
