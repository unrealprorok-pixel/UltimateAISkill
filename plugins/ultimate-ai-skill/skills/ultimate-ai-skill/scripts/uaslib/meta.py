"""Quick check of a candidate before it is shown (spec 7.1), and the GitHub-side checks that the
quarantine fetch shares with it.

``quick_check`` looks at a GitHub repository without downloading it: officiality (the exact
repository from official.json and, for a pinned commit, its place on the official default branch),
the name GitHub serves the repository under (a renamed or moved repository is a repo-jacking risk),
the author account's age, an inventory of the file list (code, automatic components, binaries) and
name impersonation.  MCP configurations are the only files read (over raw.githubusercontent.com,
bounded); their servers go through the same manifest inspector as ``scan()``.

The mark is preliminary: "green" means "only text, judging by the file list", never a scan verdict;
the agent still runs fetch and scan before installing.  Nothing of the candidate is executed or
imported.  SELF-SCAN SAFETY: no command line or home path is spelled out in this file.
"""
from __future__ import annotations

import json
import re
import tempfile
import unicodedata
import urllib.parse
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from . import frontmatter
from .github import LINK_MODE, RAW, TreeTruncated
from .http import HttpError, RateLimited
from .models import Finding, Severity
from .official import is_official_repo, load_official, official_marketplace_repo
from .scanner import manifests, name_findings, typosquat
from .scanner.evasion import reveal
from .scanner.files import INERT_MEDIA_EXT, kind_by_name
from .targets import _OWNER, _REPO

OFFICIAL_MARKETPLACE = "claude-plugins-official"
INDEX_URL = RAW + "/anthropics/claude-plugins-official/HEAD/.claude-plugin/marketplace.json"
PRELIMINARY = "preliminary: fetch and scan before installing"
YOUNG_DAYS = 30
MAX_NAME_READS = 30  # SKILL.md files read to find a skill by the name in its front matter
MAX_SKILL_MD = 256_000  # bytes of a SKILL.md read for its name
MAX_MCP_FILES = 10  # MCP configurations read by one quick check; more is a high finding
MAX_INDEX = 5_000_000
_MARKETPLACE_FILES = (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json")
_PLUGIN_MANIFESTS = (".claude-plugin/plugin.json", ".codex-plugin/plugin.json")
_MCP_NAMES = (".mcp.json", "mcp.json")
_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
_BARE_REPO = re.compile(rf"({_OWNER})/({_REPO})", re.ASCII)
_PLUGIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", re.ASCII)
_SUBDIR = re.compile(r"[A-Za-z0-9._@+/-]{1,500}", re.ASCII)


class TargetError(Exception):
    """A target that cannot be checked or fetched as given; ``code`` is the JSON error code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _one_line(text: str) -> str:
    return " ".join(reveal(str(text)).split())


def _ev(text: str) -> str:
    text = _one_line(text)
    return text if len(text) <= 160 else text[:157] + "..."


# ---- the official marketplace index (ruling R2) --------------------------------------------
def _repo_key(owner: str, repo: str) -> str | None:
    if repo in (".", "..") or len(owner) > 39 or len(repo) > 100:
        return None
    return ("%s/%s" % (owner, repo)).lower()


def _github_url_key(url: str) -> str | None:
    """"owner/repo" of an https link to a GitHub repository (exact host, no user, port or query)."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme != "https" or parts.netloc.lower() != "github.com" or parts.query or parts.fragment:
        return None
    path = parts.path.strip("/")
    path = path[:-4] if path.lower().endswith(".git") else path
    m = _BARE_REPO.fullmatch(path)
    return _repo_key(m.group(1), m.group(2)) if m else None


def _source_key(src: dict) -> str | None:
    kind = src.get("source")
    if kind == "github":
        m = _BARE_REPO.fullmatch(src["repo"]) if isinstance(src.get("repo"), str) else None
        return _repo_key(m.group(1), m.group(2)) if m else None
    if kind not in ("url", "git-subdir"):
        return None
    base = _github_url_key(src["url"]) if isinstance(src.get("url"), str) else None
    if base is None or kind == "url":
        return base
    path = src.get("path")
    path = path.strip("/").removeprefix("./") if isinstance(path, str) else ""
    if not path:
        return base
    if not _SUBDIR.fullmatch(path) or any(s in ("", ".", "..") for s in path.split("/")):
        return None
    return "%s/%s" % (base, path.lower())


def parse_marketplace_index(doc) -> dict[str, str]:
    """{"owner/repo" or "owner/repo/path" (lower case): "<plugin>@claude-plugins-official"} for the
    plugins of the official marketplace whose source is another GitHub repository."""
    plugins = doc.get("plugins") if isinstance(doc, dict) else None
    out: dict[str, str] = {}
    for entry in plugins if isinstance(plugins, list) else ():
        if not isinstance(entry, dict) or not isinstance(entry.get("source"), dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not _PLUGIN_NAME.fullmatch(name):
            continue
        key = _source_key(entry["source"])
        if key and key not in out:
            out[key] = "%s@%s" % (name, OFFICIAL_MARKETPLACE)
    return out


def official_marketplace_index(http) -> dict[str, str]:
    """The index of the official Claude marketplace, read over raw.githubusercontent.com (no API
    quota) and kept in the HTTP cache for a day.  It only suggests an official way to install an
    external plugin; it never makes a direct link official (plan refinement 5)."""
    return parse_marketplace_index(http.get_json(INDEX_URL, max_bytes=MAX_INDEX))


# ---- findings shared with the quarantine fetch ----------------------------------------------
def renamed_finding(ref, info) -> Finding | None:
    """Repo-jacking (spec 7.2): GitHub serves the repository under another name."""
    if info.full_name.lower() == ref.full.lower():
        return None
    return Finding("UAS-REPO-001", Severity.HIGH, "repojacking",
                   "GitHub serves this repository under another name (renamed or moved); the old name "
                   "can be taken over by someone else", evidence=_ev("%s -> %s" % (ref.full, info.full_name)))


def default_branch_finding(gh, owner: str, repo: str, sha: str) -> Finding | None:
    """None when ``sha`` (the exact commit that is used) is on the official repository's default
    branch.  False or any error makes the target unofficial (T11 contract); a rate limit aborts the
    whole operation instead, so nothing is treated as official either way."""
    try:
        ok = gh.on_default_branch(owner, repo, sha)
    except RateLimited:
        raise
    except Exception as exc:  # fail closed: an unverified commit is not official
        return Finding("UAS-REPO-003", Severity.HIGH, "repojacking",
                       "Could not confirm that the commit is on the main branch of the official repository",
                       evidence=_ev("%s: %s" % (sha, type(exc).__name__)))
    if ok is True:
        return None
    return Finding("UAS-REPO-002", Severity.HIGH, "repojacking",
                   "The commit is not on the main branch of the official repository; it may come from a fork",
                   evidence=sha)


def _popular(popular):
    if popular is None:
        return typosquat.load_popular()
    if isinstance(popular, tuple):
        return popular
    return popular, typosquat.load_popular()[1]


def typosquat_findings(owner: str, names, popular=None) -> list:
    """Name impersonation (ruling R6) for the repository and skill names of a non-official target."""
    pop, brands = _popular(popular)
    out, seen = [], set()
    for name in names:
        if name and name not in seen:
            seen.add(name)
            hit = typosquat.check(name, owner, pop, brands)
            if hit is not None:
                out.append(hit)
    return out


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold()


def marketplace_name_finding(data: bytes, official_list) -> Finding | None:
    """A marketplace outside the official repositories that takes (or imitates) the name of an
    official marketplace (Task 3 note, spec 6.1)."""
    try:
        doc = json.loads(data[:manifests.MAX_MANIFEST].decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        return None  # a broken manifest is the scanner's finding; officiality never rests on it
    name = doc.get("name") if isinstance(doc, dict) else None
    if not isinstance(name, str) or not name.strip():
        return None
    names = {n for group in official_list.marketplaces.values() for n in group}
    if _fold(name).strip() in {_fold(n) for n in names}:
        return Finding("UAS-REPO-004", Severity.HIGH, "typosquat",
                       "The marketplace uses the name of an official marketplace but is not in the official "
                       "repository", evidence=_ev(name))
    return typosquat.check(name, "", {n: "the official marketplace" for n in names}, {})


def _read_head(path: Path, cap: int) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(cap)


def _skill_md_name(data: bytes) -> str | None:
    fields, _ = frontmatter.parse(data[:MAX_SKILL_MD].decode("utf-8", errors="replace"))
    value = fields.get("name")
    return value.strip() if isinstance(value, str) and value.strip() else None


def fetched_name_findings(root, *, owner: str, repo: str, subpath: str, official_list,
                          popular=None) -> list:
    """Name checks for a fetched, non-official copy: typosquat on the repository, folder and
    SKILL.md names, and an official marketplace name in a non-official repository."""
    root = Path(root)
    names = [repo, subpath.rsplit("/", 1)[-1] if subpath else ""]
    skill_md = root / "SKILL.md"
    if skill_md.is_file():
        try:
            names.append(_skill_md_name(_read_head(skill_md, MAX_SKILL_MD)) or "")
        except OSError:
            pass
    out = typosquat_findings(owner, names, popular)
    for rel in _MARKETPLACE_FILES:
        path = root / rel
        if path.is_file():
            try:
                hit = marketplace_name_finding(_read_head(path, manifests.MAX_MANIFEST), official_list)
            except OSError:
                continue
            if hit is not None:
                out.append(replace(hit, file=rel))
    return out


# ---- skill folders -----------------------------------------------------------------------------
def _depth(folder: str) -> int:
    return folder.count("/") + 1 if folder else 0


def resolve_skill_subpath(entries, name: str, read_name=None) -> str | None:
    """The folder of the skill ``name``: a folder holding SKILL.md whose own name is ``name`` (case
    folded), else -- when ``read_name(folder)`` is given -- one whose SKILL.md says ``name: <name>``.
    Several matches: the shallowest, then the first in path order (deterministic).  At most
    MAX_NAME_READS SKILL.md files are read, folders whose name is part of ``name`` first."""
    want = (name or "").strip().lower()
    if not want:
        return None
    folders = sorted({e.path[:-len("SKILL.md")].rstrip("/") for e in entries
                      if e.type == "blob" and (e.path == "SKILL.md" or e.path.endswith("/SKILL.md"))},
                     key=lambda d: (_depth(d), d))
    for folder in folders:
        if folder and folder.rsplit("/", 1)[-1].lower() == want:
            return folder
    if read_name is None:
        return None

    def related(folder):
        seg = folder.rsplit("/", 1)[-1].lower()
        return bool(seg) and (seg in want or want in seg)
    for folder in sorted(folders, key=lambda d: (not related(d), _depth(d), d))[:MAX_NAME_READS]:
        try:
            found = read_name(folder)
        except (HttpError, ValueError, UnicodeError):
            continue  # an unreadable SKILL.md only means this folder is not the one
        if isinstance(found, str) and found.strip().lower() == want:
            return folder
    return None


def skill_name_reader(gh, owner: str, repo: str, sha: str, entries):
    """``read_name`` for resolve_skill_subpath: the front-matter name of <folder>/SKILL.md at ``sha``."""
    sizes = {e.path: e.size for e in entries if e.type == "blob"}

    def read(folder):
        path = folder + "/SKILL.md" if folder else "SKILL.md"
        size = sizes.get(path)
        if size is not None and size > MAX_SKILL_MD:
            return None
        return _skill_md_name(gh.raw(owner, repo, sha, path))
    return read


def locate_subpath(entries, sub: str, read_name=None) -> str:
    """The folder to fetch for ``sub``: the folder itself, the folder of a file link, or the folder
    of a skill given by name (skills.sh links, ``--skill``)."""
    if not sub:
        return ""
    blobs = [e.path for e in entries if e.type == "blob"]
    if any(p.startswith(sub + "/") for p in blobs):
        return sub
    if sub in blobs:
        return sub.rpartition("/")[0]
    if "/" not in sub:
        found = resolve_skill_subpath(entries, sub, read_name)
        if found is not None:
            return found
    raise TargetError("not_found", "Nothing found at '%s' in this repository" % sub)


# ---- inventory and quick-check findings -------------------------------------------------------
def _file_kind(rel: str) -> str:
    """As scan() classifies by name: an extensionless file is text, an unknown extension "other"."""
    kind = kind_by_name(rel)
    if kind:
        return kind
    name = rel.rsplit("/", 1)[-1].lower()
    dot = name.rfind(".")
    ext = name[dot:] if dot > 0 else ""
    if not ext:
        return "instructions"
    return "media" if ext in INERT_MEDIA_EXT else "other"


def inventory(files) -> dict:
    """What the file list says: ``files`` is [(path relative to the candidate, TreeEntry)]."""
    rels = {rel for rel, _ in files}
    kinds = [_file_kind(rel) for rel, e in files if e.mode != LINK_MODE]
    dirs = [rel.lower().split("/")[:-1] for rel in rels]
    bases = {rel.lower().rsplit("/", 1)[-1] for rel in rels}
    kind = ("plugin" if rels & set(_PLUGIN_MANIFESTS) else "marketplace" if rels & set(_MARKETPLACE_FILES)
            else "skill" if "SKILL.md" in rels else "unknown")
    return {
        "kind": kind, "files": len(files), "code": kinds.count("code"),
        "binaries": kinds.count("binary"), "archives": kinds.count("archive"),
        "other": kinds.count("other"), "links": sum(1 for _, e in files if e.mode == LINK_MODE),
        "hooks": "hooks.json" in bases or any("hooks" in d for d in dirs),
        "mcp_json": bool(bases & set(_MCP_NAMES)), "lsp_json": ".lsp.json" in bases,
        "monitors": any("monitors" in d for d in dirs), "bin": any("bin" in d for d in dirs),
    }


def _unread_mcp(rel: str, why: str) -> Finding:
    return Finding("UAS-META-002", Severity.HIGH, "unscannable",
                   "An MCP configuration could not be checked, so the servers it starts are unknown",
                   file=rel, evidence=_ev(why))


def _inspect_mcp(rel: str, data: bytes) -> list:
    """The manifest inspector of scan() on one MCP configuration, alone in a temporary folder: every
    server is read, so an unpinned second package is reported too (Task 8 note).  The copy takes the
    canonical lower-case name (".MCP.json" opens as ".mcp.json" on Windows and macOS)."""
    try:
        with tempfile.TemporaryDirectory(prefix="uas-meta-") as tmp:
            (Path(tmp) / rel.rsplit("/", 1)[-1].lower()).write_bytes(data)
            found, _ = manifests.inspect(tmp, "plugin")
    except Exception as exc:  # fail closed: what it starts is unknown
        return [_unread_mcp(rel, type(exc).__name__)]
    return [replace(f, file=rel) for f in found]


def _read_findings(gh, owner, repo, sha, files, official_list) -> list:
    out, mcps = [], [(rel, e) for rel, e in files
                     if rel.rsplit("/", 1)[-1].lower() in _MCP_NAMES and e.mode != LINK_MODE]
    for i, (rel, e) in enumerate(mcps):
        if i >= MAX_MCP_FILES:
            out.append(_unread_mcp(rel, "more than %d MCP configurations" % MAX_MCP_FILES))
        elif e.size is not None and e.size > manifests.MAX_MANIFEST:
            out.append(_unread_mcp(rel, "too large"))
        else:
            try:
                out.extend(_inspect_mcp(rel, gh.raw(owner, repo, sha, e.path)))
            except (HttpError, ValueError) as exc:
                out.append(_unread_mcp(rel, type(exc).__name__))
    for rel, e in files:
        if rel in _MARKETPLACE_FILES and e.mode != LINK_MODE and (e.size or 0) <= manifests.MAX_MANIFEST:
            try:
                hit = marketplace_name_finding(gh.raw(owner, repo, sha, e.path), official_list)
            except (HttpError, ValueError):
                continue  # officiality never rests on this file; the scan reads it in full
            if hit is not None:
                out.append(replace(hit, file=rel))
    return out


def _file_findings(gh, owner, repo, sha, files, kind, official_list) -> list:
    out = []
    for rel, e in files:
        if e.mode == LINK_MODE:
            out.append(Finding("UAS-META-003", Severity.HIGH, "unscannable",
                               "Contains a symbolic link, which is rejected on download and cannot be inspected",
                               file=rel))
        else:
            out.extend(name_findings(rel, kind))
    return out + _read_findings(gh, owner, repo, sha, files, official_list)


def _mark(findings, inv, age, alternative) -> tuple[str, str]:
    notes = []
    if age is not None and age < YOUNG_DAYS:
        notes.append("author account is %d days old" % age)
    if alternative:
        notes.append("also in the official marketplace as %s" % alternative)
    severe = [f for f in findings if _RANK.get(f.severity, 3) >= 2]
    if severe:
        top = max(severe, key=lambda f: _RANK.get(f.severity, 3))
        where = top.file or top.evidence
        return "red", _one_line("; ".join([top.message + (" (%s)" % where if where else "")] + notes))
    parts = []
    if inv is not None:
        if inv["files"] == 0:
            parts.append("no files")
        if inv["code"]:
            parts.append("%d code file%s" % (inv["code"], "" if inv["code"] == 1 else "s"))
        for key, label in (("hooks", "hooks"), ("mcp_json", "MCP servers"), ("lsp_json", "language servers"),
                           ("monitors", "monitors"), ("bin", "programs in bin/"), ("archives", "archives"),
                           ("other", "files of other types")):
            if inv[key]:
                parts.append(label)
        if inv["kind"] == "marketplace":
            parts.append("a plugin marketplace (each plugin is checked on its own)")
    mediums = [f for f in findings if f.severity == Severity.MEDIUM]
    if mediums:
        parts.append("medium risk: " + mediums[0].message)
    if parts:
        return "yellow", _one_line("; ".join(["Has " + ", ".join(parts), PRELIMINARY] + notes))
    return "green", _one_line("; ".join(["Only text instructions", PRELIMINARY] + notes))


# ---- quick check ---------------------------------------------------------------------------------
def _age_days(created: str | None, now: datetime) -> int | None:
    try:
        when = datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    return max(0, (now - when).days)


def _user_created(gh, login: str) -> str | None:
    try:
        return gh.user_created_at(login)
    except RateLimited:
        raise
    except (HttpError, ValueError):
        return None  # reputation only: an unknown age is reported as unknown


def _target_info(target) -> dict:
    ref = target.repo
    return {"kind": target.kind, "raw": target.raw, "repo": ref.full if ref else None,
            "ref": ref.ref if ref else None, "sha": None, "subpath": ref.subpath if ref else "",
            "plugin": target.plugin, "marketplace": target.marketplace}


def _result(target, **fields) -> dict:
    out = {"target": _target_info(target), "official": False, "official_alternative": None, "repo": None,
           "owner": None, "inventory": None, "findings": [], "mark": "red", "reason": ""}
    out.update(fields)
    return out


def _plugin_ref(target, official_list) -> dict:
    home = official_marketplace_repo(target.marketplace, official_list)
    if home is None:
        raise TargetError("marketplace_unknown", "Unknown marketplace '%s': give the link to its GitHub "
                                                 "repository" % target.marketplace)
    out = _result(target, official=True, mark="official",
                  reason="Official marketplace %s: installed with the app's own plugin command, not "
                         "checked by design" % target.marketplace)
    out["target"]["repo"] = home
    return out


def quick_check(target, gh, *, official_list=None, popular=None, official_marketplace_index=None,
                now: datetime | None = None) -> dict:
    """The quick check of a GitHub target or a plugin reference, with the fields of the CLI table.

    ``popular``: None (the data file), ``typosquat.load_popular()``'s (names, brands), or names only.
    Raises TargetError (bad_target, not_found, marketplace_unknown); GitHub errors (RateLimited,
    HttpError) propagate for the caller to report."""
    lst = official_list if official_list is not None else load_official()
    if target.kind == "plugin_ref":
        return _plugin_ref(target, lst)
    if target.kind != "repo" or target.repo is None:
        raise TargetError("bad_target", "meta checks a GitHub or skills.sh link, owner/repo, or a "
                                        "plugin@marketplace name")
    ref, now = target.repo, now or datetime.now(timezone.utc)
    info = gh.repo(ref.owner, ref.repo)
    out = _result(target, repo={
        "full_name": info.full_name, "description": info.description[:300], "stars": info.stars,
        "forks": info.forks, "created_at": info.created_at, "pushed_at": info.pushed_at,
        "archived": info.archived, "fork": info.fork, "default_branch": info.default_branch})
    findings = []
    official = is_official_repo(ref, lst)
    moved = renamed_finding(ref, info)
    if moved is not None:
        findings.append(moved)
        official = False
    sha = None
    if official and ref.ref is not None:
        sha = gh.resolve_ref(ref.owner, ref.repo, ref.ref)
        bad = default_branch_finding(gh, ref.owner, ref.repo, sha)
        if bad is not None:
            findings.append(bad)
            official = False
    if official:
        out["target"]["sha"] = sha
        out.update(official=True, mark="official",
                   reason="Official source %s: not checked by design" % info.full_name)
        return out
    if sha is None:
        sha = gh.resolve_ref(ref.owner, ref.repo, ref.ref)
    created = _user_created(gh, info.owner_login)
    age = _age_days(created, now)
    out["owner"] = {"login": info.owner_login, "type": info.owner_type, "created_at": created, "age_days": age}
    sub = ref.subpath
    try:
        entries = gh.tree(ref.owner, ref.repo, sha)
    except TreeTruncated:  # fail closed: never an inventory of a partial listing
        entries = None
        findings.append(Finding("UAS-META-001", Severity.HIGH, "unscannable",
                                "The repository has too many files to list, so it could not be checked "
                                "without downloading it", evidence=_ev(ref.full)))
    if entries is not None:
        sub = locate_subpath(entries, sub, skill_name_reader(gh, ref.owner, ref.repo, sha, entries))
        prefix = sub + "/" if sub else ""
        files = [(e.path[len(prefix):], e) for e in entries
                 if e.type == "blob" and e.path.startswith(prefix) and len(e.path) > len(prefix)]
        out["inventory"] = inventory(files)
        findings += _file_findings(gh, ref.owner, ref.repo, sha, files, out["inventory"]["kind"], lst)
    out["target"].update(sha=sha, subpath=sub)
    findings += typosquat_findings(ref.owner, [ref.repo] + [s.rsplit("/", 1)[-1] for s in (ref.subpath, sub) if s],
                                   popular)
    index = official_marketplace_index or {}
    alternative = (index.get("%s/%s" % (ref.full.lower(), sub.lower())) if sub else None) or index.get(ref.full.lower())
    out.update(official_alternative=alternative, findings=findings)
    out["mark"], out["reason"] = _mark(findings, out["inventory"], age, alternative)
    return out
