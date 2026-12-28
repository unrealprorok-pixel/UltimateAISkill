"""Quick check of a candidate before it is shown (spec 7.1), and the GitHub-side checks that the
quarantine fetch shares with it.

``quick_check`` looks at a GitHub repository without downloading it: officiality (the exact
repository from official.json and, for a pinned commit, its place on the official default branch),
the name GitHub serves the repository under (a renamed or moved repository is a repo-jacking risk),
the author account's age, an inventory of the file list (code, automatic components, binaries) and
name impersonation.  The only files read (over raw.githubusercontent.com, bounded) are the ones the
manifest inspector of ``scan()`` reads -- plugin and marketplace manifests, the configurations they
name, MCP/LSP/hook/monitor/app files, SKILL.md and command/agent Markdown -- and they go through that
same inspector, so the quick mark is never below the scan for what it reads.  The Markdown components
it reads (SKILL.md, command and agent files, at most MAX_COMPONENT_MD of them) also go through the
instruction checks of the scan itself (``scanner.instruction_findings``, the one implementation), so a
SKILL.md that is yellow or red in the scan is not green here.  It never reads the rest (other
Markdown, code, data): the quick check is a pre-filter, and the full scan decides.

The mark is preliminary: "green" means "only text, judging by the file list", never a scan verdict;
the agent still runs fetch and scan before installing.  Nothing of the candidate is executed or
imported.  SELF-SCAN SAFETY: no command line or home path is spelled out in this file.
"""
from __future__ import annotations

import json
import posixpath
import re
import unicodedata
import urllib.parse
from dataclasses import replace
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

from . import about, apps, frontmatter, popularity
from .github import LINK_MODE, RAW, TreeTruncated
from .http import HttpError, RateLimited
from .install_checks import MAX_SKILLS_NAMED, harness_package, one_skill_plugin
from .models import Finding, Severity
from .official import OFFICIAL_REASON, is_official_repo, load_official, official_marketplace_repo
from .quarantine import Limits, NameSet, path_budget, path_problem, write_new
from .safefs import scratch_dir
from .scanner import (MEDIUM_REASONS, inert, instruct, instruction_findings, manifests, name_findings,
                      rejected_finding, typosquat)
from .scanner.evasion import reveal
from .explain import SAFE_SKILL, explanation, inventory_runs, known_line, message, moved_to, plain_evidence, said_of, where
from .scanner.files import INERT_MEDIA_EXT, decode_bytes, extensionless_kind, kind_by_name
from .targets import _OWNER, _REPO
from .verdict import (ESTABLISHED_DAYS, ESTABLISHED_STARS, KNOWN_DAYS, KNOWN_STARS, NEW_DAYS, NEW_STARS, apply_author,
                      author_record, backing_findings, corroborating_findings, is_aggregator, is_known, is_rating,
                      keeps_red, orange_findings, rating_services, red_findings)

OFFICIAL_MARKETPLACE = "claude-plugins-official"
INDEX_URL = RAW + "/anthropics/claude-plugins-official/HEAD/.claude-plugin/marketplace.json"
OPENAI_INDEX_URL = RAW + "/openai/plugins/HEAD/.agents/plugins/marketplace.json"
# 1.1.1 (the owner, 2026-12-19): a plugin an official catalog of an agent's maker lists is official, wherever it is
# found: (where the catalog is, its marketplace name, whose it is)
OFFICIAL_CATALOGS = ((INDEX_URL, OFFICIAL_MARKETPLACE, "Anthropic"), (OPENAI_INDEX_URL, "openai-curated", "OpenAI"))
LISTED_REASON = "Listed in the official catalog of %s as %s: not checked by design"
PRELIMINARY = "preliminary: fetch and scan before installing"
UNREAD_CLAUSE = "not every component was read in the quick check \u2014 run fetch and scan before installing"
YOUNG_DAYS = 30
MAX_NAME_READS = 30  # SKILL.md files read to find a skill by the name in its front matter
MAX_SKILL_MD = 256_000  # bytes of a SKILL.md read for its name
MAX_MANIFESTS = 30  # manifests and the configurations they name, read by one quick check; more is high
MAX_COMPONENT_MD = 15  # SKILL.md / command / agent Markdown read; more means "not every component read"
# Limits on the references of one manifest; past any of them the reading stops with a high finding.
MAX_REFERENCES = 5000  # distinct (plugin root, named path) pairs; strings (repeats included) in one entry's field group
MAX_REFERENCE_CHECKS = 200_000  # (plugin root, named path) pairs looked at per manifest, repeats included
MAX_REFERENCE_DEPTH = 12  # nesting of a field that is searched for names
_TOO_MANY = "more than %d component references" % MAX_REFERENCES
_TOO_DEEP = "component references nested more than %d deep" % MAX_REFERENCE_DEPTH
MAX_INDEX = 5_000_000
MAX_REJECT_FINDINGS = 20  # one finding per file that fetch will reject, then one for the rest
EXEC_MODE = "100755"
_MARKETPLACE_FILES = (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json")
_MCP_NAMES = (".mcp.json", "mcp.json", "mcp_config.json")
_PLUGIN_FILES = tuple(rel for rel, _format in manifests.PLUGIN_MANIFESTS) + (manifests.EXTENSION,)
# what manifests.inspect reads: manifests by path, components by name (at any plugin root)
_MANIFEST_SUFFIXES = _PLUGIN_FILES + _MARKETPLACE_FILES + ("agents/openai.yaml",)
_COMPONENT_NAMES = ("hooks.json", ".lsp.json", ".app.json", "monitors.json", "sidecar.json",
                    "sidecars.json") + _MCP_NAMES
_CONFIG_FIELDS = ("hooks", "mcpServers", "lspServers", "monitors", "apps", "experimental")
_MD_FIELDS = ("commands", "agents")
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


_SHA = re.compile(r"[0-9a-f]{40}\Z", re.ASCII)


def parse_catalog(doc, marketplace: str, catalog: str) -> dict[str, dict]:
    """{"owner/repo" or "owner/repo/path" (lower case): {"install": "<plugin>@<marketplace>", "catalog": whose it is,
    "sha": the commit the catalog pins or None, "ref": the branch or tag it names or None}} for the plugins of an
    official catalog whose source is another GitHub repository."""
    plugins = doc.get("plugins") if isinstance(doc, dict) else None
    out: dict[str, dict] = {}
    for entry in plugins if isinstance(plugins, list) else ():
        if not isinstance(entry, dict) or not isinstance(entry.get("source"), dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not _PLUGIN_NAME.fullmatch(name):
            continue
        src = entry["source"]
        key = _source_key(src)
        if key and key not in out:
            sha, ref = src.get("sha"), src.get("ref")
            out[key] = {"install": "%s@%s" % (name, marketplace), "catalog": catalog,
                        "sha": sha if isinstance(sha, str) and _SHA.fullmatch(sha) else None,
                        "ref": ref if isinstance(ref, str) and _SUBDIR.fullmatch(ref) else None}
    return out


def catalog_description(http, plugin: str, marketplace: str, official_list) -> str:
    """What an official catalog says about its plugin ("" when it cannot be read): the description of its entry, else
    of the plugin.json in the plugin's folder (the catalog of OpenAI has none). Full run of 1.1.1 (4.6): nothing gave
    it, and Kilo Code downloaded the whole catalog, 20.5 MB. Read over the raw host, kept for a day; data, as every
    ``about``."""
    home = official_marketplace_repo(marketplace, official_list)
    if home is None:
        return ""
    codex = marketplace in official_list.marketplaces.get("codex", ())
    base = "%s/%s/HEAD/" % (RAW, home)
    try:
        doc = http.get_json(base + (".agents/plugins" if codex else ".claude-plugin") + "/marketplace.json",
                            max_bytes=MAX_INDEX)
        plugins = doc.get("plugins") if isinstance(doc, dict) else None
        entry = next((e for e in (plugins if isinstance(plugins, list) else ())
                      if isinstance(e, dict) and e.get("name") == plugin), {})
        text = about.description(plugin_json=json.dumps(entry).encode("utf-8"), kind="plugin")
        source = entry.get("source")
        path = source.get("path") if isinstance(source, dict) and source.get("source") == "local" else source
        path = path.removeprefix("./").strip("/") if isinstance(path, str) else ""
        if text or not path or not _SUBDIR.fullmatch(path) or ".." in path.split("/"):
            return text
        return about.description(plugin_json=http.get_bytes(
            base + path + ("/.codex-plugin" if codex else "/.claude-plugin") + "/plugin.json",
            max_bytes=MAX_SKILL_MD), kind="plugin")
    except Exception:  # a bonus: without it the answer stays as it was
        return ""


def parse_marketplace_index(doc) -> dict[str, str]:
    """{"owner/repo" or "owner/repo/path" (lower case): "<plugin>@claude-plugins-official"} for the
    plugins of the official marketplace whose source is another GitHub repository."""
    return {key: e["install"] for key, e in parse_catalog(doc, OFFICIAL_MARKETPLACE, "Anthropic").items()}


def official_marketplace_index(http) -> dict[str, str]:
    """The index of the official Claude marketplace, read over raw.githubusercontent.com (no API
    quota) and kept in the HTTP cache for a day."""
    return parse_marketplace_index(http.get_json(INDEX_URL, max_bytes=MAX_INDEX))


def official_catalog_index(http) -> dict[str, dict]:
    """The entries (``parse_catalog``) of every official catalog (OFFICIAL_CATALOGS), each read over
    raw.githubusercontent.com and kept in the HTTP cache for a day; a catalog that cannot be read adds nothing (then
    its plugins are checked like any other)."""
    out: dict[str, dict] = {}
    for url, marketplace, catalog in OFFICIAL_CATALOGS:
        try:
            entries = parse_catalog(http.get_json(url, max_bytes=MAX_INDEX), marketplace, catalog)
        except Exception:  # fail closed: not listed means checked
            continue
        for key, entry in entries.items():
            out.setdefault(key, entry)
    return out


def official_listing(index, full: str, sub: str) -> dict | None:
    """The entry of an official catalog that lists the folder ``sub`` of the repository ``full`` (the folder itself or
    one it lies in; a whole repository when the catalog lists the whole repository), or None. ``index``:
    ``official_catalog_index``; an entry given as the install name alone is one of Anthropic with no version."""
    if not isinstance(index, dict) or not isinstance(full, str):
        return None
    parts = [s for s in (sub or "").lower().split("/") if s]
    for i in range(len(parts), -1, -1):
        entry = index.get("/".join([full.lower()] + parts[:i]))
        if isinstance(entry, str):
            return {"install": entry, "catalog": "Anthropic", "sha": None, "ref": None}
        if isinstance(entry, dict) and isinstance(entry.get("install"), str):
            return entry
    return None


def catalog_version(listing: dict, asked, default_branch) -> bool:
    """Is the version asked for (a branch, tag or commit; None: not named) the one the catalog lists?"""
    return asked is None or asked in (listing.get("ref") or default_branch, listing.get("sha"))


# ---- findings shared with the quarantine fetch ----------------------------------------------
def renamed_finding(ref, info) -> Finding | None:
    """GitHub serves the repository under another name (spec 7.2). 1.1.3 (the owner): a move can have many reasons, so
    it is a caution of its own (medium), never red; the reasons and the card name the new address."""
    if info.full_name.lower() == ref.full.lower():
        return None
    return moved_finding(ref.full, info.full_name)


def moved_finding(old: str, new: str) -> Finding:
    return Finding("UAS-REPO-001", Severity.MEDIUM, "repojacking",
                   "The repository has moved: GitHub serves it under another name (renamed or given to another owner)",
                   evidence=_ev("%s -> %s" % (old, new)))


def default_branch_finding(gh, owner: str, repo: str, sha: str, *, default_branch=None) -> Finding | None:
    """None when ``sha`` (the exact commit that is used) is on the official repository's default
    branch.  False or any error makes the target unofficial (T11 contract); a rate limit aborts the
    whole operation instead, so nothing is treated as official either way."""
    try:
        ok = gh.on_default_branch(owner, repo, sha, default_branch=default_branch)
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


def swapped_name_finding(name, folder: str, owner: str, popular=None) -> Finding | None:
    """Issue #14 (owner decision): a skill installs under the ``name`` of its SKILL.md front matter.  When that name
    differs from the skill's ``folder`` and is the popular name of another owner (data/popular_names.json), the skill
    takes the place of that popular skill on install: the medium UAS-TYPO-006.  A copy whose folder and name are the
    same popular name stays quiet (R22), and so does the owner of the popular name.  The message names only our data
    (the popular name and its owner); the candidate's own names are in the evidence."""
    if not isinstance(name, str) or not name.strip():
        return None
    key, me = name.strip().lower(), (owner or "").strip().lower()
    if key == (folder or "").strip().lower():
        return None
    names = _popular(popular)[0]
    pop = next((p for p in names if p.lower() == key), None)
    if pop is None:
        return None
    owners = typosquat.owners_of(names[pop])
    if me in owners:
        return None
    return Finding("UAS-TYPO-006", Severity.MEDIUM, "typosquat",
                   "The skill installs under the name '%s', a popular skill by %s, although its folder is named "
                   "differently" % (pop, "/".join(sorted(owners)) or "unknown"),
                   evidence=_ev("name: %s; folder: %s" % (name.strip(), folder)))


def fetched_name_findings(root, *, owner: str, repo: str, subpath: str, official_list,
                          popular=None, extra_names=()) -> list:
    """Name checks for a fetched (or, in meta, mirrored) non-official copy: typosquat on the
    repository, folder and SKILL.md names, an official marketplace name in a non-official
    repository, and (issue #14) a SKILL.md name that is another owner's popular name under another folder."""
    root = Path(root)
    folder = subpath.rsplit("/", 1)[-1] if subpath else repo  # a skill at the root is in the repository's folder
    names = [repo, subpath.rsplit("/", 1)[-1] if subpath else "", *extra_names]
    skill_md = root / "SKILL.md"
    own_name = None
    if skill_md.is_file():
        try:
            own_name = _skill_md_name(_read_head(skill_md, MAX_SKILL_MD))
            names.append(own_name or "")
        except OSError:
            pass
    out = typosquat_findings(owner, names, popular)
    swapped = swapped_name_finding(own_name, folder, owner, popular)
    if swapped is not None:
        out.append(swapped)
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


def third_party_lookup(http, repo: str, names, warnings: list | None = None, folders=None) -> list:
    """Other services' security ratings of ``repo`` as findings (ruling R28): they can only raise the
    mark and the verdict. Never raises: a failed lookup leaves a warning in ``warnings`` and no finding.
    ``folders`` (skill_folders): a skills.sh rating of one skill of a set is tied to that skill's folder."""
    if http is None:
        return []
    try:
        from .search.providers_extra import third_party_findings
        return _tied(third_party_findings(repo, names, http, warnings=warnings), folders or {})
    except Exception as e:  # a stranger's rating is a bonus: it never stops a fetch or a check
        if isinstance(warnings, list):
            warnings.append({"code": "third_party_lookup_failed", "source": "third_party",
                             "message": "the security ratings of other services could not be read (%s)"
                                        % type(e).__name__})
        return []


def skill_folders(paths) -> dict:
    """{skill name in lower case: its folder} of the folders below the top that hold a SKILL.md (``paths``: relative,
    "/" separated); a name that two folders share is left out (1.0.2)."""
    out, twice = {}, set()
    for p in paths:
        parts = p.split("/") if isinstance(p, str) else []
        if len(parts) >= 2 and parts[-1] == "SKILL.md":
            name = parts[-2].lower()
            if name in out and out[name] != "/".join(parts[:-1]):
                twice.add(name)
            out[name] = "/".join(parts[:-1])
    return {k: v for k, v in out.items() if k not in twice}


def _tied(findings: list, folders: dict) -> list:
    """The skills.sh ratings of one skill of a set get ``rating["folder"]``: only what is found there backs them
    (verdict.backing_findings).  Other services rate the whole repository."""
    for f in findings:
        r = f.rating if isinstance(f.rating, dict) else None
        if r and str(r.get("service", "")).startswith("skills_sh_audit/") and isinstance(f.evidence, str):
            folder = folders.get(f.evidence.lower())
            if folder:
                r["folder"] = folder
    return findings


def local_skill_names(root, subpath: str = "", repo_name: str = "") -> list:
    """Skill names of a fetched folder: its own SKILL.md name, the folder name, and the folders of
    ``skills/`` and of the root that hold a SKILL.md (a bounded look; the names go into a request, so they
    are cleaned by the caller)."""
    root = Path(root)
    names = [subpath.rsplit("/", 1)[-1]] if subpath else []
    try:
        skill_md = root / "SKILL.md"
        if skill_md.is_file():
            names.append(_skill_md_name(_read_head(skill_md, MAX_SKILL_MD)) or "")
            if not subpath:
                names.append(repo_name)  # a skill at the root of a repository is listed under the repository's name
        for base in (root / "skills", root):
            if base.is_dir():
                for n, child in enumerate(sorted(base.iterdir())):
                    if n >= 200:
                        break
                    if child.is_dir() and not child.is_symlink() and (child / "SKILL.md").is_file():
                        names.append(child.name)
    except OSError:
        pass
    return names


# ---- skill folders -----------------------------------------------------------------------------
def _depth(folder: str) -> int:
    return folder.count("/") + 1 if folder else 0


def _spelt(text: str) -> str:
    """One spelling of a name: macOS may write "\u0439" as two signs."""
    return unicodedata.normalize("NFC", text)


def resolve_skill_subpath(entries, name: str, read_name=None) -> str | None:
    """The folder of the skill ``name``: a folder holding SKILL.md whose own name is ``name`` (case
    folded), else -- when ``read_name(folder)`` is given -- one whose SKILL.md says ``name: <name>``.
    Several matches: the shallowest, then the first in path order (deterministic).  At most
    MAX_NAME_READS SKILL.md files are read, folders whose name is part of ``name`` first."""
    want = _spelt(name or "").strip().lower()
    if not want:
        return None
    folders = sorted({e.path[:-len("SKILL.md")].rstrip("/") for e in entries
                      if e.type == "blob" and (e.path == "SKILL.md" or e.path.endswith("/SKILL.md"))},
                     key=lambda d: (_depth(d), d))
    for folder in folders:
        if folder and _spelt(folder.rsplit("/", 1)[-1]).lower() == want:
            return folder
    if read_name is None:
        return None

    def related(folder):
        seg = _spelt(folder.rsplit("/", 1)[-1]).lower()
        return bool(seg) and (seg in want or want in seg)
    for folder in sorted(folders, key=lambda d: (not related(d), _depth(d), d))[:MAX_NAME_READS]:
        try:
            found = read_name(folder)
        except (HttpError, ValueError, UnicodeError):
            continue  # an unreadable SKILL.md only means this folder is not the one
        if isinstance(found, str) and _spelt(found).strip().lower() == want:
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
    if not sub.isascii():
        depth, want = sub.count("/") + 1, _spelt(sub)
        for p in blobs:
            names = p.split("/")
            if _spelt("/".join(names[:depth])) == want:
                return "/".join(names[:depth if len(names) > depth else depth - 1])
    if "/" not in sub:
        found = resolve_skill_subpath(entries, sub, read_name)
        if found is not None:
            return found
    raise TargetError("not_found", "Nothing found at '%s' in this repository" % sub)


# ---- inventory and quick-check findings -------------------------------------------------------
def _file_kind(rel: str, mode=None) -> str:
    """As scan() classifies by name, never more leniently: an executable file (mode 100755) is code,
    and so is an extensionless file other than a known document -- scan() would read its interpreter
    line, meta cannot.  An unknown extension is "other"."""
    if mode == EXEC_MODE:
        return "code"
    kind = kind_by_name(rel)
    if kind:
        return kind
    name = rel.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    ext = name[dot:].lower() if dot > 0 else ""
    if not ext:
        return extensionless_kind(name.lower())
    return "media" if ext in INERT_MEDIA_EXT else "other"


# 0.4.0: what marks a repository that is neither a skill nor a plugin as an MCP server: one of these files at its
# root, or the word "mcp" in its name or folder name together with code (a list about servers has no code)
MCP_REGISTRY_FILES = ("server.json", "smithery.yaml", "smithery.yml")
MCP_SERVER_FILES = MCP_REGISTRY_FILES + _MCP_NAMES[:2]
_WORDS = re.compile(r"[^a-z0-9]+")


# 1.1.4 (its full run: mcp-toolbox, dbhub, pg-aiguide, trace-mcp, pgmcp, xbsl were not recognized): the repository says
# in its one line on GitHub that it is an MCP server; one, not servers, and not a list, a template or a way to make one
_SERVER = "(?:server|\u0441\u0435\u0440\u0432\u0435\u0440)"
_SAYS_SERVER = re.compile(r"(?<![\w-])(?:mcp|model context protocol)[\s-]{1,3}" + _SERVER + r"(?![\w-])", re.I)
_NOT_ONE = re.compile(
    r"\b(?:awesome|curated|collection|catalog(?:ue)?|directory|registry|list\s+of)\b"
    r"|\u043a\u0430\u0442\u0430\u043b\u043e\u0433|\u043f\u043e\u0434\u0431\u043e\u0440\u043a|\u0441\u043f\u0438\u0441\u043e\u043a", re.I)
_BEFORE_ONE = re.compile(
    r"\b(?:any|each|every|your|another|other|existing"
    r"|(?:build|create|develop|write|make|generate|deploy|host|test|debug|turn|convert|wrap|inspect)(?:s|ing)?(?:\s+(?:an?|the|your|any))?)"
    r"\s+(?:[\w-]+\s+){0,2}\Z", re.I)
_AFTER_ONE = re.compile(r"\s+(?:template|boilerplate|starter|framework|sdk|builder|generator|inspector|manager|client|gateway"
                        r"|proxy|list|registry|directory|catalog)\b", re.I)
_MANY = frozenset(("awesome", "list", "servers", "marketplace", "marketplaces", "catalog", "registry", "directory", "skills",
                   "plugins"))


def says_mcp_server(description) -> "bool | None":
    """Does the repository's own line on GitHub call it an MCP server? False: it calls itself a list or a collection,
    so the word in its name is no sign either (untru/1c-mcp); None: it says neither."""
    text = description if isinstance(description, str) else ""
    if _NOT_ONE.search(text):
        return False
    return any(not _BEFORE_ONE.search(text[:m.start()]) and not _AFTER_ONE.match(text, m.end())
               for m in _SAYS_SERVER.finditer(text)) or None


def mcp_server(kind: str, formats, rels, repo: str, sub: str, code: int, says: "bool | None" = None) -> bool:
    """Whether the quick check takes the candidate for an MCP server: a program that gives the agent new tools, which
    this plugin checks and the agent installs the author's way. ``rels``: its file paths, relative to the candidate;
    ``says``: the repository calls itself one (``says_mcp_server``).  1.1.4: a whole repository may be a plugin or a
    marketplace too; its .mcp.json is then a part of the plugin and no sign."""
    if kind == "skill" or kind == "unknown" and formats or kind != "unknown" and sub:
        return False
    signs = MCP_SERVER_FILES if kind == "unknown" else MCP_REGISTRY_FILES
    if any(rel.lower() in signs for rel in rels):
        return True
    named = {w for part in (repo.rpartition("/")[2], sub.rpartition("/")[2]) for w in _WORDS.split(part.lower())}
    if kind != "unknown" and named & _MANY:
        return False
    return code > 0 and (says is True and not sub or "mcp" in named and (says is not False or bool(sub)))


def inventory(files, kind: str = "unknown") -> dict:
    """What the file list says: ``files`` is [(path relative to the candidate, TreeEntry)]."""
    rels = {rel for rel, _ in files}
    kinds = [_file_kind(rel, e.mode) for rel, e in files if e.mode != LINK_MODE]
    dirs = [rel.lower().split("/")[:-1] for rel in rels]
    bases = {rel.lower().rsplit("/", 1)[-1] for rel in rels}
    return {
        "kind": kind, "files": len(files), "code": kinds.count("code"),
        "binaries": kinds.count("binary"), "archives": kinds.count("archive"),
        "other": kinds.count("other"), "links": sum(1 for _, e in files if e.mode == LINK_MODE),
        "hooks": "hooks.json" in bases or any("hooks" in d for d in dirs),
        "mcp_json": bool(bases & set(_MCP_NAMES)), "lsp_json": ".lsp.json" in bases,
        "monitors": any("monitors" in d for d in dirs), "bin": any("bin" in d for d in dirs),
        "autorun": 0, "components_read": True,
        "skills": sorted(rel.rpartition("/")[0] or "." for rel in rels
                         if rel.rsplit("/", 1)[-1] == "SKILL.md")[:MAX_SKILLS_NAMED],
    }


def _unread(rel: str, why: str) -> Finding:
    return Finding("UAS-META-002", Severity.HIGH, "unscannable",
                   "A plugin manifest or component could not be checked, so what it starts is unknown",
                   file=rel or None, evidence=_ev(why))


def _is_manifest(low: str) -> bool:
    base = low.rsplit("/", 1)[-1]
    return (low == "plugin.json" or base in _COMPONENT_NAMES
            or any(low == m or low.endswith("/" + m) for m in _MANIFEST_SUFFIXES))


def _is_component_md(low: str) -> bool:
    parts = low.split("/")
    if low.endswith(".toml"):  # a command of a Gemini CLI extension
        return "commands" in parts[:-1]
    return low.endswith((".md", ".mdx")) and (parts[-1] == "skill.md" or "commands" in parts[:-1]
                                              or "agents" in parts[:-1])


def _strings(value, out: list, depth: int = 0) -> str | None:
    """Append the strings in ``value`` to ``out``, repeats included.  None when every one was taken;
    otherwise why collecting stopped (``out`` full at MAX_REFERENCES, or nesting past
    MAX_REFERENCE_DEPTH) -- ``out`` is then incomplete and the caller must fail closed."""
    if isinstance(value, str):
        if len(out) >= MAX_REFERENCES:
            return _TOO_MANY
        out.append(value)
    elif isinstance(value, (list, dict)) and value:
        if depth >= MAX_REFERENCE_DEPTH:
            return _TOO_DEEP
        for v in value.values() if isinstance(value, dict) else value:
            why = _strings(v, out, depth + 1)
            if why:
                return why
    return None


def _resolve(base: str, value: str):
    """A manifest path relative to ``base`` (as manifests.inspect resolves it), or None."""
    v = value.strip().replace("\\", "/")
    for var in ("${CLAUDE_PLUGIN_ROOT}/", "$CLAUDE_PLUGIN_ROOT/"):
        v = v[len(var):] if v.startswith(var) else v
    if not v or "://" in v or "\0" in v or v.startswith("/") or re.match(r"[A-Za-z]:", v):
        return None
    path = posixpath.normpath(posixpath.join(base or ".", v))
    return None if path == ".." or path.startswith("../") else "" if path == "." else path


class _Listing:
    """The file list of one quick check, indexed once: lower-case path -> path, and the Markdown files
    at the root and under each folder (each list stops at MAX_COMPONENT_MD + 1: no more are read)."""

    def __init__(self, blobs):
        self.lower = {}
        for rel in sorted(blobs):
            self.lower.setdefault(rel.lower(), rel)
        self._md = self._root = None

    def markdown_under(self, folder: str):
        """Markdown files under ``folder`` (lower case) at any depth; "" means the root's own files."""
        if self._md is None:
            cap, self._md, self._root = MAX_COMPONENT_MD + 1, {}, []
            for low, rel in self.lower.items():
                if not low.endswith((".md", ".mdx")):
                    continue
                parts = low.split("/")
                if len(parts) == 1 and len(self._root) < cap:
                    self._root.append(rel)
                prefix = ""
                for part in parts[:-1]:
                    prefix = prefix + "/" + part if prefix else part
                    found = self._md.setdefault(prefix, [])
                    if len(found) < cap:
                        found.append(rel)
        return self._root if folder == "" else self._md.get(folder, ())


def _named_files(rel: str, data: bytes, listing) -> tuple:
    """(configurations, Markdown files, why the reading stopped) that a plugin or marketplace manifest
    names and the listing holds; a marketplace's local plugin sources (also under its pluginRoot)
    count as plugin roots for the names inside them.

    The third value is None when every reference was looked at.  Otherwise a limit stopped the
    reading (MAX_REFERENCES strings in an entry's sources or field group, repeats included, or
    distinct pairs; MAX_REFERENCE_CHECKS pairs; MAX_REFERENCE_DEPTH) and the caller fails closed:
    no limit drops a name silently.  Markdown files alone stop at MAX_COMPONENT_MD + 1, which the
    caller reports as "not every component was read"."""
    try:
        doc = json.loads(data.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        return {}, {}, None  # inspect reports the manifest itself
    if not isinstance(doc, dict):
        return {}, {}, None
    low = rel.lower()
    base = next((rel[:-len(m)].rstrip("/") for m in _MANIFEST_SUFFIXES if low == m or low.endswith("/" + m)), "")
    plugins, meta = doc.get("plugins"), doc.get("metadata")
    entries = [doc] + ([e for e in plugins if isinstance(e, dict)] if isinstance(plugins, list) else [])
    prefix = meta.get("pluginRoot") if isinstance(meta, dict) and isinstance(meta.get("pluginRoot"), str) else None
    configs, mds, seen, checks, cap = {}, {}, set(), 0, MAX_COMPONENT_MD + 1
    for entry in entries:
        sources = []
        why = _strings(entry.get("source"), sources)
        if why:
            return configs, mds, why
        sources = dict.fromkeys(sources)
        roots = list(sources) + ([posixpath.join(prefix, v) for v in sources] if prefix else [])
        bases = dict.fromkeys([base] + [b for b in (_resolve(base, v) for v in roots) if b is not None])
        for group, (fields, out) in enumerate(((_CONFIG_FIELDS, configs), (_MD_FIELDS, mds))):
            values = []
            for key in fields:
                why = _strings(entry.get(key), values)
                if why:
                    return configs, mds, why
            values = dict.fromkeys(values)
            checks += len(bases) * len(values)
            if checks > MAX_REFERENCE_CHECKS:
                return configs, mds, _TOO_MANY
            for b in bases:
                for v in values:
                    if (group, b, v) in seen:
                        continue
                    seen.add((group, b, v))
                    if len(seen) > MAX_REFERENCES:
                        return configs, mds, _TOO_MANY
                    target = _resolve(b, v)
                    if target is None:
                        continue
                    hit = listing.lower.get(target.lower())
                    if hit and (out is configs or len(mds) < cap):
                        out[hit] = None
                    elif not hit and out is mds:
                        # a folder of commands or agents; the plugin root ("./") means its own .md files
                        # only, as manifests.inspect reads it
                        for m in listing.markdown_under(target.lower()):
                            if len(mds) >= cap:
                                break
                            mds.setdefault(m)
    return configs, mds, None


_ITS_SKILL = re.compile(r"skills/[^/]+/SKILL\.md")


def _components(gh, owner: str, repo: str, sha: str, files, root: Path, sub: str = "") -> tuple:
    """Mirror into ``root`` the files manifests.inspect reads, with their relative paths, and run it
    there: (findings, kind as scan() detects it, its formats (the names of apps.FORMATS), automatic entries, every
    component read, the bytes of the files read by their relative paths -- R48 takes the root SKILL.md and
    plugin.json from there).

    A manifest or named configuration that cannot be read (error, too large, unsafe path, more than
    MAX_MANIFESTS, too many references) is a high finding; a Markdown component left unread only stops
    the mark from being green."""
    blobs = {rel: e for rel, e in files if e.mode != LINK_MODE}
    listing = _Listing(blobs)
    order = (lambda r: (r.count("/"), r))
    base, names, findings = root.resolve(), NameSet(), []

    def copy(rel) -> str | None:
        e = blobs[rel]
        if e.size is not None and e.size > manifests.MAX_MANIFEST:
            return "too large"
        try:
            data = gh.raw(owner, repo, sha, e.path, max_bytes=manifests.MAX_MANIFEST)
        except (HttpError, ValueError) as exc:  # TooLarge included
            return type(exc).__name__
        why = path_problem(rel) or write_new(base, rel.split("/"), names, lambda out: out.write(data))
        copied[rel] = data
        return why

    copied = {}
    # 1.4.2 (agnix): 40 samples of its tests were "too many manifests": those are left to the full check
    found = [r for r in blobs if _is_manifest(r.lower())]
    queue = sorted((r for r in found if not inert.is_sample(r)), key=order)
    complete = len(queue) == len(found)
    mds = dict.fromkeys(sorted((r for r in blobs if _is_component_md(r.lower())),
                               key=lambda r: (inert.is_sample(r), order(r)))[:MAX_COMPONENT_MD + 1])
    done = set()
    for rel in queue:  # grows while manifests name more files
        if rel in done:
            continue
        done.add(rel)
        if len(done) > MAX_MANIFESTS:
            findings.append(_unread(rel, "more than %d manifests" % MAX_MANIFESTS))
            break
        why = copy(rel)
        if why:
            findings.append(_unread(rel, why))
        elif rel.lower().endswith(("plugin.json", "marketplace.json", manifests.EXTENSION)):
            configs, more, overflow = _named_files(rel, copied[rel], listing)
            if overflow:  # some names were not looked at: never a mark from a partial reading
                findings.append(_unread(rel, overflow))
            queue.extend(c for c in configs if c not in done)
            for m in more:
                if len(mds) > MAX_COMPONENT_MD:
                    break
                mds.setdefault(m)
    for k, rel in enumerate(mds):
        if k >= MAX_COMPONENT_MD or copy(rel):
            complete = False
            if k >= MAX_COMPONENT_MD:
                break
    harness = False  # a plugin of DeepSeek Harness is an npm package that says so; unreadable: not known, no finding
    if "package.json" in blobs and ("package.json" in copied or copy("package.json") is None):
        harness = harness_package(root) is not None
    tops = {rel.split("/")[0] for rel in blobs}
    for part in manifests.NATIVE_PARTS:  # parts of a plugin that were not read here
        if part in tops and part not in blobs and not (root / part).exists():
            (root / part).mkdir()
    kind = manifests.detect_kind(root)
    if kind == "unknown" and "SKILL.md" in blobs:
        kind = "skill"
    formats = manifests.plugin_formats(root) if kind == "plugin" else []
    if kind == "skill" or kind == "plugin" and one_skill_plugin(root, tops):
        formats.insert(0, "skill")
    elif formats == ["antigravity"] and any(_ITS_SKILL.fullmatch(rel) for rel in blobs):
        formats.insert(0, "skill")  # 1.4.2: the manifest adds an app; each skill in its folder works in all of them
    if harness:
        formats.append("dsh")
    try:
        found, caps = manifests.inspect(root, kind)
    except Exception as exc:  # fail closed: what starts automatically is unknown
        return findings + [_unread("", type(exc).__name__)], kind, formats, 1, complete, copied
    seen = {(f.rule, f.file, f.line) for f in found}
    # whose packages are the candidate's own (R38b): the repository we asked about and the folder of the
    # skill, plus the names of the SKILL.md files read here -- the same Origin scan() builds
    origin = instruct.origin(owner, repo, [sub.rsplit("/", 1)[-1]] if sub else (), (
        (rel, decode_bytes(data)) for rel, data in copied.items() if rel.rsplit("/", 1)[-1].lower() == "skill.md"))
    for rel in mds:  # the text of the components read: the scan's own instruction checks
        if rel not in copied or not rel.lower().endswith((".md", ".mdx")):
            continue
        try:
            more = instruction_findings(rel, decode_bytes(copied[rel]), origin)
        except Exception as exc:  # fail closed, as scan() does for a file it fails on
            more = [_unread(rel, type(exc).__name__)]
        for f in more:
            if (f.rule, f.file, f.line) not in seen:
                seen.add((f.rule, f.file, f.line))
                found.append(f)
    found = inert.samples(found, [(rel, partial(decode_bytes, data)) for rel, data in copied.items()])
    return findings + found, kind, formats, len(caps.autorun), complete, copied


def fetch_rejections(entries, sub: str = "", limits: Limits | None = None) -> list:
    """The entries under ``sub`` that quarantine.fetch_github will reject, with the same reasons and in
    the same order (links, unsafe or reserved names, size and count limits, name collisions);
    folders and submodules are skipped as the fetch skips them."""
    limits, budget = limits or Limits(), path_budget()
    prefix = sub + "/" if sub else ""
    names, out, files, total = NameSet(), [], 0, 0
    for e in entries:
        if not e.path.startswith(prefix) or len(e.path) == len(prefix) or e.type in ("tree", "commit"):
            continue
        rel = e.path[len(prefix):]
        why = ("special" if e.type != "blob" else "link" if e.mode == LINK_MODE
               else path_problem(rel, full=e.path, budget=budget))
        if why is None:
            size, segs = e.size or 0, rel.split("/")
            if e.size is not None and e.size > limits.max_file_bytes:
                why = "oversize"
            elif files >= limits.max_files:
                why = "too_many_files"
            elif total + size > limits.max_total_bytes:
                why = "total_size"
            elif names.clash(segs):
                why = "collision"
            else:
                names.add(segs)
                files, total = files + 1, total + size
        if why:
            out.append({"name": rel, "reason": why})
    return out


def _file_findings(entries, sub, files, kind) -> list:
    """Name-only findings, and the scan's own finding for every file the fetch will reject."""
    out = [f for rel, e in files if e.mode != LINK_MODE for f in name_findings(rel, kind)]
    rejected = fetch_rejections(entries, sub)
    out += [rejected_finding(r["name"], r["reason"]) for r in rejected[:MAX_REJECT_FINDINGS]]
    rest = rejected[MAX_REJECT_FINDINGS:]
    if rest:  # one finding for the rest: medium (R45) only when every one of them is a size, count or path limit
        first = next((r for r in rest if r["reason"] not in MEDIUM_REASONS), rest[0])
        out.append(replace(rejected_finding(first["name"], first["reason"]),
                           evidence="%s; %d more files will be rejected" % (first["reason"], len(rest))))
    return out


def name_at_top(skill_md: "bytes | None", sub: str) -> str:
    """The name that the SKILL.md at the top of a whole repository gives itself, when it is a plain one, else "".  Full run of
    1.4.1: pdf-converter, with 9,881 installs in the list, was "pdf-converter-mineru, 55 stars" by the link to it."""
    name = _skill_md_name(skill_md) if skill_md and not sub else None
    return name if name and SAFE_SKILL.match(name) else ""


def skills_sh_slug(asked: str, located: str, repo: str) -> str:
    """The skill's name on skills.sh, the same for the quick check and the deep check (issue #15): a skill
    asked for by its name (a skills.sh link, ``--skill``) keeps that name even when its folder is named
    otherwise; a folder or file link gives the folder found; no path, the repository's name."""
    name = (asked or "").strip("/")
    if name and "/" not in name and located and located.rsplit("/", 1)[-1] != name:
        return name
    if located:
        return located.rstrip("/").rsplit("/", 1)[-1]
    return repo


def author_history(http, owner: str, repo: str, skill: str, login, age_days, stars, *, for_proven=False) -> dict:
    """The author's measured history (``verdict.author_record``). Its installs come from ``skill_installs``
    only: the count the skills.sh cache holds (what the list read), else the skill's page, which is asked
    only when the answer could change the state (an old account without the stars, or a young one with
    few) or, with ``for_proven`` (``meta``), for a skill of a collection, whose only measure of popularity
    it is (R49; a collection's stars and owner never count, so the state stays the same). The quick check
    and the deep check both come here, with the same ``skill`` (``skills_sh_slug``), so they see the same
    count (issue #15); no caller can put another catalog's count in its place."""
    from .search.providers_skills_sh import skill_installs
    could_matter = isinstance(age_days, int) and isinstance(stars, int) and (
        age_days > ESTABLISHED_DAYS and stars <= ESTABLISHED_STARS or age_days < NEW_DAYS and stars < NEW_STARS
        or age_days >= KNOWN_DAYS and stars < KNOWN_STARS)  # 1.1.1: the installs can make it a well-known project
    could_matter = could_matter or bool(for_proven) and is_aggregator(owner, repo)
    installs = skill_installs(http if could_matter else None, owner, repo, skill or repo)
    return author_record(login, age_days, stars, installs, aggregator=is_aggregator(owner, repo))


def _mark(findings, inv, age, alternative, author=None) -> tuple[str, str]:
    notes = []
    if age is not None and age < YOUNG_DAYS:
        notes.append("author account is %d days old" % age)
    if alternative:
        notes.append("also in the official marketplace as %s" % alternative)
    severe = red_findings(findings)  # the one rule for red: clear harm (1.1.3)
    risky = [] if severe else orange_findings(findings)
    if (severe or risky) and is_known(author) and not keeps_red(findings):  # 1.1.1: at most yellow
        top = max(severe or risky, key=lambda f: _RANK.get(f.severity, 3))
        said = message(top) + (where(top) or plain_evidence(top))
        return "yellow", _one_line("; ".join(["A" + known_line(author)[0][1:] + ": " + said, PRELIMINARY] + notes))
    if severe:
        top = max(severe, key=lambda f: _RANK.get(f.severity, 3))
        # our rule messages, a short plain file name or a plain repository name: never free candidate text
        return "red", _one_line("; ".join([message(top) + (where(top) or plain_evidence(top))] + notes))
    if risky:  # 0.4.0: risky powers, or what we cannot call malicious with confidence (1.1.3)
        top = max(risky, key=lambda f: _RANK.get(f.severity, 3))
        backing = backing_findings(findings) if is_rating(top) and len(rating_services(findings)) < 2 else []
        if backing:  # one service plus a finding of ours: name both
            notes.insert(0, "backed by our own finding: " + message(backing[0]) + where(backing[0]))
        return "orange", _one_line("; ".join([message(top) + (where(top) or plain_evidence(top)), PRELIMINARY]
                                             + notes))
    parts = []
    if inv is not None:
        if inv["files"] == 0:
            parts.append("no files")
        if inv["code"]:
            parts.append("%d code file%s" % (inv["code"], "" if inv["code"] == 1 else "s"))
        for key, label in (("autorun", "components that start automatically"), ("hooks", "hooks"),
                           ("mcp_json", "MCP servers"), ("lsp_json", "language servers"), ("monitors", "monitors"),
                           ("bin", "programs in bin/"), ("archives", "archives"), ("other", "files of other types")):
            if inv[key]:
                parts.append(label)
        if inv["kind"] in ("plugin", "marketplace"):  # backstop: a plugin is never green here
            parts.append("a plugin%s (its components are checked in the deep scan)"
                         % (" marketplace" if inv["kind"] == "marketplace" else ""))
    unread = inv is not None and not inv["components_read"]
    mediums = [f for f in findings if f.severity == Severity.MEDIUM]
    if mediums:
        parts.append("medium risk: " + message(mediums[0]) + (" (new address: github.com/%s)" % moved_to(mediums[0])
                                                                 if moved_to(mediums[0]) else ""))
    rated = [f for f in findings if is_rating(f)]
    if rated:  # one service only (more would be orange): yellow, and say who
        parts.append("rated risky by one service, not confirmed: " + message(rated[0]))
    if parts or unread:  # the unread-components note is a clause of its own, never part of "Has ..."
        clauses = ["Has " + ", ".join(parts)] if parts else []
        clauses.append(PRELIMINARY)
        if unread:
            clauses.append(UNREAD_CLAUSE)
        return "yellow", _one_line("; ".join(clauses + notes))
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
           "owner": None, "inventory": None, "findings": [], "mark": "red", "reason": "",
           "about": about.empty(), "proven": False, "formats": [], "fits": []}  # R48: official sources are not read
    # (but the description of an official skill a catalog names: _official_folder)
    out.update(fields)
    return out


def _plugin_ref(target, official_list) -> dict:
    home = official_marketplace_repo(target.marketplace, official_list)
    if home is None:
        raise TargetError("marketplace_unknown", "Unknown marketplace '%s': give the link to its GitHub "
                                                 "repository" % target.marketplace)
    out = _result(target, official=True, mark="official", proven=True,
                  reason="Official marketplace %s: installed with the app's own plugin command, not "
                         "checked by design" % target.marketplace)
    out["target"]["repo"] = home
    formats = [a for a in sorted(official_list.marketplaces) if target.marketplace in official_list.marketplaces[a]]
    out.update(formats=formats, fits=apps.fits("plugin", formats))
    return out


def _official_folder(gh, ref, sha, default_branch: str, lst) -> dict:
    """Where an official skill that a catalog names by its name alone (skills.sh: owner/repo/name) really is,
    and the official plugin it is part of (the 3-PC test: meta gave back the bare name, so neither the folder
    to fetch nor the plugin to install was known). A name that is not in the repository any more (a stale
    catalog entry) raises not_found. Only the file list is read, and of the skill's SKILL.md its name and its
    description (full run of 1.0.3: the official code-review came without one; the description is data, as every
    ``about``, and nothing of it is checked)."""
    sha = sha or gh.resolve_ref(ref.owner, ref.repo, ref.ref, default_branch=default_branch)
    try:
        entries = gh.tree(ref.owner, ref.repo, sha)
    except TreeTruncated:
        return {"sha": sha}
    sub = locate_subpath(entries, ref.subpath, skill_name_reader(gh, ref.owner, ref.repo, sha, entries))
    found = {"sha": sha, "subpath": sub}
    sizes = {e.path: e.size for e in entries if e.type == "blob"}
    skill_md = sub + "/SKILL.md" if sub else "SKILL.md"
    if skill_md in sizes and (sizes[skill_md] or 0) <= MAX_SKILL_MD:
        try:  # the raw host, no API request; a failure only leaves the description out
            found["description"] = about.description(skill_md=gh.raw(ref.owner, ref.repo, sha, skill_md))
        except (HttpError, OSError, ValueError):
            pass
    blobs = set(sizes)
    parts = sub.split("/")
    for i in range(len(parts) - 1, 0, -1):  # the plugin's folder holds the skill's folder
        folder = "/".join(parts[:i])
        if folder + "/.claude-plugin/plugin.json" in blobs:
            market = next((m for m in sorted(lst.marketplaces.get("claude", ()))
                           if official_marketplace_repo(m, lst) == ref.full.lower()), None)
            if market is not None:
                found["plugin"] = {"folder": folder, "marketplace": market}
            break
    return found


def _official_description(gh, ref, sha, default_branch: str) -> str:
    """What an official skill given by the link to its folder, or to its SKILL.md, says it does (full run of 1.1.4: the
    agent wrote "judging by the name"). One file of the raw host, no list of files; "" when there is none."""
    folder = ref.subpath[:-len("SKILL.md")].rstrip("/") if ref.subpath.endswith("SKILL.md") else ref.subpath
    if not folder:
        return ""
    try:
        sha = sha or gh.resolve_ref(ref.owner, ref.repo, ref.ref, default_branch=default_branch)
        return about.description(skill_md=gh.raw(ref.owner, ref.repo, sha, folder + "/SKILL.md", max_bytes=MAX_SKILL_MD))
    except (HttpError, OSError, ValueError):
        return ""


def quick_check(target, gh, *, official_list=None, popular=None, official_marketplace_index=None,
                now: datetime | None = None, third_party_http=None, settle_proven: bool = True,
                describe: bool = False) -> dict:
    """The quick check of a GitHub target or a plugin reference, with the fields of the CLI table.

    ``popular``: None (the data file), ``typosquat.load_popular()``'s (names, brands), or names only.
    Raises TargetError (bad_target, not_found, marketplace_unknown); GitHub errors (RateLimited,
    HttpError) propagate for the caller to report.  ``third_party_http`` (an Http): when given, other
    services' security ratings of a non-official repository are looked up and added as findings, so the
    mark can only go up (ruling R28); a failed lookup becomes ``warnings`` in the result.  ``proven`` is True,
    False, or None (not known: a skill of a collection whose skills.sh installs were not found); with
    ``settle_proven`` (``meta``; a list's quick check has its own counts) those installs are looked up.
    ``describe``: no catalog of a search gave this one a description, so an official skill's own is read (full run of
    1.1.2, 8.2: the official code-review stood first in a list with nothing on what it does)."""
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
        if moved_to(moved):
            out["moved_to"] = moved_to(moved)
    sha = None
    if official and ref.ref is not None:
        sha = gh.resolve_ref(ref.owner, ref.repo, ref.ref, default_branch=info.default_branch)
        bad = default_branch_finding(gh, ref.owner, ref.repo, sha, default_branch=info.default_branch)
        if bad is not None:
            findings.append(bad)
            official = False
    if official:
        out["target"]["sha"] = sha
        # meta of a skill a catalog names (no branch, a name, not a folder path): where it really is
        if (settle_proven or describe) and ref.ref is None and ref.subpath and "/" not in ref.subpath:
            try:
                folder = _official_folder(gh, ref, sha, info.default_branch, lst)
            except (HttpError, OSError):
                if settle_proven:
                    raise
                folder = {}  # in a list it is a bonus: the mark stands without it
            said = folder.pop("description", "")
            out["target"].update(folder)
        else:
            said = _official_description(gh, ref, sha, info.default_branch) if settle_proven or describe else ""
        if said:
            out["about"] = {"description": said, "readme": ""}
        out.update(official=True, mark="official", proven=True,
                   reason=OFFICIAL_REASON % info.full_name)
        return out
    if sha is None:  # resolved once, without reading the repository again
        sha = gh.resolve_ref(ref.owner, ref.repo, ref.ref, default_branch=info.default_branch)
    created = _user_created(gh, info.owner_login)
    age = _age_days(created, now)
    out["owner"] = {"login": info.owner_login, "type": info.owner_type, "created_at": created, "age_days": age}
    sub, called = ref.subpath, ""
    try:
        entries = gh.tree(ref.owner, ref.repo, sha)
    except TreeTruncated:  # fail closed: never an inventory of a partial listing
        entries = None
        findings.append(Finding("UAS-META-001", Severity.HIGH, "unscannable",
                                "The repository has too many files to list, so it could not be checked "
                                "without downloading it", evidence=_ev(ref.full)))
    asked = ref.subpath.rsplit("/", 1)[-1] if ref.subpath else ""
    if entries is None:
        findings += typosquat_findings(ref.owner, [ref.repo, asked], popular)
    else:
        sub = locate_subpath(entries, sub, skill_name_reader(gh, ref.owner, ref.repo, sha, entries))
        prefix = sub + "/" if sub else ""
        files = [(e.path[len(prefix):], e) for e in entries
                 if e.type == "blob" and e.path.startswith(prefix) and len(e.path) > len(prefix)]
        with scratch_dir("uas-meta-") as tmp:
            found, kind, formats, autorun, complete, copied = _components(gh, ref.owner, ref.repo, sha, files,
                                                                          Path(tmp), sub)
            found += fetched_name_findings(tmp, owner=ref.owner, repo=ref.repo, subpath=sub, official_list=lst,
                                           popular=popular, extra_names=[asked])
        out["inventory"] = inventory(files, kind)
        called = name_at_top(copied.get("SKILL.md"), sub)
        out.update(formats=formats, fits=apps.fits(kind, formats) if formats else [])
        # R48: what it says about itself (data for the list, never a reason for the mark)
        out["about"] = about.about(gh, ref.owner, ref.repo, sha, entries, sub, copied, kind)
        out["inventory"].update(autorun=autorun, components_read=complete)
        if mcp_server(kind, formats, [rel for rel, _e in files], ref.repo, sub, out["inventory"]["code"],
                      says_mcp_server(info.description)):
            out["mcp_server"] = True  # 0.4.0: listed apart by a search; said only when it is one
        findings += inert.samples(_file_findings(entries, sub, files, kind) + found,
                                  [(rel, partial(decode_bytes, data)) for rel, data in copied.items()])
    if third_party_http is not None:
        from .search.providers_extra import skill_names_from_paths
        # a skill in a folder is asked about alone (with the skills inside its folder), never with its
        # neighbours: their ratings are not its own (the 3-PC test); a whole repository, by all its skills
        prefix = sub + "/" if sub else ""
        paths = [e.path[len(prefix):] for e in entries or () if e.type == "blob" and e.path.startswith(prefix)]
        warnings: list = []
        names = skill_names_from_paths(paths, sub or asked, "" if sub else ref.repo)
        findings += third_party_lookup(third_party_http, ref.full, names, warnings, skill_folders(paths))
        if warnings:
            out["warnings"] = warnings
    out["target"].update(sha=sha, subpath=sub, **({"skill": called} if called and called != ref.repo else {}))
    listing = official_listing(official_marketplace_index or {}, ref.full, sub)
    alternative = listing["install"] if listing else None
    if listing is not None and moved is None and catalog_version(listing, ref.ref, info.default_branch):
        # 1.1.1 (the owner): a folder an official catalog lists is official, at the version the catalog lists
        out["target"]["sha"] = listing["sha"] or sha
        out.update(official=True, official_alternative=alternative, official_catalog=listing["catalog"],
                   mark="official", proven=True, findings=[], reason=LISTED_REASON % (listing["catalog"], alternative))
        return out
    out.update(official_alternative=alternative, findings=findings)
    inv = out["inventory"]
    author = author_history(third_party_http, ref.owner, ref.repo, skills_sh_slug(ref.subpath, sub, called or ref.repo),
                            info.owner_login, age, info.stars, for_proven=settle_proven)
    out["author"] = author
    # R49: proven by what meta knows (the skills.sh installs of author_history, the repository's own stars);
    # a direct link is never hidden, this only says whether it is new or little-known. A collection's skill
    # has only its skills.sh installs: when they are not known, neither is its popularity (None)
    proven = popularity.proven(installs=author.get("installs"), stars=info.stars, owner=ref.owner, repo=ref.repo)
    unknown = proven is not True and author.get("installs") is None and is_aggregator(ref.owner, ref.repo)
    out["proven"] = None if unknown else proven is True
    # R40: no inventory means the files could not be listed, which is not "only text"
    # ... and a finding of the families that make scan() say "not only text" does too
    told_to_run = any(f.category in ("remote_exec", "permissions", "packages") for f in findings)
    findings = apply_author(findings, text_only=inv is not None and not inventory_runs(inv) and not told_to_run,
                            author=author)
    out["findings"] = findings
    out["mark"], out["reason"] = _mark(findings, inv, age, alternative, author)
    why = explanation(out["mark"], findings, inventory=inv, unread=inv is not None and not inv["components_read"],
                      known=author)
    if why:  # yellow and red only (R39); 1.4.2: a server and a plugin are called that here too, as in the full check
        out["explanation"] = said_of(why, "server" if out.get("mcp_server") else (inv or {}).get("kind"))
    return out
