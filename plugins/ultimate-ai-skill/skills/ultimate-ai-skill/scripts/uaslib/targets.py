"""Parse free-form user text into a Target. Never raises."""
import re
from pathlib import Path
from typing import Optional

from .models import PackageRef, RepoRef, Target
from .versions import valid_name

_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_REPO = r"[A-Za-z0-9._-]+"
_BARE = re.compile(rf"^({_OWNER})/({_REPO})\Z", re.ASCII)
# after the repository: a path, or right away the query or fragment of the page ("?tab=readme-ov-file",
# "#readme"), which is dropped as it is after tree/blob links
_GH = re.compile(rf"^(?:https?://)?(?:www\.)?github\.com/({_OWNER})/({_REPO})(?:/(.*)|[?#].*)?\Z", re.I | re.ASCII)
_SKILLS_SH = re.compile(rf"^(?:https?://)?(?:www\.)?skills\.sh/({_OWNER})/({_REPO})(?:/([^/?#]+))?/?\Z", re.I | re.ASCII)
_PLUGIN = re.compile(r"^([a-z0-9][a-z0-9._-]*)@([a-z0-9][a-z0-9_-]*)\Z", re.I | re.ASCII)
_VALUE_FLAGS = {"--skill", "-s", "--ref", "--branch", "-b", "--agent", "-a"}
_MAX_LEN = 2000
_SUB_OK = re.compile(r"^[A-Za-z0-9._@+/-]+\Z", re.ASCII)
_REF_OK = re.compile(r"^[A-Za-z0-9._/-]+\Z", re.ASCII)
_COMMIT = re.compile(r"[0-9A-Fa-f]{40}", re.ASCII)


def _safe_path(value: str, pattern) -> bool:
    if value == "":
        return True
    if not pattern.match(value) or value.startswith(("-", "/")) or value.endswith("/"):
        return False
    return all(seg not in ("", ".", "..") for seg in value.split("/"))


def _clean_repo(name: str) -> Optional[str]:
    if name.lower().endswith(".git"):
        name = name[:-4]
    if not name or name in (".", ".."):
        return None
    return name


def _repo_from_token(tok: str) -> Optional[RepoRef]:
    tok = tok.strip().strip("\"'")
    m = _SKILLS_SH.match(tok)
    if m:
        repo = _clean_repo(m.group(2))
        if repo:
            return RepoRef(m.group(1), repo, None, m.group(3) or "")
        return None
    m = _GH.match(tok)
    if m:
        repo = _clean_repo(m.group(2))
        if not repo:
            return None
        ref, sub = None, ""
        rest = (m.group(3) or "").split("?")[0].split("#")[0].strip("/")
        if rest:
            parts = rest.split("/")
            if parts[0] in ("tree", "blob") and len(parts) >= 2:
                ref = parts[1]
                sub = "/".join(parts[2:])
            elif parts[0] == "commit" and len(parts) == 2 and _COMMIT.fullmatch(parts[1]):
                ref = parts[1].lower()  # the commit itself, so an official check sees a fork commit
            else:
                return None  # pull requests, releases, issues...: not a link to files
        return RepoRef(m.group(1), repo, ref, sub)
    m = _BARE.match(tok)
    if m:
        repo = _clean_repo(m.group(2))
        if repo:
            return RepoRef(m.group(1), repo)
    return None


def _local(text: str) -> Optional[str]:
    try:
        p = Path(text.strip().strip("\"'")).expanduser()
        if p.is_dir():
            return str(p)
    except (OSError, ValueError):
        pass
    return None


def parse_target(text: str) -> Target:
    try:
        return _parse(text)
    except Exception:  # never raise on arbitrary user text
        return Target(kind="unknown", raw=text if isinstance(text, str) else "")


_PACKAGE = re.compile(r"(npm|pypi|package):([^\s=]+?)(\[[A-Za-z0-9._,-]{1,100}\])?(?:(?:@|==)([0-9A-Za-z][0-9A-Za-z.!+_-]{0,63}))?", re.I | re.ASCII)
_PAGE = re.compile(r"(?:https?://)?(?:(?:www\.)?npmjs\.com/package/(?P<npm>(?:@[^/?#\s]+/)?[^/?#\s]+)(?:/v/(?P<npm_v>[^/?#\s]+))?"
                   r"|pypi\.org/project/(?P<pypi>[^/?#\s]+)(?:/(?P<pypi_v>\d[^/?#\s]*))?)/?(?:[?#]\S*)?", re.I | re.ASCII)
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.!+_-]{0,63}", re.ASCII)


def _package(text: str) -> Optional[PackageRef]:
    """1.4.0: "npm:<name>[@<version>]", "pypi:<name>[==<version>]", "package:<name>" (its registry is not known), or a
    link to the page of a package on npmjs.com or pypi.org."""
    m, page = _PACKAGE.fullmatch(text), _PAGE.fullmatch(text)
    if m:
        eco, name, extras, version = m[1].lower(), m[2], m[3] or "", m[4]
        eco = eco if eco != "package" else "npm" if name.startswith("@") else None
    elif page:
        eco = "npm" if page["npm"] else "pypi"
        name, extras, version = page[eco], "", page[eco + "_v"]
        if version and not _VERSION.fullmatch(version):
            return None
    else:
        return None
    if extras and eco != "pypi" or not all(valid_name(e, name) for e in ((eco,) if eco else ("npm", "pypi"))):
        return None
    return PackageRef(eco, name, version, extras)


def _parse(text: str) -> Target:
    if not isinstance(text, str):
        return Target(kind="unknown", raw="")
    s = text.strip()
    if not s or len(s) > _MAX_LEN or "\x00" in s:
        return Target(kind="unknown", raw=text)

    package = _package(s.strip("\"'"))
    if package:
        return Target(kind="package", package=package, raw=text)
    path = _local(s)
    if path:
        return Target(kind="local", path=path, raw=text)

    tokens = s.split()
    skill: Optional[str] = None
    ref: Optional[str] = None
    candidates = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("-"):
            name, eq, val = tok.partition("=")
            if name in _VALUE_FLAGS:
                if not eq and i + 1 < len(tokens):
                    val = tokens[i + 1]
                    i += 1
                if name in ("--skill", "-s"):
                    skill = val.strip("\"'") or skill
                elif name in ("--ref", "--branch", "-b"):
                    ref = val.strip("\"'") or ref
            i += 1
            continue
        candidates.append(tok)
        i += 1

    for tok in candidates:
        m = _PLUGIN.match(tok)
        if m:
            return Target(kind="plugin_ref", plugin=m.group(1), marketplace=m.group(2), raw=text)
    for tok in candidates:
        r = _repo_from_token(tok)
        if r:
            if skill and not r.subpath:
                r.subpath = skill
            if ref and not r.ref:
                r.ref = ref
            if not (_safe_path(r.subpath, _SUB_OK) and _safe_path(r.ref or "", _REF_OK)):
                return Target(kind="unknown", raw=text)
            return Target(kind="repo", repo=r, raw=text)
    return Target(kind="unknown", raw=text)
