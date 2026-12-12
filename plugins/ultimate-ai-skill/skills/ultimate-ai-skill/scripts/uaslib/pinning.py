"""Version pinning (spec 7.2/8, ruling R24): fix the version of packages that a plugin's MCP or
LSP server downloads at start, so the code that was checked is the code that runs.

Scope: only JSON ``args`` arrays of ``.mcp.json``/``mcp.json``/``.lsp.json`` and of the
``mcpServers``/``lspServers`` of a plugin manifest (inline or by a reference inside the folder),
for npm, PyPI and GitHub git packages.  Everything else that is unpinned (hook or shell command
strings, front matter, docker images, other git hosts, custom package indexes, ...) is reported
as unpinnable by the caller and stays high.  Shell strings are never edited.

Registry answers are untrusted: a name is validated before it goes into a URL (and percent-encoded
there), a version is validated against a strict grammar before it is written.  Nothing of the
candidate is executed; only JSON is read and one string of an ``args`` array is replaced.

Writing is all or nothing: every file is rebuilt in memory first, then replaced atomically
(temporary file in the same folder plus ``os.replace``); if a replacement fails, the files already
replaced are restored from their original bytes.
"""
from __future__ import annotations

import json
import os
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from .scanner import manifests

MAX_MANIFEST = manifests.MAX_MANIFEST
_MAX_SHOWN = 100

_NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*", re.ASCII)
_PY_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", re.ASCII)
_SEMVER = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?",
                     re.ASCII)
_PEP440 = re.compile(r"(?:\d+!)?\d+(?:\.\d+)*(?:[-._]?(?:a|b|c|rc|alpha|beta|pre|preview|post|rev|r|dev)[-._]?\d*)*"
                     r"(?:\+[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)*)?", re.ASCII | re.IGNORECASE)
_SHA = re.compile(r"[0-9a-f]{40}", re.ASCII)
_GIT_REF = re.compile(r"[A-Za-z0-9._/-]{1,100}", re.ASCII)
_GH_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", re.ASCII)
_GH_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}", re.ASCII)
_GIT_URL = re.compile(r"git\+https://github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9._-]+?)(?:\.git)?"
                      r"(?:@([^#@]+))?(?:#(.*))?", re.ASCII | re.DOTALL)
_GIT_SHORT = re.compile(r"github:([A-Za-z0-9-]+)/([A-Za-z0-9._-]+?)(?:#(.*))?", re.ASCII | re.DOTALL)
_PY_TOKEN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9._, -]*\])?\s*(.*)", re.DOTALL)
_PY_SPECIFIER = re.compile(r"[<>=!~][<>=!~0-9A-Za-z.*,+ !-]*", re.ASCII)
_PY_TAG = re.compile(r"[A-Za-z0-9._-]+", re.ASCII)

NPM_URL = "https://registry.npmjs.org/%s/latest"
PYPI_URL = "https://pypi.org/pypi/%s/json"
_MAX_REGISTRY_BYTES = 20_000_000

# options and environment variables that move a package to somewhere other than the public
# registry (a version number does not fix the code there, and the public answer would be about
# another package)
_CUSTOM = manifests._CUSTOM_INDEX
_CUSTOM_ENV = re.compile(r"REGISTRY|INDEX|FIND_LINKS|PIP_|NPM_CONFIG|UV_|PIPX_", re.IGNORECASE)


class PinError(Exception):
    """A target cannot be pinned (the reason is shown to the user); the others still can."""


@dataclass
class PinTarget:
    file: str            # path inside the folder, "/" separated
    server: str          # key of the server
    arg_index: int       # index in the server's ``args``
    ecosystem: str       # "npm" | "pypi" | "git"
    package: str
    current: str         # the exact argument that names the package (before)
    locator: tuple = ()  # keys that lead to the ``args`` list inside the JSON document
    family: str = ""     # "npm" | "uvx" | "pipx" | "pip": the program that downloads it
    role: str = "positional"  # "positional" | "from" | "with" | "spec" | "package"


@dataclass
class Skipped:
    file: str
    server: str
    package: "str | None"
    reason: str

    def as_dict(self) -> dict:
        return {"file": self.file, "server": self.server, "package": self.package, "reason": self.reason}


# ---- reading ----------------------------------------------------------------------------------
def _safe_file(root: Path, rel: str) -> "Path | None":
    """The regular file ``rel`` inside ``root``; None for a missing file, a link anywhere on the
    way, or a path that leaves the folder."""
    if not rel or "\0" in rel or rel.startswith("/") or ".." in rel.split("/"):
        return None
    cur = Path(root)
    for part in rel.split("/"):
        cur = cur / part
        if os.path.islink(cur):
            return None
    try:
        if not cur.is_file() or Path(root).resolve() not in cur.resolve().parents:
            return None
    except OSError:
        return None
    return cur


def _load_json(path: Path):
    """(document, raw bytes); PinError unless the file is strict JSON without duplicate keys."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_MANIFEST + 1)
    except OSError:
        raise PinError("the file could not be read") from None
    if len(raw) > MAX_MANIFEST:
        raise PinError("the file is larger than the scanner reads")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=manifests._no_duplicates), raw
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise PinError("not strict JSON (comments, duplicate keys or a bad encoding)") from None


def _shown(value) -> str:
    return str(value)[:_MAX_SHOWN]


def _family(command, args) -> "str | None":
    """The kind of program that downloads the package, looking through ``cmd /c`` and ``env``."""
    prog = manifests._program(command)
    a = list(args)
    for _ in range(4):
        if prog == "cmd":
            k = 0
            while k < len(a) and a[k].startswith("/") and len(a[k]) == 2:
                k += 1
        elif prog == "env":
            k = 0
            while k < len(a) and (a[k].startswith("-") or "=" in a[k]):
                k += 1
        else:
            break
        if k >= len(a):
            return None
        prog, a = manifests._program(a[k]), a[k + 1:]
    head = a[0].lower() if a else ""
    if prog in ("npx", "pnpx", "bunx"):
        return "npm"
    if (prog == "bun" and head == "x") or (prog in ("pnpm", "yarn") and head == "dlx") or (
            prog == "npm" and head in ("exec", "x")):
        return "npm"
    if prog == "uvx" or (prog == "uv" and (a[:2] == ["tool", "run"] or head == "run")):
        return "uvx"
    if prog == "uv" and a[:2] == ["pip", "install"]:
        return "pip"
    if prog == "pipx" and head == "run":
        return "pipx"
    if (prog in ("pip", "pip3") and head == "install") or (
            prog in ("python", "python3", "py") and a[:3] == ["-m", "pip", "install"]):
        return "pip"
    return None


def _role(args, idx) -> str:
    arg = args[idx]
    prev = args[idx - 1] if idx > 0 else ""
    if arg.startswith("--from=") or prev == "--from":
        return "from"
    if arg.startswith(("--with=", "-w=")) or prev in ("--with", "-w"):
        return "with"
    if arg.startswith("--spec=") or prev == "--spec":
        return "spec"
    if arg.startswith("--package=") or prev in ("-p", "--package"):
        return "package"
    return "positional"


def _has_custom_source(cfg, args) -> bool:
    if any(a.partition("=")[0] in _CUSTOM for a in args):
        return True
    env = cfg.get("env")
    return isinstance(env, dict) and any(_CUSTOM_ENV.search(str(k)) for k in env)


def _replace_token(arg: str, token: str, new: str) -> "str | None":
    """``arg`` with the package token replaced (the whole argument, or the value of ``--opt=value``)."""
    if arg == token:
        return new
    if arg.startswith("-") and arg.endswith("=" + token):
        return arg[:len(arg) - len(token)] + new
    return None


def _server_targets(rel, name, cfg, path, targets, skipped):
    cmd, args = cfg.get("command"), cfg.get("args", [])
    if not isinstance(cmd, str) or not isinstance(args, list) or not all(isinstance(x, str) for x in args):
        return
    for s in manifests._specs(cmd, args) or ():
        pkg = s.get("package")
        if pkg is None or s.get("pinned"):
            continue
        eco, idx, token = s["ecosystem"], s.get("arg_index"), s.get("token")

        def skip(reason, pkg=pkg):
            skipped.append(Skipped(rel, _shown(name), _shown(pkg), reason))
        if eco not in ("npm", "pypi", "git"):
            skip("%s packages are not pinned by this tool" % eco)
        elif not isinstance(idx, int) or not 0 <= idx < len(args) or not token:
            skip("the package is inside a shell command string, which is never edited")
        elif _replace_token(args[idx], token, token) is None:
            skip("the argument is a combined list or an unusual form")
        elif _has_custom_source(cfg, args):
            skip("the package comes from a custom registry or index")
        elif _family(cmd, args) is None:
            skip("the program that downloads it is not a plain package runner")
        else:
            targets.append(PinTarget(rel, _shown(name), idx, eco, pkg, args[idx], path + (name, "args"),
                                     _family(cmd, args), _role(args, idx)))


def _server_map(value, path, key):
    """The server map of a manifest value, bare or under ``key``, and the keys that lead to it."""
    if not isinstance(value, dict):
        return None, path
    if key in value:
        return (value[key] if isinstance(value[key], dict) else None), path + (key,)
    return value, path


def _read_servers(rel, value, path, key, targets, skipped, seen):
    servers, spath = _server_map(value, path, key)
    if servers is None:
        return
    for name, cfg in servers.items():
        if isinstance(cfg, dict) and (rel, spath, name) not in seen:
            seen.add((rel, spath, name))
            _server_targets(rel, name, cfg, spath, targets, skipped)


def scan_manifests(root: Path) -> "tuple[list[PinTarget], list[Skipped]]":
    """Every unpinned package of the MCP/LSP servers of the folder: (pinnable targets, the ones
    that this tool never edits, with the reason)."""
    root = Path(root)
    targets: "list[PinTarget]" = []
    skipped: "list[Skipped]" = []
    seen: set = set()

    def load(rel):
        p = _safe_file(root, rel)
        if p is None:
            return None
        try:
            return _load_json(p)[0]
        except PinError as e:
            skipped.append(Skipped(rel, "", None, str(e)))
            return None

    for rel, key in ((".mcp.json", "mcpServers"), ("mcp.json", "mcpServers"), ("mcp_config.json", "mcpServers"),
                     (".lsp.json", "lspServers")):
        doc = load(rel)
        if doc is not None:
            _read_servers(rel, doc, (), key, targets, skipped, seen)
    for rel in [m for m, _format in manifests.PLUGIN_MANIFESTS] + [manifests.EXTENSION, "plugin.json"]:
        doc = load(rel)
        if not isinstance(doc, dict):
            continue
        for key in ("mcpServers", "lspServers"):
            if key not in doc:
                continue
            value = doc[key]
            items = list(enumerate(value)) if isinstance(value, list) else [(None, value)]
            for i, item in items:
                base = (key,) if i is None else (key, i)
                if isinstance(item, dict):
                    _read_servers(rel, item, base, key, targets, skipped, seen)
                elif isinstance(item, str):
                    ref = manifests._resolve("", item)
                    sub = load(ref) if ref else None
                    if sub is not None:
                        _read_servers(ref, sub, (), key, targets, skipped, seen)
    return targets, skipped


def find_unpinned(root: Path) -> "list[PinTarget]":
    return scan_manifests(root)[0]


# ---- resolving ----------------------------------------------------------------------------------
def _token(t: PinTarget) -> str:
    """The package address inside the argument (without ``--opt=``)."""
    cur = t.current
    return cur.partition("=")[2] if cur.startswith("-") and "=" in cur else cur


def _git_parts(t: PinTarget):
    """(owner, repo, ref or None, fragment or None) of a GitHub address."""
    token = _token(t)
    m = _GIT_URL.fullmatch(token)
    if m:
        owner, repo, ref, frag = m.groups()
        if t.family == "npm":  # an npm address has its ref in the fragment, never after "@"
            if ref is not None:
                raise PinError("an unusual git address")
            ref, frag = frag, None
        return owner, repo, ref, frag
    m = _GIT_SHORT.fullmatch(token)
    if m and t.family == "npm":
        return m.group(1), m.group(2), m.group(3), None
    raise PinError("only GitHub addresses can be pinned (git+https://github.com/owner/repo)")


def _get(http, url):
    from .http import HttpError
    try:
        return http.get_json(url, max_bytes=_MAX_REGISTRY_BYTES)
    except (ValueError, RecursionError):
        raise PinError("the registry answer is not valid JSON") from None
    except HttpError as e:
        if getattr(e, "status", None) in (404, 410):
            raise PinError("the registry has no such package") from None
        raise


def resolve_version(t: PinTarget, http, gh) -> str:
    """The exact version (npm, PyPI) or commit (GitHub) to write.  Raises PinError when the target
    cannot be pinned safely; network failures other than "not found" propagate."""
    if t.ecosystem == "npm":
        name = t.package
        if len(name) > 214 or not _NPM_NAME.fullmatch(name):
            raise PinError("not a valid npm package name")
        d = _get(http, NPM_URL % urllib.parse.quote(name, safe="@"))
        version = d.get("version") if isinstance(d, dict) else None
        if isinstance(d, dict) and isinstance(d.get("name"), str) and d["name"] != name:
            raise PinError("the registry answered for another package")
        if not isinstance(version, str) or len(version) > 64 or not _SEMVER.fullmatch(version):
            raise PinError("the registry returned a version that is not valid semver")
        return version
    if t.ecosystem == "pypi":
        name = t.package
        if len(name) > 100 or not _PY_NAME.fullmatch(name):
            raise PinError("not a valid PyPI package name")
        d = _get(http, PYPI_URL % urllib.parse.quote(name, safe=""))
        info = d.get("info") if isinstance(d, dict) else None
        version = info.get("version") if isinstance(info, dict) else None
        if not isinstance(version, str) or len(version) > 64 or not _PEP440.fullmatch(version):
            raise PinError("the registry returned a version that is not a valid PEP 440 version")
        return version
    if t.ecosystem == "git":
        owner, repo, ref, _frag = _git_parts(t)
        if not _GH_OWNER.fullmatch(owner) or not _GH_REPO.fullmatch(repo):
            raise PinError("not a valid GitHub repository name")
        if ref is not None and (not _GIT_REF.fullmatch(ref) or ref.startswith(("-", "/")) or ".." in ref):
            raise PinError("the git reference is not a plain branch, tag or commit")
        sha = gh.resolve_ref(owner, repo, ref)
        if not isinstance(sha, str) or not _SHA.fullmatch(sha):
            raise PinError("GitHub returned something that is not a commit")
        return sha
    raise PinError("%s packages are not pinned by this tool" % t.ecosystem)


def new_token(t: PinTarget, version: str) -> str:
    """The argument that names the package at ``version`` (the value is validated again here)."""
    token = _token(t)
    if t.ecosystem == "npm":
        if not _SEMVER.fullmatch(version or ""):
            raise PinError("not a semver version")
        prefix = "npm:" if token.startswith("npm:") else ""
        body = token[len(prefix):]
        at = body.find("@", 1)
        name = body[:at] if at > 0 else body
        if name != t.package or not _NPM_NAME.fullmatch(name):
            raise PinError("the argument is not the expected package")
        new = "%s%s@%s" % (prefix, name, version)
    elif t.ecosystem == "pypi":
        if not _PEP440.fullmatch(version or ""):
            raise PinError("not a PEP 440 version")
        m = _PY_TOKEN.fullmatch(token)
        if not m or m.group(1) != t.package:
            raise PinError("the argument is not the expected package")
        name, extras, rest = m.group(1), m.group(2) or "", m.group(3).strip()
        if rest.startswith("@"):
            if not _PY_TAG.fullmatch(rest[1:].strip()):
                raise PinError("an unusual version tag")
        elif rest and not _PY_SPECIFIER.fullmatch(rest):
            raise PinError("an unusual version specifier")
        if t.role == "positional" and t.family == "uvx":
            if extras:
                raise PinError("a package with extras cannot be pinned in the command position")
            new = "%s@%s" % (name, version)
        elif t.role == "positional" and t.family == "pipx":
            raise PinError("pipx runs a package named in the command position as it is; pin it with --spec")
        else:
            new = "%s%s==%s" % (name, extras, version)
    elif t.ecosystem == "git":
        if not _SHA.fullmatch(version or ""):
            raise PinError("not a 40-character commit")
        owner, repo, _ref, frag = _git_parts(t)
        if t.family == "npm":
            new = ("git+https://github.com/%s/%s#%s" % (owner, repo, version)
                   if token.startswith("git+") else "github:%s/%s#%s" % (owner, repo, version))
        else:
            new = "git+https://github.com/%s/%s@%s" % (owner, repo, version) + ("#" + frag if frag else "")
    else:
        raise PinError("%s packages are not pinned by this tool" % t.ecosystem)
    out = _replace_token(t.current, token, new)
    if out is None:
        raise PinError("unusual argument")
    return out


# ---- writing -------------------------------------------------------------------------------------
def _navigate(doc, locator):
    cur = doc
    for key in locator:
        if isinstance(cur, dict) and isinstance(key, str) and key in cur:
            cur = cur[key]
        elif isinstance(cur, list) and isinstance(key, int) and 0 <= key < len(cur):
            cur = cur[key]
        else:
            raise PinError("the manifest changed since it was read")
    return cur


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(".uas-pin-%d.tmp" % os.getpid())
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def apply_pins(root: Path, pins: list) -> "list[dict]":
    """Write ``(target, version)`` pairs.  Returns [{"file","server","before","after"}].  Nothing is
    written when any pin is invalid; a failing replacement restores the files already replaced."""
    root = Path(root)
    by_file: dict = {}
    for t, version in pins:
        by_file.setdefault(t.file, []).append((t, version))
    plans, patches = [], []
    for rel, items in by_file.items():
        path = _safe_file(root, rel)
        if path is None:
            raise PinError("%s is not a regular file inside the folder" % rel)
        doc, raw = _load_json(path)
        for t, version in items:
            args = _navigate(doc, t.locator)
            if (not isinstance(args, list) or not 0 <= t.arg_index < len(args)
                    or args[t.arg_index] != t.current):
                raise PinError("the manifest changed since it was read")
            after = new_token(t, version)
            args[t.arg_index] = after
            patches.append({"file": rel, "server": t.server, "before": t.current, "after": after})
        data = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        plans.append((path, raw, data))
    done = []
    try:
        for path, raw, data in plans:
            _write_atomic(path, data)
            done.append((path, raw))
    except BaseException:
        for path, raw in reversed(done):
            try:
                _write_atomic(path, raw)
            except OSError:
                pass
        raise
    return patches
