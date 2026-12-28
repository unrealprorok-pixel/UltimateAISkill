"""The package that the install command of an MCP server downloads (1.2.0).

An MCP server is installed by its author's command ("npx -y name", "uvx name"), which takes a package from npm or
PyPI, not the files of the repository that were read. ``fetch`` downloads that package beside the quarantined files
(``quarantine/<id>/package-1``), ``scan`` reads it with the same scanner and with no network. Nothing of it is ever
run. The bounds are the owner's (2026-12-19): one MCP server on its full check, never a list; two packages at most;
20 MB and 60 seconds; what could not be downloaded or read is said and never makes the verdict red.

1.3.0: the package and what it depends on are compared with a public database of malicious packages too (``osv``), by
name and version; ``fetch`` asks, since ``scan`` has no network.

1.4.0 (the owner, 2026-12-25): the packages that the servers of a plugin start are compared with that database as well,
on the full check of one plugin; their code is not read (``compare_servers``). And a package that the user names without
a repository is a candidate of its own (``registries``, ``download_named``): kind "package", no files but the package's.

A finding in a package has the path "npm:<name>@<version>/<file>": no file of a candidate can be called so, since ":"
is refused in every path that is unpacked.
"""
import base64
import gzip
import hashlib
import io
import json
import os
import platform
import re
import sys
import threading
import time
import urllib.parse
import zipfile
import zlib
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, osv, pinning, quarantine
from .explain import plain_file
from .http import HttpError, TooLarge
from .models import Finding, Severity
from .scanner import inert, instruct, manifests, network, scan, scan_as_text, scan_text
from .scanner.files import CODE_EXT, decode_bytes
from .verdict import PACKAGE_FILE, apply_author

MAX_PACKAGES = 2
MAX_COMPARED = 8  # packages of a plugin's servers
MAX_ARCHIVE = 20_000_000
MAX_UNPACKED = 60_000_000
MAX_FILES = 5000
DOWNLOAD_SECONDS = 15
COMPARE_SECONDS = 10
CONFIRM_SECONDS = 8  # does the repository that a package names say the same (1.4.0)
_MAX_CONFIRM = 12  # its files read for that
READ_SECONDS = 45
_MAX_ANSWER = 5_000_000  # bytes of a registry's answer about one version

C, H, M = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM


# ---- which package ------------------------------------------------------------------------------
@dataclass(frozen=True)
class Named:
    ecosystem: str  # "npm" | "pypi"
    name: str
    asked: "str | None"  # the version or the tag that the author's command names
    write: str  # what stands between the name and a version in that command: "@" or "=="
    extras: str = ""  # "[cli]" of a Python package


def install_as(n, version) -> str:
    """The package as the author's command writes it, with the version that was read."""
    return "%s%s%s%s" % (n.name, n.extras, n.write, version)


def _key(ecosystem, name) -> tuple:
    return ecosystem, osv.name_key(ecosystem, name)


_valid = osv.valid_name


_MAX_LOOKED_AT = 60  # manifests, and texts, read for the names
_MAX_TEXT = 300_000
_SKIP_DIRS = frozenset(("node_modules", ".git", "vendor", "dist", "build", ".venv", "venv"))
_PY_TABLE = re.compile(r"^\[(?:project|tool\.poetry|metadata)\][ \t]*\r?\n((?:(?!\[)[^\n]*\n?){0,200})", re.M)
_PY_NAMED = re.compile(r"^name[ \t]*=[ \t]*[\"']?([A-Za-z0-9._-]{1,100})[\"']?[ \t]*(?:#.*)?\r?$", re.M)
_SETUP_NAMED = re.compile(r"\bname[ \t]*=[ \t]*[\"']([A-Za-z0-9._-]{1,100})[\"']")
_COMMAND = re.compile(r"[\"']?\bcommand[\"']?[ \t]*[:=][ \t]*(?:\"([^\"\n]{1,200})\"|'([^'\n]{1,200})'|\[([^\]]{1,2000})\])")
_ARGS = re.compile(r"[\"']?\bargs[\"']?\s*[:=]\s*\[([^\]]{0,2000})\]")
_STRING = re.compile(r"\"((?:[^\"\\\n]|\\.){0,300})\"|'([^'\n]{0,300})'")
_NEXT_FIELDS = 600  # characters after "command" in which its "args" stand
_MCP_ADD = re.compile(r"\bmcp[ \t]+add(?:-json)?\b")
_EXTRAS = re.compile(r"[A-Za-z0-9._-]+(\[[A-Za-z0-9._, -]{1,100}\])")
_TAG = re.compile(r"[a-z][a-z0-9.-]{0,40}", re.I)


def _files(root):
    """(relative path, full path) of the files that can name a package, the nearest to the root first."""
    out = []
    for cur, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(names):
            full = Path(cur) / name
            if not full.is_symlink():
                out.append((full.relative_to(root).as_posix(), full))
    return sorted(out, key=lambda f: (f[0].count("/"), f[0]))


def _text(full) -> str:
    try:
        with open(full, "rb") as fh:
            return decode_bytes(fh.read(_MAX_TEXT))
    except OSError:
        return ""


def _json(text):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _names_in(filename, text) -> set:
    """The name under which this manifest publishes."""
    if filename == "package.json":
        doc = _json(text)
        named = isinstance(doc, dict) and doc.get("private") is not True and _valid("npm", doc.get("name"))
        return {_key("npm", doc["name"])} if named else set()
    tables = [text] if filename == "setup.py" else _PY_TABLE.findall(text)
    pattern = _SETUP_NAMED if filename == "setup.py" else _PY_NAMED
    return {_key("pypi", n) for t in tables for n in pattern.findall(t)[:1] if _valid("pypi", n)}


def _own_names(files) -> set:
    """The names under which the repository itself publishes, from its own manifests."""
    out, seen = set(), 0
    for rel, full in files:
        name = rel.rsplit("/", 1)[-1].lower()
        if name not in ("package.json", "pyproject.toml", "setup.cfg", "setup.py"):
            continue
        seen += 1
        if seen > _MAX_LOOKED_AT:
            break
        out |= _names_in(name, _text(full))
    return out


def _named(spec, words) -> "Named | None":
    """One package of a command line, or None: a git address, another index, a path or a name that is not plain."""
    eco, name = spec["ecosystem"], spec["package"]
    if len(words) == 1 and " " in words[0]:  # a whole command line in one field
        words = manifests._split_shell(words[0], False) or words
    if eco not in ("npm", "pypi") or not _valid(eco, name) or spec.get("custom") or instruct._from_elsewhere(spec, words):
        return None
    write, extras = "@", None
    if eco == "pypi":
        token = spec.get("token")
        extras = _EXTRAS.match(token or "")
        at = words.index(token) if token in words else 0
        runner = manifests._program(words[0]) == "uvx" or words[1:3] == ["tool", "run"]
        write = "@" if runner and at and not words[at - 1].startswith("--") else "=="
    version = spec.get("version")
    if version is None and spec.get("token"):  # a tag ("@latest", "@beta") is no version to the scanner
        version = spec["token"].rpartition("@")[2] if "@" in spec["token"][1:] else None
    return Named(eco, name, version if isinstance(version, str) and version else None, write,
                 extras.group(1).replace(" ", "") if extras else "")


def _strings(text) -> list:
    return [a or b for a, b in _STRING.findall(text)]


def _told(text) -> list:
    """[(package, is it from a configuration or an "mcp add" command)] in the order the text names them."""
    out = []
    regions = network._Regions(text)
    for m, words, specs in instruct.commands(text, regions):
        line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
        out += [(m.start(), _named(s, words), _MCP_ADD.search(line) is not None) for s in specs]
    for m in _COMMAND.finditer(text):
        words = _strings(m.group(3)) if m.group(3) else [m.group(1) or m.group(2)]
        if not m.group(3):
            args = _ARGS.search(text, m.end(), m.end() + _NEXT_FIELDS)
            following = _COMMAND.search(text, m.end(), m.end() + _NEXT_FIELDS)
            if args and not (following and following.start() < args.start()):
                words += _strings(args.group(1))
        if words and all(isinstance(w, str) for w in words):
            out += [(m.start(), _named(s, words), True) for s in manifests._specs(words[0], words[1:]) or ()]
    return [(n, config) for _at, n, config in sorted(out, key=lambda x: x[0]) if n is not None]


def _registry_file(files) -> list:
    """The packages of the repository's own server.json (the file of the MCP registry)."""
    out = []
    for rel, full in files:
        if rel.lower() != "server.json":
            continue
        doc = _json(_text(full))
        rows = doc.get("packages") if isinstance(doc, dict) else None
        for row in rows if isinstance(rows, list) else ():
            if not isinstance(row, dict):
                continue
            eco = str(row.get("registryType") or row.get("registry_type") or row.get("registry_name") or "").lower()
            name, version = row.get("identifier") or row.get("name"), row.get("version")
            if eco in ("npm", "pypi") and _valid(eco, name):
                out.append(Named(eco, name, version if isinstance(version, str) and version else None,
                                 "@" if eco == "npm" else "=="))
    return out


def wanted(root) -> tuple:
    """(the packages to read, how many more were named): the repository's own ones that its instructions install and
    those of its server.json; without any, the first one that a configuration or an "mcp add" command runs."""
    files = _files(root)
    own, told, seen = _own_names(files), [], 0
    for rel, full in files:
        low = rel.lower()
        if not low.endswith((".md", ".mdx", ".json", ".toml")) or low.rsplit("/", 1)[-1] in (
                "package.json", "package-lock.json", "server.json", "pyproject.toml", "tsconfig.json"):
            continue
        seen += 1
        if seen > _MAX_LOOKED_AT:
            break
        told += _told(_text(full))
    chosen = {}
    for n in [n for n, _config in told if _key(n.ecosystem, n.name) in own] + _registry_file(files):
        chosen.setdefault(_key(n.ecosystem, n.name), n)
    if not chosen:
        chosen = {_key(n.ecosystem, n.name): n for n, config in told[::-1] if config}
        chosen = dict(list(chosen.items())[-1:])
    named = list(chosen.values())
    return named[:MAX_PACKAGES], max(0, len(named) - MAX_PACKAGES)


def served(root, without=()) -> tuple:
    """(the packages that the servers of a plugin start, by the configuration its app reads, how many more were named);
    ``without``: the keys of those that are read anyway."""
    chosen = {}
    for command, args in manifests.server_commands(root, "plugin"):
        for spec in manifests._specs(command, args) or ():
            n = _named(spec, [command] + args)
            if n is not None and _key(n.ecosystem, n.name) not in without:
                chosen.setdefault(_key(n.ecosystem, n.name), n)
    named = list(chosen.values())
    return named[:MAX_COMPARED], max(0, len(named) - MAX_COMPARED)


# ---- the download -------------------------------------------------------------------------------
class NotRead(Exception):
    """The package could not be downloaded; ``code`` is a word of ``WHY``."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


WHY = {  # why a package was not read: (ru, en)
    "not_found": ("такого пакета в реестре нет", "the registry has no such package"),
    "no_version": ("такой версии этого пакета в реестре нет", "the registry has no such version of it"),
    "network": ("скачать его не получилось", "it could not be downloaded"),
    "slow": ("он не скачался за отведённое время", "it was not downloaded in the time allowed"),
    "bad_answer": ("реестр ответил непонятно", "the answer of the registry could not be used"),
    "too_big": ("он больше нашего предела", "it is over our size limit"),
    "changed": ("скачанный архив не совпал с тем, что заявлен в реестре",
                "the archive is not the one that the registry describes"),
    "bad_archive": ("архив не открывается", "its archive could not be opened"),
    "unclear": ("инструкцию автора не удалось разобрать", "the author's instructions could not be read"),
}
_GITHUB = re.compile(r"(?:github:|github\.com[/:])([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?=[/#?\s]|\Z)", re.I)
_SHORT = re.compile(r"([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})\Z")
_SCRIPTS = ("preinstall", "install", "postinstall")  # npm runs these when it installs a package from the registry
_PLACEHOLDER = re.compile(r"-security(?:\.|\Z)")  # npm keeps the name of a package it removed at 0.0.1-security


def _ask(http, url):
    try:
        return http.get_json(url, use_cache=False, max_bytes=_MAX_ANSWER)
    except HttpError as e:
        raise NotRead("not_found" if e.status in (404, 410) else "network") from None


def _archive(http, url, host) -> bytes:
    if not isinstance(url, str) or not url.startswith("https://%s/" % host):
        raise NotRead("bad_answer")
    try:
        return http.get_bytes(url, use_cache=False, max_bytes=MAX_ARCHIVE, follow_redirects=False)
    except TooLarge:
        raise NotRead("too_big") from None


def _asked(n: Named, grammar) -> "str | None":
    """The version or tag to ask the registry for; None: its latest one."""
    return n.asked if n.asked and (grammar.fullmatch(n.asked) or n.ecosystem == "npm" and _TAG.fullmatch(n.asked)) else None


def _repositories(*texts) -> list:
    return ["%s/%s" % m.groups() for t in texts if isinstance(t, str) for m in _GITHUB.finditer(t[:500])]


def _ask_npm(n: Named, http, found) -> dict:
    """What the registry says of the version to take; ``found`` gets that version and what the package depends on."""
    url = pinning.NPM_URL % urllib.parse.quote(n.name, safe="@")
    doc = _ask(http, url[:-len("latest")] + (_asked(n, pinning._SEMVER) or "latest"))
    dist = doc.get("dist") if isinstance(doc, dict) else None
    version = doc.get("version") if isinstance(doc, dict) else None
    if (not isinstance(dist, dict) or doc.get("name") != n.name or not isinstance(version, str) or len(version) > 64
            or not pinning._SEMVER.fullmatch(version)):
        raise NotRead("bad_answer")
    found.update(version=version, needs=osv.npm_needs(doc), line=doc.get("description"), keywords=doc.get("keywords"))
    return doc


def _get_npm(n: Named, http, found) -> tuple:
    """(version, archive, its kind, the repositories it names); ``found`` gets the version and what the package depends
    on as soon as the registry has said them, also when the archive does not come."""
    doc = _ask_npm(n, http, found)
    dist, version = doc["dist"], doc["version"]
    data = _archive(http, dist.get("tarball"), "registry.npmjs.org")
    integrity, shasum = str(dist.get("integrity") or ""), str(dist.get("shasum") or "")
    sums = [s[7:] for s in integrity.split() if s.startswith("sha512-")]
    if not sums and not shasum:
        raise NotRead("bad_answer")
    if not (base64.b64encode(hashlib.sha512(data).digest()).decode() in sums if sums
            else hashlib.sha1(data, usedforsecurity=False).hexdigest() == shasum.lower()):
        raise NotRead("changed")
    said = doc.get("repository")
    said = said.get("url") if isinstance(said, dict) else said
    short = _SHORT.fullmatch(said) if isinstance(said, str) else None
    return version, data, "tar", [short.group()] if short else _repositories(said)


def _system_tag(tag) -> bool:
    """Is this platform tag of a wheel for the system and the processor of this computer?"""
    ends = {"amd64": ("amd64", "x86_64", "intel"), "x86_64": ("amd64", "x86_64", "intel"), "arm64": ("arm64", "aarch64"),
            "aarch64": ("arm64", "aarch64")}.get(platform.machine().lower(), (platform.machine().lower() or "?",))
    starts = {"win32": ("win",), "darwin": ("macosx",)}.get(sys.platform, ("manylinux", "musllinux", "linux"))
    return tag.startswith(starts) and tag.endswith(ends + ("universal2",))


def _rank(filename) -> int:
    """How soon an installer on this computer takes this wheel: 0 is never, as far as its name tells."""
    parts = filename[:-4].lower().split("-")
    if len(parts) < 5:
        return 0
    pythons, abis, systems = (x.split(".") for x in parts[-3:])
    here = any(_system_tag(s) for s in systems)
    if not here and "any" not in systems:
        return 0
    minor, best = sys.version_info[1], 0
    for tag in pythons:
        m = re.fullmatch(r"(cp|py)3(\d{0,2})", tag)
        if not m:
            continue
        at = int(m.group(2) or 0)
        fits = (4 if at == minor else 3 if "abi3" in abis and at <= minor else 0) if m.group(1) == "cp" else 2 * (at <= minor)
        best = max(best, fits * 2 + here if fits else 0)
    return best or 1


def _choose(rows) -> tuple:
    """(file, kind) that an installer on this computer takes: the wheel made for its Python and system before the one
    for any, the sources without a wheel."""
    rows = [r for r in rows if isinstance(r, dict) and isinstance(r.get("filename"), str)]
    wheels = [(_rank(r["filename"]), r) for r in rows if r["filename"].endswith(".whl")]
    fits = [w for w in wheels if w[0]] or wheels[:1]
    source = next((r for r in rows if r["filename"].endswith((".tar.gz", ".tgz"))), None)
    if source is not None and not any(rank for rank, _r in wheels):
        return source, "tar"
    return (max(fits, key=lambda w: w[0])[1], "zip") if fits else (None, "")


def _ask_pypi(n: Named, http, found) -> dict:
    asked = _asked(n, pinning._PEP440)
    url = pinning.PYPI_URL % (urllib.parse.quote(_key("pypi", n.name)[1], safe="")
                              + ("/" + urllib.parse.quote(asked, safe="") if asked else ""))
    doc = _ask(http, url)
    info = doc.get("info") if isinstance(doc, dict) else None
    version = info.get("version") if isinstance(info, dict) else None
    if (not isinstance(version, str) or len(version) > 64 or not pinning._PEP440.fullmatch(version)
            or not isinstance(info.get("name"), str) or _key("pypi", info["name"]) != _key("pypi", n.name)):
        raise NotRead("bad_answer")
    found.update(version=version, needs=osv.pypi_needs(info.get("requires_dist"), n.extras), line=info.get("summary"),
                 keywords=info.get("keywords"))
    return doc


def _get_pypi(n: Named, http, found) -> tuple:
    doc = _ask_pypi(n, http, found)
    info, version, rows = doc["info"], doc["info"]["version"], doc.get("urls")
    row, kind = _choose(rows if isinstance(rows, list) else ())
    digests = row.get("digests") if row else None
    if not isinstance(digests, dict) or not digests.get("sha256"):
        raise NotRead("bad_answer")
    data = _archive(http, row.get("url"), "files.pythonhosted.org")
    if hashlib.sha256(data).hexdigest() != str(digests["sha256"]).lower():
        raise NotRead("changed")
    links = info.get("project_urls")
    links = list(links.values()) if isinstance(links, dict) else []
    return version, data, kind, _repositories(*links, info.get("home_page"))


def _limits():
    return quarantine.Limits(max_files=MAX_FILES, max_total_bytes=MAX_UNPACKED)


def _unpack(data, kind, dest) -> list:
    if kind == "tar":  # unpacked in memory first, so an archive that swells is stopped at the limit
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                plain = gz.read(MAX_UNPACKED + MAX_FILES * 1024 + 1)
        except (OSError, EOFError, zlib.error):
            raise NotRead("bad_archive") from None
        if len(plain) > MAX_UNPACKED + MAX_FILES * 1024:
            raise NotRead("too_big")
        import tarfile
        try:
            return quarantine.safe_extract_tar(plain, dest, limits=_limits(), mode="r:")
        except (tarfile.TarError, EOFError, ValueError):
            raise NotRead("bad_archive") from None
    try:
        return quarantine.safe_extract_zip(data, dest, limits=_limits())
    except (zipfile.BadZipFile, EOFError, ValueError, zlib.error, NotImplementedError, RuntimeError):
        raise NotRead("bad_archive") from None


def _in_time(fn, seconds):
    """What ``fn`` returns or raises, or ``NotRead("slow")``: a registry that answers byte by byte holds nobody."""
    got = {}

    def work():
        try:
            got["value"] = fn()
        except BaseException as e:
            got["error"] = e
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(max(0.0, seconds))
    if t.is_alive():
        raise NotRead("slow")
    if "error" in got:
        raise got["error"]
    return got["value"]


def label(p) -> str:
    """How a package is written in a path: "npm:<name>@<version>"."""
    return "%s:%s@%s" % (p["ecosystem"], p["name"], p["version"])


def folder(qid, p) -> Path:
    return quarantine.files_dir(qid).parent / p["dir"]


def download(qid, meta, gh) -> None:
    """Put the packages that the install command of this MCP server downloads beside its files; what was found out is
    kept in ``meta.packages``. A failure is a record too and never an error."""
    try:
        named, more = wanted(quarantine.files_dir(qid))
    except Exception:  # said, never passed over: instructions can be written to break a reader
        meta.packages = [{"ecosystem": "", "name": "", "version": None, "dir": None, "error": "unclear"}]
        return
    _download_these(qid, meta, gh, named)
    if meta.packages and more:
        meta.packages[-1]["more"] = more


def _download_these(qid, meta, gh, named) -> None:
    until = time.monotonic() + DOWNLOAD_SECONDS
    records, asked = [], []
    for i, n in enumerate(named, 1):
        p, found = {"ecosystem": n.ecosystem, "name": n.name, "asked": n.asked, "version": None, "dir": None}, {}
        try:
            get = _get_npm if n.ecosystem == "npm" else _get_pypi
            version, data, kind, repos = _in_time(lambda get=get, n=n, found=found: get(n, gh.http, found), until - time.monotonic())
            where = "package-%d" % i
            dest = quarantine.files_dir(qid).parent / where
            dest.mkdir()
            rejected = _unpack(data, kind, dest)
            p.update(version=version, dir=where, sources=n.ecosystem == "pypi" and kind == "tar",
                     install_as=install_as(n, version), rejected=rejected, tree_hash=quarantine.tree_hash(dest),
                     other_repository=_other(repos, meta, gh), needs=sorted(name for name, _spec in (found.get("needs") or {}).values())[:_MAX_SAID])
            if meta.repo is None and repos:
                p["says_repository"] = repos[0]
        except NotRead as e:
            p["error"] = e.code
        except Exception:  # whatever a registry sends: the check of the repository goes on
            p["error"] = "network"
        if _is_server(n.name, found):
            p["mcp"] = True
        records.append(p)
        asked.append((p, dict(found)))
    _compare(asked, gh.http)
    meta.packages = records


def _is_server(name, found) -> bool:
    """Does the package call itself an MCP server: by its name, its one line in the registry or its keywords?"""
    from .meta import says_mcp_server
    keywords = found.get("keywords")
    keywords = [str(k) for k in keywords] if isinstance(keywords, list) else str(keywords or "").split(",")
    return ("mcp" in re.split(r"[^a-z0-9]+", name.lower()) or says_mcp_server(found.get("line")) is True
            or any(k.strip().lower() in ("mcp-server", "mcp server", "mcp-servers") for k in keywords))


# ---- a package that the user names (1.4.0) ------------------------------------------------------
REGISTRY = {"npm": "npm", "pypi": "PyPI"}
_PAGES = {"npm": ("https://www.npmjs.com/package/%s", "/v/%s"), "pypi": ("https://pypi.org/project/%s/", "%s/")}


class NoPackage(Exception):
    """A package that was named and gives no candidate: the code and the message of the answer, and a line for the user."""

    def __init__(self, code, message, ru, en):
        super().__init__(code)
        self.code, self.message, self.show_user = code, message, {"ru": ru, "en": en}


def registries(ref, http) -> list:
    """The registries to take the package from: the one that was named, or else the one that has it. In both: the user is
    asked, since those are two different programs. In none: both, a removed package may be a recorded one."""
    if ref.ecosystem:
        return [ref.ecosystem]

    def there(eco):
        try:
            (_ask_npm if eco == "npm" else _ask_pypi)(Named(eco, ref.name, None, "@"), http, {})
        except NotRead as e:
            if e.code != "not_found":
                raise
            return False
        return True
    got = osv.together([lambda eco=eco: there(eco) for eco in REGISTRY], time.monotonic() + DOWNLOAD_SECONDS)
    if None in got:
        raise refusal(ref, ["network"])
    if all(got):
        raise NoPackage("which_registry", "Both npm and PyPI have a package of this name. When the command that the user gave says which "
                        "one (npx, npm, pnpm, bunx: npm; uvx, uv, pip, pipx: pypi), take that; else show the user show_user and end your "
                        "turn. Then run fetch with npm:%s or pypi:%s" % (ref.name, ref.name),
                        "Пакет с именем %s есть и в npm, и в PyPI, это две разные программы. Какую из них вам посоветовали? Это видно по "
                        "команде: npx, npm, pnpm и bunx берут пакет из npm, а uvx, pip и pipx — из PyPI." % ref.name,
                        "Both npm and PyPI have a package named %s, and they are two different programs. Which one were you told to use? The "
                        "command shows it: npx, npm, pnpm and bunx take it from npm, uvx, pip and pipx from PyPI." % ref.name)
    return [eco for eco, has in zip(REGISTRY, got) if has] or list(REGISTRY)


def download_named(qid, meta, gh, ref, ecosystem) -> "str | None":
    """Make the package ``ref`` the one candidate of this quarantine. Returns why it gives none (a word of ``WHY``)."""
    _download_these(qid, meta, gh, [Named(ecosystem, ref.name, ref.version, "@" if ecosystem == "npm" else "==", ref.extras)])
    p = meta.packages[0]
    if p.get("dir") and p.get("says_repository"):
        try:
            meta.author = _in_time(lambda: _vouched(p, gh), CONFIRM_SECONDS)
            p["vouched"] = meta.author is not None
        except Exception:  # GitHub does not answer, or its limit is reached: the repository stays the package's word
            pass
    return None if p.get("dir") or (p.get("known") or {}).get("malicious") else p.get("error") or "network"


def _vouched(p, gh) -> "dict | None":
    """The record of the author of the repository that the package names, when that repository says the same: a manifest of
    it has this name, and its instructions install this package. Else None. The package's own word is worth nothing: a
    harmful one can name a famous repository; and a manifest alone is not enough, since anyone can take the name of a
    program that its author never published."""
    from . import meta as quick
    owner, repo = p["says_repository"].split("/", 1)
    info = gh.repo(owner, repo)
    owner, repo = info.full_name.split("/", 1)
    sha = gh.resolve_ref(owner, repo, None, default_branch=info.default_branch)
    paths = [e.path for e in gh.tree(owner, repo, sha) if e.type == "blob" and not _SKIP_DIRS & set(e.path.split("/")[:-1])]
    key, words = _key(p["ecosystem"], p["name"]), set(re.split(r"[^a-z0-9]+", p["name"].lower())) - {""}
    names = ("package.json",) if p["ecosystem"] == "npm" else ("pyproject.toml", "setup.cfg", "setup.py")

    def read(paths):
        got = osv.together([lambda path=path: gh.raw(owner, repo, sha, path, max_bytes=_MAX_TEXT) for path in paths],
                           time.monotonic() + CONFIRM_SECONDS)
        return [(path, decode_bytes(data)) for path, data in zip(paths, got) if data is not None]

    def nearness(path):  # the folder named like the package first ("src/filesystem"), then the ones near the root
        return -len(words & set(re.split(r"[^a-z0-9]+", path.lower()))), path.count("/"), path
    found = read(sorted((x for x in paths if x.rsplit("/", 1)[-1] in names), key=nearness)[:_MAX_CONFIRM])
    folders = {path.rpartition("/")[0] for path, text in found if key in _names_in(path.rsplit("/", 1)[-1], text)}
    if not folders:
        return None
    p["in_repository"] = True
    guides = [x for x in paths if x.rpartition("/")[0] in folders | {""} and _README.match(x.rsplit("/", 1)[-1])]
    if not any(_key(n.ecosystem, n.name) == key for _path, text in read(guides[:_MAX_CONFIRM]) for n, _config in _told(text)):
        return None
    age = quick._age_days(quick._user_created(gh, info.owner_login), datetime.now(timezone.utc))
    return quick.author_history(None, owner, repo, repo, info.owner_login, age, info.stars)


def refusal(ref, why) -> NoPackage:
    """The answer about a package that could not be taken from its registry (from any of them), and so has no verdict."""
    places = [REGISTRY[ref.ecosystem]] if ref.ecosystem else list(REGISTRY.values())
    if all(w == "not_found" for w in why):
        return NoPackage("package_not_found", "The registry has no such package. Show the user show_user; run no command with this name and "
                         "look for no other package under a like name on your own",
                         "Пакета %s %s. Команду с ним не запускайте: имя свободно, и его может занять кто угодно."
                         % (ref.name, "нет в %s" % places[0] if len(places) == 1 else "нет ни в npm, ни в PyPI"),
                         "There is no package %s in %s. Do not run a command with it: the name is free, and anyone can take it."
                         % (ref.name, " or ".join(places)))
    if "no_version" in why:
        return NoPackage("package_not_found", "The registry has the package, not this version of it. Show the user show_user",
                         "У пакета %s нет версии %s." % (ref.name, ref.version), "The package %s has no version %s." % (ref.name, ref.version))
    first = next(w for w in why if w != "not_found")
    ru, en = WHY.get(first, WHY["network"])
    return NoPackage("network" if first == "network" else "package_not_read", "The package was not downloaded or not opened, so it has no "
                     "verdict: never call it safe. Show the user show_user", "Пакет %s не проверен: %s." % (ref.name, ru),
                     "The package %s was not checked: %s." % (ref.name, en))


def described(p) -> dict:
    """The package that is the candidate, for the answers: its registry, name, version and page, and the repository it
    names (its own word)."""
    whole, version = _PAGES[p["ecosystem"]]
    page = whole % p["name"] + (version % urllib.parse.quote(p["version"], safe="") if p["version"] else "")
    out = {"registry": REGISTRY[p["ecosystem"]], "name": p["name"], "version": p["version"], "page": page}
    return dict(out, says_repository=p["says_repository"]) if p.get("says_repository") else out


def note(p) -> dict:
    """What the user is told of a package that was checked by its name."""
    where, says, vouched = REGISTRY[p["ecosystem"]], p.get("says_repository"), p.get("vouched")
    if vouched:
        return {"ru": "Проверен сам пакет из %s. Он и репозиторий github.com/%s называют друг друга, поэтому репутация автора репозитория "
                      "учтена. Файлы репозитория не проверялись." % (where, says),
                "en": "The package itself was checked, as %s has it. It and the repository github.com/%s name each other, so the reputation "
                      "of the repository's author counts. The files of the repository were not checked." % (where, says)}
    ru = "Проверен сам пакет из %s, без репозитория: об авторе и его репутации эта проверка ничего не знает." % where
    en = ("The package itself was checked, as %s has it, without a repository: this check knows nothing of its author or their "
          "reputation." % where)
    if says and vouched is False and p.get("in_repository"):  # 1.4.1 (fastmcp-slim: the README installs fastmcp)
        ru += (" Пакет называет своим репозиторием github.com/%s. Пакет с таким именем там есть, но в инструкции по установке он не назван, "
               "поэтому репутация автора не учтена." % says)
        en += (" The package names github.com/%s as its repository. A package of this name is there, but its install steps do not name it, "
               "so the reputation of the author does not count." % says)
    elif says and vouched is False:
        ru += " Пакет называет своим репозиторием github.com/%s, но по файлам этого репозитория это не подтвердилось." % says
        en += " The package names github.com/%s as its repository, but the files of that repository do not confirm it." % says
    elif says:
        ru += " Пакет называет своим репозиторием github.com/%s, но это только его слова: проверить их не получилось." % says
        en += " The package names github.com/%s as its repository, but that is only its own word: it could not be verified." % says
    return {"ru": ru, "en": en}


def _compare(asked, http) -> None:
    """Put into each record what the database of malicious packages knows of it (``known``). Nothing is put in when it
    was not asked: a package whose version is not known says nothing, unless its registry has removed it."""
    until = time.monotonic() + COMPARE_SECONDS
    for p, found in asked:
        try:
            known = _known(p, found, http, until)
        except Exception:  # whatever the services send
            known = {"error": "unavailable"}
        if known is not None:
            p["known"] = known


def _known(p, found, http, until) -> "dict | None":
    """``osv.look_up`` of one package. One that its registry does not have is looked up by its name, or by the version
    asked for when only that one is gone (npm removes malicious versions within hours): its ``error`` says which."""
    eco, name, version = p["ecosystem"], p["name"], found.get("version")
    if version is None:
        gone = osv.together([lambda: osv.is_gone(http, eco, name)], until)[0] if p.get("error") == "not_found" else None
        if gone is None:
            return None
        if not gone:
            p["error"] = "no_version"
            if not (p["asked"] and (pinning._SEMVER if eco == "npm" else pinning._PEP440).fullmatch(p["asked"])):
                return None
            p["version"] = version = p["asked"]
    return osv.look_up(eco, name, version, found.get("needs") or {}, http, until)


def compare_servers(qid, meta, http) -> None:
    """Add to ``meta.packages`` the packages that the servers of this plugin start, with what the database knows of them
    (``compared``: their code is not read). ``http``: a function that gives the Http, called when there is a package."""
    if meta.kind != "plugin" or not osv._switched_on("osv"):
        return
    try:
        named, more = served(quarantine.files_dir(qid), {_key(p["ecosystem"], p["name"]) for p in meta.packages})
    except Exception:  # what a plugin starts is the scanner's to say
        return
    if not named:
        return
    until, http = time.monotonic() + COMPARE_SECONDS, http()

    def one(n):
        p, found = {"ecosystem": n.ecosystem, "name": n.name, "asked": n.asked, "version": None, "dir": None, "compared": True}, {}
        try:
            (_ask_npm if n.ecosystem == "npm" else _ask_pypi)(n, http, found)
        except NotRead as e:
            p["error"] = e.code
        p["version"] = found.get("version")
        p["known"] = _known(p, found, http, until)
        if p.get("error") not in (None, "not_found", "no_version"):
            del p["error"]  # the registry did not answer, so nothing was compared: said as that
        if p["known"] is None:
            p["known"] = {"error": "unavailable"}
        return p
    records = [got or {"ecosystem": n.ecosystem, "name": n.name, "asked": n.asked, "version": None, "dir": None, "compared": True,
                       "known": {"error": "unavailable"}}
               for n, got in zip(named, osv.together([lambda n=n: one(n) for n in named], until))]
    if more:
        records[-1]["more"] = more
    meta.packages = list(meta.packages) + records


def _other(repos, meta, gh) -> "str | None":
    """The repository that the package says it is made from, when that is another owner's."""
    if not repos or meta.repo is None or any(r.split("/")[0].lower() == meta.repo.owner.lower() for r in repos):
        return None
    try:  # the project moved: the package still names the old address
        now = gh.repo(*repos[0].split("/", 1)).full_name
        if now.split("/")[0].lower() == meta.repo.owner.lower():
            return None
        if gh.repo(meta.repo.owner, meta.repo.repo).full_name.split("/")[0].lower() == now.split("/")[0].lower():
            return None
    except Exception:
        pass
    return repos[0]


# ---- the reading --------------------------------------------------------------------------------
_FOR_PEOPLE = re.compile(r"(?:readme|changelog|changes|history|licen[cs]es?|copying|notice|authors|contributing|contributors"
                         r"|code_of_conduct|security|third[-_]?party[\w-]*)"
                         r"(?:(?:[-_.][\w-]{1,40})?\.(?:md|mdx|txt|rst|adoc)|[-_][\w-]{1,40})?\Z", re.I)
_BESIDE_CODE = re.compile(r"\.(?:map|d\.[cm]?ts)\Z", re.I)
_PLAIN = re.compile(r"[A-Za-z0-9_.-]{1,200}")  # what ``_SAID`` can find in a program; any other name is read
_SAID = re.compile(rb"(?<!sourceMappingURL=)(?<![\w.-])(?:[\w.-]{1,200}\.(?:map|d\.[cm]?ts)(?![\w-])|(?:readme|change|history"
                   rb"|licen[cs]e|copying|notice|authors|contribut|code_of_conduct|security|third[-_]?party)[\w.-]{0,200})", re.I)
_REMARK = re.compile(rb"\s*(?://|/?\*|#)[^;&|()`'\"]{0,300}")  # "// See README.md": a line of a comment before the name
_ABOUT = re.compile(r"(?:\A|/)(?:[^/]+\.dist-info/(?:METADATA|RECORD|WHEEL|INSTALLER|REQUESTED|entry_points\.txt|top_level\.txt"
                    r"|zip-safe|licenses/.*)|[^/]+\.egg-info/(?:PKG-INFO|[\w-]+\.txt|not-zip-safe|zip-safe)|PKG-INFO)\Z", re.S)


def _equal(full) -> str:
    return hashlib.sha256(Path(full).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _started(full) -> str:
    """What a package.json starts, in small letters: the names of its files stand in these fields as they are."""
    doc = _json(_text(full))
    return json.dumps([doc.get(k) for k in ("bin", "scripts", "main", "module")] if isinstance(doc, dict) else "",
                      ensure_ascii=False).lower()


_PYPI_PAGE = re.compile(r"(?:\A|/)(?:[^/]+\.dist-info/METADATA|PKG-INFO)\Z")  # what stands on the page of the package on PyPI
_MAX_PAGES = 5
_README = re.compile(r"readme(?:[-_.][\w-]{1,40})?(?:\.(?:md|mdx|txt|rst|adoc))?\Z", re.I)


def _left_out(root, repo_root, alone=False) -> tuple:
    """(the files of a package that need no reading, those with a name of that kind that its package.json starts, how
    many of the first are read in the repository). No reading: texts for people, source maps and type declarations, unless something in the package names them, and files
    equal to one of the repository that was read there as a program. ``alone``: there is no repository, so the text that the
    install steps are taken from is read here."""
    files = [(p.relative_to(root).as_posix(), p) for p in root.rglob("*") if p.is_file()]
    out, quiet, others, manifests_say = set(), {}, [], ""
    for rel, full in files:
        name = rel.rsplit("/", 1)[-1]
        if alone and _README.match(name):
            others.append(full)
        elif _ABOUT.search(rel):
            out.add(rel)
        elif (_FOR_PEOPLE.match(name) or _BESIDE_CODE.search(name)) and _PLAIN.fullmatch(name):
            quiet.setdefault(name.lower(), []).append(rel)
        elif name == "package.json":  # its "files" and "types" name them too, and start nothing
            manifests_say += _started(full)
        else:
            others.append(full)
    started = {n for n in quiet if n in manifests_say}
    said = set(started)
    if len(said) < len(quiet):
        for full in others:
            text = full.read_bytes().replace(b"\0", b"")
            said.update(m.group().rstrip(b".-").decode("ascii").lower() for m in _SAID.finditer(text)
                        if not _REMARK.fullmatch(text, text.rfind(b"\n", 0, m.start()) + 1, m.start()))
    out |= {rel for name, rels in quiet.items() if name not in said for rel in rels}
    programs = frozenset(rel for name in started for rel in quiet[name])
    known, sums, same = {}, {}, 0

    def digest(full):
        if full not in sums:
            sums[full] = _equal(full)
        return sums[full]
    for full in repo_root.rglob("*"):
        rel = full.relative_to(repo_root).as_posix()
        if full.is_file() and not full.is_symlink() and inert.kind_of(rel) is None:
            known.setdefault(full.name, []).append(full)
    for rel, full in files:
        twins = known.get(full.name)
        if rel not in out and twins and _equal(full) in {digest(t) for t in twins[:50]}:
            out.add(rel)
            same += 1
    return frozenset(out), programs - out, same


def _entry_files(root) -> list:
    """The programs that start first, by the package's own manifest: they are read before the rest."""
    doc = _json(_text(root / "package.json"))
    if not isinstance(doc, dict):
        return []
    names = [doc.get("main"), doc.get("module")]
    for field in ("bin", "scripts"):
        value = doc.get(field)
        names += list(value.values()) if isinstance(value, dict) else [value]
    out = ["package.json"]
    for value in names:
        for word in str(value or "").split()[:20]:
            word = os.path.normpath(word).replace("\\", "/")
            if word not in out and (root / word).is_file() and not word.startswith(".."):
                out.append(word)
    return out


def _read(root, repo_root, origin, until, alone=False) -> dict:
    """The findings of the package's files with their own paths, and how much of it was read."""
    left_out, programs, same = _left_out(root, repo_root, alone)
    files = sum(1 for p in root.rglob("*") if p.is_file()) - len(left_out)
    report = scan(root, kind="unknown", origin=origin, leave=left_out, first=_entry_files(root), until=until)
    seen = {(f.rule, f.file) for f in report.findings}
    for rel in sorted(programs)[:_MAX_LOOKED_AT]:  # by its name a text, but the package starts it
        report.findings += [f for f in scan_text(rel, _text(root / rel), "code") if (f.rule, f.file) not in seen]
    pages = [p for p in root.rglob("*") if _PYPI_PAGE.search(p.relative_to(root).as_posix()) and p.is_file()] if alone else []
    for full in pages[:_MAX_PAGES]:
        report.findings += scan_as_text(full, full.relative_to(root).as_posix())
    files, report.stats["files"] = files + len(pages), report.stats["files"] + len(pages[:_MAX_PAGES])
    return {"findings": report.findings, "files": files, "same": same, "read": report.stats["files"], "network": report.capabilities.network,
            "runs_programs": report.capabilities.runs_programs, "unread": report.stats.get("unread") or []}


_IN_TREE = re.compile(r"^[ \t]*(?:backend-path|setup-script|custom-hook)[ \t]*=|\bhooks\.custom\b|^\[tool\.poetry\.build\]", re.M)


def _install_script(p, root) -> "tuple | None":
    """(file, what) that runs on the computer while the package is being installed."""
    if p["ecosystem"] == "pypi":  # a source archive is built on the computer it is installed on
        if not p.get("sources"):
            return None
        if (root / "setup.py").is_file():
            return "setup.py", "setup.py: sources, built during the install"
        own = _IN_TREE.search(_text(root / "pyproject.toml"))
        return ("pyproject.toml", "%s: sources, built during the install by a program of their own" % own.group().strip()
                ) if own else None
    doc = _json(_text(root / "package.json"))
    doc = doc if isinstance(doc, dict) else {}
    scripts = doc.get("scripts") if isinstance(doc.get("scripts"), dict) else {}
    ran = {name: scripts[name].strip() for name in _SCRIPTS if isinstance(scripts.get(name), str) and scripts[name].strip()}
    if doc.get("gypfile") is not False and not ({"preinstall", "install"} & set(ran)) and any(root.glob("*.gyp")):
        ran["install"] = "node-gyp rebuild"  # npm adds it by itself, and a .gyp file can run any command
    return ("package.json", "; ".join("%s: %s" % x for x in ran.items())) if ran else None


# a file that Python itself runs at every start: a line "import ..." of a .pth file of the packages folder, sitecustomize
_AT_START = re.compile(r"(?:[^/]+\.data/(?:purelib|platlib)/)?(?:[^/]+\.pth|(?:site|user)customize\.py)\Z", re.I)
_PTH_RUNS = re.compile(r"^import[ \t][^\n]*", re.M)


def _with_every_python(root) -> list:
    out = []
    for full in root.rglob("*"):
        rel = full.relative_to(root).as_posix()
        if not _AT_START.match(rel) or not full.is_file():
            continue
        raw = full.read_bytes()[:_MAX_TEXT]
        text = raw.decode("utf-8-sig", errors="replace").replace("\r", "\n")
        ran = _PTH_RUNS.search(text) if rel.lower().endswith(".pth") else re.search(r"\S[^\n]*", text)
        if b"\0" in raw or not ran:  # the weights of a model have this ending too
            continue
        out.append(Finding("UAS-PKG-028", H, "packages", "The package puts in place a file whose code runs each time Python "
                           "starts, whatever program it starts", file=rel, line=text.count("\n", 0, ran.start()) + 1,
                           evidence=ran.group()[:160]))
        if rel.lower().endswith(".pth"):
            out += scan_text(rel, text, "code")
    return out


def _facts(p, root) -> list:
    out = _with_every_python(root) if p["ecosystem"] == "pypi" else []
    ran = _install_script(p, root)
    if ran:
        out.append(Finding("UAS-PKG-023", M, "packages", "The package runs a program of its own while it is being "
                           "installed", file=ran[0], evidence=ran[1][:160]))
    if p["ecosystem"] == "npm" and _PLACEHOLDER.search(p["version"]):
        out.append(Finding("UAS-PKG-026", H, "packages", "npm removed this package for security reasons and keeps "
                           "only its name", file="package.json", evidence=p["version"]))
    if p.get("other_repository"):
        out.append(Finding("UAS-PKG-024", M, "packages", "The package says it is made from another repository, not from "
                           "the one that was checked", evidence=p["other_repository"]))
    return out


def _of(p, repo_root, qid, origin, until, alone=False) -> dict:
    """The result of reading one package: from the record when these very files were read by this version before."""
    root = folder(qid, p)
    try:
        current = quarantine.tree_hash(root)
    except Exception:
        current = None
    if current is None or current != p["tree_hash"]:
        return {"findings": [Finding("UAS-SCAN-009", H, "unscannable", "The files differ from the downloaded package, "
                                     "so this is not the one that was published")], "files": 0, "read": 0,
                "network": [], "runs_programs": [], "changed": True}
    kept = p.get("read")
    if isinstance(kept, dict) and kept.get("by") == __version__:
        return dict(kept, findings=[Finding(**dict(f, severity=Severity(f["severity"]))) for f in kept["findings"]])
    got = _read(root, repo_root, origin, until, alone)
    from .scanner import rejected_finding
    refused = [rejected_finding(r["name"], r["reason"]) for r in p.get("rejected") or ()]
    got["findings"] = _facts(p, root) + refused + got["findings"]
    got["files"] += len(p.get("rejected") or ())  # not unpacked, but the install command takes them
    got["unread"] = [r["name"] for r in p.get("rejected") or ()] + got["unread"]
    p["read"] = dict(got, by=__version__)
    return got


def _called(row, between="@") -> str:
    return row["name"] + (between + row["version"] if row["version"] else "")


# 1.4.1 (pypi:fastmcp, a package of two texts that installs fastmcp-slim): what is no code of a package
_NO_CODE = re.compile(r"(?:[^/]+\.(?:dist|egg)-info/(?:METADATA|PKG-INFO|WHEEL|RECORD|INSTALLER|REQUESTED|requires\.txt|top_level\.txt"
                      r"|dependency_links\.txt|SOURCES\.txt|licenses/[^/]+|(?:LICEN[CS]E|NOTICE|COPYING|AUTHORS)[^/]*)"
                      r"|package\.json|PKG-INFO|(?:README|LICEN[CS]E|NOTICE|CHANGELOG)(?:\.(?:md|txt|rst))?)\Z", re.I)


def _has_code(p, root) -> bool:
    """Does the package hold anything besides its own papers, or run something while it is installed?"""
    files = [x.relative_to(root).as_posix() for x in root.rglob("*") if x.is_file()]
    return bool(p.get("rejected")) or not files or not all(map(_NO_CODE.match, files)) or _install_script(p, root) is not None


def _known_findings(p) -> list:
    known = p.get("known") or {}
    where = label(dict(p, version=p["version"] or "unknown")) + "/"
    out = [Finding("UAS-PKG-029", C, "packages", "A public database records as malicious a package that is downloaded when "
                   "this is installed or started", file=where, evidence="%s -> %s" % (_called(m), m["id"])) for m in known.get("malicious") or ()]
    flaws = known.get("flaws")
    if flaws:
        out.append(Finding("UAS-PKG-030", M, "packages", "Known vulnerabilities in a package that is downloaded when this is "
                           "installed or started, or in one it depends on", file=where, evidence=", ".join(map(_called, flaws[:_MAX_SAID]))))
    return out


_READ_INSTEAD = frozenset(("UAS-PKG-001", "UAS-PKG-002", "UAS-PKG-011", "UAS-PKG-012", "UAS-PKG-016", "UAS-PKG-018",
                           "UAS-PKG-019"))


# 1.4.1 (full run of 1.4.0, fastmcp): the page of a package on its registry is for people; no agent loads it. The name of
# another package in its install examples is a remark, not a reason
_EXAMPLE = frozenset(("UAS-PKG-013", "UAS-PKG-016"))


def _on_its_page(finding) -> bool:
    name = finding.file or ""
    return finding.rule in _EXAMPLE and (bool(_PYPI_PAGE.search(name)) or "/" not in name and bool(_README.match(name)))


def _names(finding, p) -> bool:
    """Does the evidence of ``finding`` name this package, and no other one?"""
    name = re.escape(p["name"]) if p["ecosystem"] == "npm" else re.sub(r"[-_.]+", "[-_.]+", p["name"])
    return re.search(r"(?<![\w@/.-])" + name + r"(?![\w/-]|\.\w)", finding.evidence or "", re.I) is not None


def join(qid, meta, report, origin):
    """``report`` of the repository with what was found in its packages, and the ``package_check`` of the answer."""
    repo_root, alone = quarantine.files_dir(qid), meta.kind == "package"
    until = time.monotonic() + READ_SECONDS
    findings, rows = list(report.findings), []
    seen = {(f.rule, f.evidence): f.severity for f in findings if f.evidence}
    order = {s: i for i, s in enumerate((Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL))}
    hosts, programs, started = set(report.capabilities.network), set(report.capabilities.runs_programs), []
    for p in meta.packages:
        row = {"package": "%s:%s" % (p["ecosystem"], p["name"]) if p["name"] else "", "version": p["version"]}
        findings += _known_findings(p)
        if p.get("compared"):  # 1.4.0: started by a server of the plugin; compared, not read
            started.append(row)
            row["checked"] = "no" if p.get("error") else "compared"
            if p.get("error"):
                row["why"] = p["error"]
            if p["known"].get("malicious") or not p.get("error"):
                row["known"] = p["known"]
            if p.get("error") == "not_found":
                findings.append(Finding("UAS-PKG-025", M, "unscannable", "A server of the plugin starts a package that its registry "
                                        "does not have: anyone can take the name", evidence=row["package"]))
            continue
        rows.append(row)
        if p.get("known"):
            row["known"] = p["known"]
        if p.get("error"):
            row.update(checked="no", why=p["error"])
            missing = p["error"] == "not_found"
            findings.append(Finding("UAS-PKG-025" if missing else "UAS-PKG-027", M, "unscannable",
                                    "The install command names a package that its registry does not have: anyone can take "
                                    "the name" if missing else "The package that the install command downloads was not "
                                    "checked, or not in full", evidence=row["package"]))
            continue
        got = _of(p, repo_root, qid, origin, until, alone)
        full = got["read"] == got["files"] and not got.get("changed")
        row.update(checked="full" if full else "no" if got.get("changed") else "part", files=got["files"], files_read=got["read"])
        if row["checked"] == "part":
            row["unread"] = [n for n in got.get("unread") or () if plain_file(n)][:_MAX_UNREAD]
        if got.get("same"):
            row["same_as_repository"] = got["same"]
        if got.get("changed"):
            row["why"] = "changed"
        else:
            row["install_as"] = p["install_as"]
        prefix = label(p) + "/"
        if alone and full and not _has_code(p, folder(qid, p)):
            row["code"], row["brings"] = False, p.get("needs") or []
            if row["brings"]:
                findings.append(Finding("UAS-PKG-031", M, "packages", "The package has no code of its own: it installs other packages, which "
                                        "this check did not read", file=prefix, evidence=", ".join(row["brings"])))
        for f in got["findings"]:
            if _on_its_page(f):
                f = replace(f, severity=Severity.LOW)
            if f.evidence and order.get(seen.get((f.rule, f.evidence)), -1) >= order.get(f.severity, 0):
                continue  # the same words were found in the repository
            findings.append(replace(f, file=prefix + (f.file or "")))
        hosts.update(got["network"])
        programs.update(got["runs_programs"])
        if not full and not got.get("changed"):
            findings.append(Finding("UAS-PKG-027", M, "unscannable", "The package that the install command downloads was "
                                    "not checked, or not in full", file=prefix,
                                    evidence="%d of %d files read" % (got["read"], got["files"])))
        if full:
            # 1.4.2: a server of the plugin starts what is newest on that day, whatever version is installed by hand
            findings = [replace(f, rule="UAS-PKG-032", severity=M, message="Takes the newest version of a package at each start, and "
                                "this check has read only the one of today")
                        if f.rule == "UAS-PKG-001" and not alone and not PACKAGE_FILE.match(f.file or "") and _names(f, p) else f
                        for f in findings]
            findings = [replace(f, rule="UAS-PKG-022", severity=Severity.LOW, message="Installs a package that this check has read "
                                "too, at the version it names: a later version may differ")
                        if f.rule in _READ_INSTEAD and (alone or not PACKAGE_FILE.match(f.file or "")) and _names(f, p) else f
                        for f in findings]
    more = [sum(p.get("more", 0) for p in meta.packages if bool(p.get("compared")) == part) for part in (False, True)]
    check = {"packages": rows + started, "say": _say(rows, more[0], started, more[1], alone)}
    if sum(more):
        check["more_named"] = sum(more)
    if alone:
        findings = apply_author(findings, text_only=False, author=meta.author)
    if not rows:  # nothing more was read: the rest of the report stays as it is
        return replace(report, findings=findings), check
    caps = replace(report.capabilities, network=sorted(hosts), runs_programs=sorted(programs))
    looked = not alone or any(r["checked"] != "no" and r.get("code") is not False for r in rows)  # of a removed package nobody saw what it holds
    return replace(report, findings=findings, capabilities=caps, text_only=False, has_code=looked), check


def _say_started(rows, more) -> tuple:
    """([ru], [en]): the packages that the servers of a plugin start, which were compared and not read."""
    ru, en = [], []
    there = [r for r in rows if r["checked"] == "compared"]
    if there:
        names, one = ", ".join(_called({"name": r["package"].partition(":")[2], "version": r["version"]}, " ") for r in there), len(there) == 1
        ru.append(("Сервер плагина скачает пакет %s. Его код мы не читали." if one else "Серверы плагина скачают пакеты: %s. Их код мы не "
                   "читали.") % names)
        en.append(("A server of the plugin downloads the package %s. Its code was not read." if one else "The servers of the plugin download "
                   "the packages %s. Their code was not read.") % names)
    for r in rows:
        name = r["package"].partition(":")[2]
        if r.get("why") == "not_found":
            ru.append("Пакета %s, который скачает сервер плагина, в реестре нет: это имя может занять кто угодно." % name)
            en.append("The package %s that a server of the plugin downloads is not in its registry: anyone can take the name." % name)
        elif r.get("why"):
            ru.append("Версии %s пакета %s, которую называет плагин, в реестре нет." % (r["version"], name) if r["version"] else
                      "Названной в плагине версии пакета %s в реестре нет." % name)
            en.append("The version%s of the package %s that the plugin names is not in the registry." % (" " + r["version"] if r["version"] else "", name))
    if more:
        ru.append("Другие пакеты серверов плагина мы не сверяли: %d." % more)
        en.append("Other packages of the plugin's servers were not compared: %d." % more)
    return ru, en


_MAX_UNREAD = 3


def _unread_names(names, total=None) -> "tuple[str, str]":
    """1.5.2 (dbhub): "41 of 42 files were read" did not say which one was not. The first plain names in Russian and
    English; ``total``: how many there are, the others of them only counted."""
    total = len(names) if total is None else total
    names = [n for n in names if plain_file(n)][:_MAX_UNREAD]
    if not names:
        return "", ""
    said, more = ", ".join(names), total - len(names)
    return (" Не прочитан%s: %s%s." % ("" if total == 1 else "ы", said, " и ещё %d" % more if more > 0 else ""),
            " Not read: %s%s." % (said, " and %d more" % more if more > 0 else ""))


def _say(rows, more, started=(), more_started=0, alone=False) -> dict:
    ru, en = [], []
    full = [r for r in rows if r["checked"] == "full"]
    if full:
        names = ", ".join("%s %s" % (r["package"].split(":", 1)[1], r["version"]) for r in full)
        last = ((" Ставить нужно именно эту версию.", " Install exactly this version.") if len(full) == 1 else
                (" Ставить нужно именно эти версии.", " Install exactly these versions."))
        # 1.3.0: the checked version has a known flaw of its own and a newer one is without it: the choice is the user's
        newer = ", ".join(f["fixed"] for r in full for f in (r.get("known") or {}).get("flaws") or ()
                          if f["name"] == r["package"].partition(":")[2] and f["fixed"])
        if any((r.get("known") or {}).get("malicious") for r in rows):
            last = ("", "")
        elif newer:
            last = (" В этой версии есть известная уязвимость, а более новую (%s) мы не проверяли: выбирать вам." % newer,
                    " This version has a known vulnerability, and the newer one (%s) was not checked: the choice is yours." % newer)
        if len(full) < len(rows):  # full run of 1.3.0 (mcp-toolbox): "it was checked" beside "it was not checked"
            ru.append("Из того, что скачает команда установки, проверено не всё. Проверили: %s.%s" % (names, last[0]))
            en.append("Not all that the install command downloads was checked. Checked: %s.%s" % (names, last[1]))
        elif alone:
            ru.append("Проверили файлы пакета %s.%s" % (names, last[0]))
            en.append("The files of the package %s were checked.%s" % (names, last[1]))
        else:
            ru.append("Проверили и то, что скачает команда установки: %s.%s" % (names, last[0]))
            en.append("What the install command downloads was checked too: %s.%s" % (names, last[1]))
    for r in full:  # 1.3.0: "0 files read" was told as "not read"
        if not r["files"] and r.get("same_as_repository"):
            name = r["package"].partition(":")[2]
            ru.append("Файлы %s совпадают с файлами репозитория, их мы прочитали там." % name)
            en.append("The files of %s are the same as those of the repository, where they were read." % name)
    for r in full:
        if r.get("code") is False:
            name, brings = r["package"].partition(":")[2], ", ".join(r["brings"])
            ru.append("Своего кода в пакете %s нет%s." % (name, ": он ставит другие пакеты (%s). Их можно проверить отдельно" % brings
                                                          if brings else ""))
            en.append("The package %s has no code of its own%s." % (name, ": it installs other packages (%s). They can be checked separately"
                                                                    % brings if brings else ""))
    which = ("", "") if full or alone else (", который скачает команда установки,", " that the install command downloads")
    for r in rows:
        name = r["package"].partition(":")[2]
        if r["checked"] == "part":
            missed = _unread_names(r.get("unread") or (), r["files"] - r["files_read"])
            ru.append("Пакет %s %s%s проверен не полностью: прочитано файлов %d из %d."
                      % (name, r["version"], which[0], r["files_read"], r["files"]) + missed[0])
            en.append("The package %s %s%s was not checked in full: %d of %d files were read."
                      % (name, r["version"], which[1], r["files_read"], r["files"]) + missed[1])
        elif r["checked"] == "no":
            why = WHY.get(r["why"], WHY["network"])
            ru.append("Пакет%s%s не проверен: %s." % (" " + name if name else "", which[0], why[0]))
            en.append("The package%s%s was not checked: %s." % (" " + name if name else "", which[1], why[1]))
    if more:
        ru.append("Другие пакеты из инструкции не проверялись: %d." % more)
        en.append("Other packages of the instructions were not checked: %d." % more)
    said = _say_started(started, more_started)
    ru += said[0]
    en += said[1]
    known = [(r["package"].partition(":")[2], r["known"]) for r in rows + list(started) if r.get("known")]
    clean = [(n, k) for n, k in known if not k.get("error") and not k["malicious"]]
    if clean:  # full run of 1.3.0 (mcp-toolbox): one sentence for all of them, it came once for each package
        said = _say_clean([n for n, _k in clean], sum(k["compared"] - 1 for _n, k in clean), all(k["chain"] for _n, k in clean))
        ru.append(said[0])
        en.append(said[1])
    for name, k in known:
        said = _say_known(k, name)
        ru += said[0]
        en += said[1]
    if any(r["checked"] != "no" for r in rows):
        ru.append("Код пакетов, от которых %s, мы не читали." % ("он зависит" if len(rows) == 1 else "они зависят"))
        en.append("The code of the packages %s on was not read." % ("it depends" if len(rows) == 1 else "they depend"))
    return {"ru": " ".join(ru), "en": " ".join(en)}


_MAX_SAID = 3  # packages named in one line for the user


def _say_clean(names, others, chain) -> tuple:
    """(ru, en): the packages ``names`` and the ``others`` they depend on are not in OSV.dev, and that is no proof."""
    one = len(names) == 1
    if not others:
        return ("В базе вредоносных пакетов OSV.dev %s %s нет, но это не гарантия." % ("пакета" if one else "пакетов", ", ".join(names)),
                "%s %s not in OSV.dev, the database of malicious packages, but that is no guarantee."
                % (", ".join(names), "is" if one else "are"))
    return ("В базе вредоносных пакетов OSV.dev нет ни %s, ни пакетов, от которых %s (сверили %d, %s), но это не гарантия."
            % (", ни ".join(names), "он зависит" if one else "они зависят", others, "вся цепочка" if chain else "не вся цепочка"),
            "%s %s the packages %s on (%d compared, %s) %s in OSV.dev, the database of malicious packages, but that is no guarantee."
            % ("Neither" if one else "None of", names[0] + " nor" if one else ", ".join(names) + " and",
               "it depends" if one else "they depend", others, "the whole chain" if chain else "not the whole chain",
               "are" if one else "is"))


def _say_known(known, name) -> tuple:
    """([ru], [en]): what the comparison of one package with OSV.dev found, or that it could not be made."""
    if known.get("error"):
        return (["Сверить %s с базой вредоносных пакетов OSV.dev не получилось." % name],
                ["%s could not be compared with OSV.dev, the database of malicious packages." % name])
    ru, en = [], []
    bad, flaws = known["malicious"], known["flaws"]
    if bad:
        names = ", ".join("%s (%s)" % (_called(m, " "), m["id"]) for m in bad[:_MAX_SAID])
        ru.append("База вредоносных пакетов OSV.dev числит вредоносным: %s." % names)
        en.append("OSV.dev, the database of malicious packages, records as malicious: %s." % names)
    if known.get("elsewhere"):
        names = ", ".join(known["elsewhere"][:_MAX_SAID]) + ("…" if len(known["elsewhere"]) > _MAX_SAID else "")
        ru.append("Часть берётся не из реестра, а с другого адреса, сверить её нельзя: %s." % names)
        en.append("Some of them come from another address, not from the registry, and cannot be compared: %s." % names)
    if known["left"]:
        ru.append("Не удалось сверить зависимостей: %d." % known["left"])
        en.append("Dependencies that could not be compared: %d." % known["left"])
    if flaws:
        more = len(flaws[_MAX_SAID:]) + known.get("more_flaws", 0)
        ru.append("Известные уязвимости: %s%s." % (", ".join("%s (%d%s)" % (
            _called(f, " "), f["count"], ", исправлено в %s" % f["fixed"] if f["fixed"] else "") for f in flaws[:_MAX_SAID]),
            "; ещё пакетов: %d" % more if more else ""))
        en.append("Known vulnerabilities: %s%s." % (", ".join("%s (%d%s)" % (
            _called(f, " "), f["count"], ", fixed in %s" % f["fixed"] if f["fixed"] else "") for f in flaws[:_MAX_SAID]),
            "; more packages: %d" % more if more else ""))
    return ru, en
