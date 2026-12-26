"""The package that the install command of an MCP server downloads (1.2.0).

An MCP server is installed by its author's command ("npx -y name", "uvx name"), which takes a package from npm or
PyPI, not the files of the repository that were read. ``fetch`` downloads that package beside the quarantined files
(``quarantine/<id>/package-1``), ``scan`` reads it with the same scanner and with no network. Nothing of it is ever
run. The bounds are the owner's (2026-12-19): one MCP server on its full check, never a list; two packages at most;
20 MB and 60 seconds; what could not be downloaded or read is said and never makes the verdict red.

1.3.0: the package and what it depends on are compared with a public database of malicious packages too (``osv``), by
name and version; ``fetch`` asks, since ``scan`` has no network.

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
from pathlib import Path

from . import __version__, osv, pinning, quarantine
from .http import HttpError, TooLarge
from .models import Finding, Severity
from .scanner import inert, instruct, manifests, network, scan, scan_text
from .scanner.files import CODE_EXT, decode_bytes
from .verdict import PACKAGE_FILE

MAX_PACKAGES = 2
MAX_ARCHIVE = 20_000_000
MAX_UNPACKED = 60_000_000
MAX_FILES = 5000
DOWNLOAD_SECONDS = 15
COMPARE_SECONDS = 10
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
        text = _text(full)
        if name == "package.json":
            doc = _json(text)
            if isinstance(doc, dict) and doc.get("private") is not True and _valid("npm", doc.get("name")):
                out.add(_key("npm", doc["name"]))
        else:
            tables = [text] if name == "setup.py" else _PY_TABLE.findall(text)
            pattern = _SETUP_NAMED if name == "setup.py" else _PY_NAMED
            out |= {_key("pypi", n) for t in tables for n in pattern.findall(t)[:1] if _valid("pypi", n)}
    return out


def _named(spec, words) -> "Named | None":
    """One package of a command line, or None: a git address, another index, a path or a name that is not plain."""
    eco, name = spec["ecosystem"], spec["package"]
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


# ---- the download -------------------------------------------------------------------------------
class NotRead(Exception):
    """The package could not be downloaded; ``code`` is a word of ``WHY``."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


WHY = {  # why a package was not read: (ru, en)
    "not_found": ("такого пакета в реестре нет", "the registry has no such package"),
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


def _get_npm(n: Named, http, found) -> tuple:
    """(version, archive, its kind, the repositories it names); ``found`` gets the version and what the package depends
    on as soon as the registry has said them, also when the archive does not come."""
    url = pinning.NPM_URL % urllib.parse.quote(n.name, safe="@")
    doc = _ask(http, url[:-len("latest")] + (_asked(n, pinning._SEMVER) or "latest"))
    dist = doc.get("dist") if isinstance(doc, dict) else None
    version = doc.get("version") if isinstance(doc, dict) else None
    if (not isinstance(dist, dict) or doc.get("name") != n.name or not isinstance(version, str) or len(version) > 64
            or not pinning._SEMVER.fullmatch(version)):
        raise NotRead("bad_answer")
    found.update(version=version, needs=osv.npm_needs(doc))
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


def _get_pypi(n: Named, http, found) -> tuple:
    asked = _asked(n, pinning._PEP440)
    url = pinning.PYPI_URL % (urllib.parse.quote(_key("pypi", n.name)[1], safe="")
                              + ("/" + urllib.parse.quote(asked, safe="") if asked else ""))
    doc = _ask(http, url)
    info = doc.get("info") if isinstance(doc, dict) else None
    version = info.get("version") if isinstance(info, dict) else None
    rows = doc.get("urls") if isinstance(doc, dict) else None
    if (not isinstance(version, str) or len(version) > 64 or not pinning._PEP440.fullmatch(version)
            or not isinstance(info.get("name"), str) or _key("pypi", info["name"]) != _key("pypi", n.name)):
        raise NotRead("bad_answer")
    found.update(version=version, needs=osv.pypi_needs(info.get("requires_dist"), n.extras))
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
                     other_repository=_other(repos, meta, gh))
        except NotRead as e:
            p["error"] = e.code
        except Exception:  # whatever a registry sends: the check of the repository goes on
            p["error"] = "network"
        records.append(p)
        asked.append((p, dict(found)))
    _compare(asked, gh.http)
    if records and more:
        records[-1]["more"] = more
    meta.packages = records


def _compare(asked, http) -> None:
    """Put into each record what the database of malicious packages knows of it (``known``). Nothing is put in when it
    was not asked: a package whose version is not known says nothing, unless its registry has removed it."""
    until = time.monotonic() + COMPARE_SECONDS
    for p, found in asked:
        eco, name = p["ecosystem"], p["name"]
        try:
            version = found.get("version")
            if version is None and not (p.get("error") == "not_found" and osv.together(
                    [lambda eco=eco, name=name: osv.is_gone(http, eco, name)], until)[0]):
                continue
            known = osv.look_up(eco, name, version, found.get("needs") or {}, http, until)
        except Exception:  # whatever the services send
            known = {"error": "unavailable"}
        if known is not None:
            p["known"] = known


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


def _left_out(root, repo_root) -> tuple:
    """(the files of a package that need no reading, those with a name of that kind that its package.json starts, how
    many of the first are read in the repository). No reading: texts for people, source maps and type declarations, unless something in the package names them, and files
    equal to one of the repository that was read there as a program."""
    files = [(p.relative_to(root).as_posix(), p) for p in root.rglob("*") if p.is_file()]
    out, quiet, others, manifests_say = set(), {}, [], ""
    for rel, full in files:
        name = rel.rsplit("/", 1)[-1]
        if _ABOUT.search(rel):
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


def _read(root, repo_root, origin, until) -> dict:
    """The findings of the package's files with their own paths, and how much of it was read."""
    left_out, programs, same = _left_out(root, repo_root)
    files = sum(1 for p in root.rglob("*") if p.is_file()) - len(left_out)
    report = scan(root, kind="unknown", origin=origin, leave=left_out, first=_entry_files(root), until=until)
    seen = {(f.rule, f.file) for f in report.findings}
    for rel in sorted(programs)[:_MAX_LOOKED_AT]:  # by its name a text, but the package starts it
        report.findings += [f for f in scan_text(rel, _text(root / rel), "code") if (f.rule, f.file) not in seen]
    return {"findings": report.findings, "files": files, "same": same, "read": report.stats["files"], "network": report.capabilities.network,
            "runs_programs": report.capabilities.runs_programs}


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


def _of(p, repo_root, qid, origin, until) -> dict:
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
    got = _read(root, repo_root, origin, until)
    from .scanner import rejected_finding
    refused = [rejected_finding(r["name"], r["reason"]) for r in p.get("rejected") or ()]
    got["findings"] = _facts(p, root) + refused + got["findings"]
    got["files"] += len(p.get("rejected") or ())  # not unpacked, but the install command takes them
    p["read"] = dict(got, by=__version__)
    return got


def _called(row, between="@") -> str:
    return row["name"] + (between + row["version"] if row["version"] else "")


def _known_findings(p) -> list:
    known = p.get("known") or {}
    where = label(dict(p, version=p["version"] or "unknown")) + "/"
    out = [Finding("UAS-PKG-029", C, "packages", "A public database records a package that the install command downloads as "
                   "malicious", file=where, evidence="%s -> %s" % (_called(m), m["id"])) for m in known.get("malicious") or ()]
    flaws = known.get("flaws")
    if flaws:
        out.append(Finding("UAS-PKG-030", M, "packages", "Known vulnerabilities in the package that the install command "
                           "downloads, or in one it depends on", file=where, evidence=", ".join(map(_called, flaws[:_MAX_SAID]))))
    return out


_READ_INSTEAD = frozenset(("UAS-PKG-001", "UAS-PKG-002", "UAS-PKG-011", "UAS-PKG-012", "UAS-PKG-016", "UAS-PKG-018",
                           "UAS-PKG-019"))


def _names(finding, p) -> bool:
    """Does the evidence of ``finding`` name this package, and no other one?"""
    name = re.escape(p["name"]) if p["ecosystem"] == "npm" else re.sub(r"[-_.]+", "[-_.]+", p["name"])
    return re.search(r"(?<![\w@/.-])" + name + r"(?![\w/-]|\.\w)", finding.evidence or "", re.I) is not None


def join(qid, meta, report, origin):
    """``report`` of the repository with what was found in its packages, and the ``package_check`` of the answer."""
    repo_root = quarantine.files_dir(qid)
    until = time.monotonic() + READ_SECONDS
    findings, rows = list(report.findings), []
    seen = {(f.rule, f.evidence): f.severity for f in findings if f.evidence}
    order = {s: i for i, s in enumerate((Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL))}
    hosts, programs = set(report.capabilities.network), set(report.capabilities.runs_programs)
    for p in meta.packages:
        row = {"package": "%s:%s" % (p["ecosystem"], p["name"]) if p["name"] else "", "version": p["version"]}
        rows.append(row)
        findings += _known_findings(p)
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
        got = _of(p, repo_root, qid, origin, until)
        full = got["read"] == got["files"] and not got.get("changed")
        row.update(checked="full" if full else "no" if got.get("changed") else "part", files=got["files"], files_read=got["read"])
        if got.get("same"):
            row["same_as_repository"] = got["same"]
        if got.get("changed"):
            row["why"] = "changed"
        else:
            row["install_as"] = p["install_as"]
        prefix = label(p) + "/"
        for f in got["findings"]:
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
            findings = [replace(f, rule="UAS-PKG-022", severity=Severity.LOW, message="Installs a package that this check has read "
                                "too, at the version it names: a later version may differ")
                        if f.rule in _READ_INSTEAD and not PACKAGE_FILE.match(f.file or "") and _names(f, p) else f
                        for f in findings]
    caps = replace(report.capabilities, network=sorted(hosts), runs_programs=sorted(programs))
    more = sum(p.get("more", 0) for p in meta.packages)
    check = {"packages": rows, "say": _say(rows, more)}
    if more:
        check["more_named"] = more
    return replace(report, findings=findings, capabilities=caps, text_only=False, has_code=True), check


def _say(rows, more) -> dict:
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
        else:
            ru.append("Проверили и то, что скачает команда установки: %s.%s" % (names, last[0]))
            en.append("What the install command downloads was checked too: %s.%s" % (names, last[1]))
    for r in full:  # 1.3.0: "0 files read" was told as "not read"
        if not r["files"] and r.get("same_as_repository"):
            name = r["package"].partition(":")[2]
            ru.append("Файлы %s совпадают с файлами репозитория, их мы прочитали там." % name)
            en.append("The files of %s are the same as those of the repository, where they were read." % name)
    which = ("", "") if full else (", который скачает команда установки,", " that the install command downloads")
    for r in rows:
        name = r["package"].partition(":")[2]
        if r["checked"] == "part":
            ru.append("Пакет %s %s%s проверен не полностью: прочитано файлов %d из %d."
                      % (name, r["version"], which[0], r["files_read"], r["files"]))
            en.append("The package %s %s%s was not checked in full: %d of %d files were read."
                      % (name, r["version"], which[1], r["files_read"], r["files"]))
        elif r["checked"] == "no":
            why = WHY.get(r["why"], WHY["network"])
            ru.append("Пакет%s%s не проверен: %s." % (" " + name if name else "", which[0], why[0]))
            en.append("The package%s%s was not checked: %s." % (" " + name if name else "", which[1], why[1]))
    if more:
        ru.append("Другие пакеты из инструкции не проверялись: %d." % more)
        en.append("Other packages of the instructions were not checked: %d." % more)
    known = [(r["package"].partition(":")[2], r["known"]) for r in rows if r.get("known")]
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
