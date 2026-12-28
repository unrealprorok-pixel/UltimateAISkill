"""Quarantine: safe extraction of untrusted archives/folders, GitHub fetch, tree hash, metadata.

Nothing here executes or imports candidate code. Archives are never extracted
with ``tarfile.extract``/``extractall``; every entry is checked first and
files are written explicitly with exclusive creation.
"""
import functools
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import stat
import tarfile
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .github import LINK_MODE, TreeTruncated
from .http import TooLarge
from .models import Finding, RepoRef, Severity, to_jsonable
from .official import load_official
from .paths import uas_home
from .targets import tree_link

# DOS device names, as Python 3.13's os.path.isreserved lists them (superscript digits included)
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
_RESERVED |= {"COM%s" % c for c in "123456789\u00b9\u00b2\u00b3"}
_RESERVED |= {"LPT%s" % c for c in "123456789\u00b9\u00b2\u00b3"}
_BAD_CHARS = set('<>:"|?*')
_BAD_CHAR_RE = re.compile(r'[<>:"|?*\x00-\x1f]')  # the characters above and the C0 controls
_C1_RE = re.compile(r"[\x7f-\x9f]")  # DEL and the C1 controls
_ID_RE = re.compile(r"[a-z0-9-]+")  # used with fullmatch: no trailing newline slips through
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_REPARSE_POINT = 0x400
_WINDOWS = os.name == "nt"
# Without long-path support Windows refuses a folder path over 247 characters (MAX_PATH 260 minus a
# short 8.3 name and the NUL); a file is inside a folder, so 247 bounds every path written.
_WIN_MAX_PATH = 247
_MAX_NAME = 255  # one name: 255 bytes on ext4 and APFS, 255 UTF-16 units on NTFS (never more than the bytes)
_MAX_REPO_PATH = 1000  # the raw client's limit on a repository path (github._path)
_QID_MAX = 49  # the longest quarantine id: a 40-character label, "-" and 8 hex digits


@dataclass
class Limits:
    max_files: int = 5000
    max_total_bytes: int = 100_000_000
    max_file_bytes: int = 10_000_000


def _is_absolute(name: str) -> bool:
    return name.startswith(("/", "\\")) or bool(_DRIVE_RE.match(name))


def _segments(name: str) -> list:
    return [s for s in name.replace("\\", "/").split("/") if s not in ("", ".")]


@functools.lru_cache(maxsize=8192)  # folder names repeat across a listing of up to 100k paths
def _bad_windows_segment(seg: str) -> bool:
    if _BAD_CHAR_RE.search(seg):
        return True
    if seg.endswith((".", " ")):
        return True
    return seg.split(".")[0].rstrip().upper() in _RESERVED


def _bad_windows_name(segs) -> bool:
    return any(_bad_windows_segment(s) for s in segs)


def _within(base: Path, target: Path) -> bool:
    return target.resolve().is_relative_to(base)


def _units(text: str) -> int:
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def path_budget(dest=None):
    """UTF-16 units a relative path may take under ``dest`` on Windows, or None elsewhere.

    ``dest`` None: a quarantine folder with the longest possible id, which is what the quick check
    predicts -- never more lenient than the fetch, whose real id is no longer.  The budget is not
    raised on systems with long paths enabled: a shorter limit only makes the check stricter."""
    if not _WINDOWS:
        return None
    base = Path(dest) if dest is not None else _qroot() / ("x" * _QID_MAX) / "files"
    return _WIN_MAX_PATH - _units(str(base.resolve())) - 1


def path_problem(rel: str, full: str = None, budget: int = None):
    """The reject reason for an untrusted "/"-separated relative path, or None when it may be written.

    One function for both download paths and the quick check, so all three reject the same names
    before anything is written: "traversal" (``..``, a leading slash), "windows_name" (reserved
    names, ``:``, wildcards, C0 controls, a trailing dot or space), "bad_path" (a backslash, an empty
    or ``.`` segment, DEL or a C1 control, a name over 255 bytes, a repository path ``full`` over 1000
    characters), "too_long" (more than ``budget`` UTF-16 units -- see path_budget: a limit of Windows under
    this computer's folder, not a trick of the candidate; 1.0.2)."""
    segs = rel.split("/")
    if ".." in segs or rel.startswith(("/", "\\")):
        return "traversal"
    if _bad_windows_name(segs):
        return "windows_name"
    if _is_absolute(rel):
        return "traversal"
    if ("\\" in rel or any(s in ("", ".") for s in segs)
            or _C1_RE.search(rel)
            or any(len(s) > _MAX_NAME // 4 and len(s.encode("utf-8", "surrogatepass")) > _MAX_NAME for s in segs)
            or len(full if full is not None else rel) > _MAX_REPO_PATH):
        return "bad_path"
    if budget is not None and 2 * len(rel) > budget and _units(rel) > budget:
        return "too_long"
    return None


def _key(segs) -> str:
    return "/".join(unicodedata.normalize("NFC", s).casefold() for s in segs)


class NameSet:
    """The paths written so far, compared the way Windows and macOS compare names (case and Unicode
    normalization ignored): a file whose name equals a written file or folder, or that would sit
    inside a written file, is a collision on some file system, so it is rejected on all of them."""

    def __init__(self):
        self.files, self.dirs = set(), set()

    def clash(self, segs) -> bool:
        keys = [_key(segs[:i]) for i in range(1, len(segs) + 1)]
        return keys[-1] in self.files or keys[-1] in self.dirs or any(k in self.files for k in keys[:-1])

    def add(self, segs) -> None:
        keys = [_key(segs[:i]) for i in range(1, len(segs) + 1)]
        self.files.add(keys[-1])
        self.dirs.update(keys[:-1])


def write_new(base: Path, segs, names: NameSet, write):
    """Create ``base/segs`` exclusively and fill it with ``write(file)``: None, or the reject reason.

    A name clash is "collision" whether ``names`` or the file system finds it (on NTFS a folder in
    the way is a PermissionError); any other refusal of the file system (a path too long, a name it
    does not allow) is "bad_path".  Nothing is ever overwritten."""
    if names.clash(segs):
        return "collision"
    target = base.joinpath(*segs)
    created = False
    try:
        if not _within(base, target):
            return "traversal"
        target.parent.mkdir(parents=True, exist_ok=True)
        if not _within(base, target.parent):
            return "traversal"
        with open(target, "xb") as out:
            created = True
            write(out)
    except (FileExistsError, IsADirectoryError, NotADirectoryError, PermissionError):
        reason = "collision"
    except OSError:
        reason = "bad_path"
    else:
        names.add(segs)
        return None
    if created:
        try:
            target.unlink()
        except OSError:
            pass
    return reason


def safe_extract_tar(data: bytes, dest: Path, *, subpath: str = "",
                     strip_components: int = 1, limits: Limits = Limits(), mode: str = "r:gz") -> list:
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    base = dest.resolve()
    budget = path_budget(dest)
    sub = _segments(subpath)
    rejected = []
    files = 0
    total = 0
    names = NameSet()

    def reject(name, reason):
        rejected.append({"name": name, "reason": reason})

    with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as tf:
        for info in tf:
            name = info.name
            if _is_absolute(name):
                reject(name, "absolute")
                continue
            segs = _segments(name)
            if ".." in segs:
                reject(name, "traversal")
                continue
            segs = segs[strip_components:]
            full = "/".join(segs)  # the path in the repository
            if sub:
                if segs[:len(sub)] != sub:
                    continue
                segs = segs[len(sub):]
            if not segs:
                continue
            if info.issym() or info.islnk():
                reject(name, "link")
                continue
            if info.isdir():
                continue
            if not info.isreg():
                reject(name, "special")
                continue
            why = path_problem("/".join(segs), full=full, budget=budget)
            if why:  # before anything is written
                reject(name, why)
                continue
            if info.size > limits.max_file_bytes:
                reject(name, "oversize")
                continue
            if files >= limits.max_files:
                reject(name, "too_many_files")
                continue
            if total + info.size > limits.max_total_bytes:
                reject(name, "total_size")
                continue
            src = tf.extractfile(info)
            if src is None:
                reject(name, "special")
                continue
            why = write_new(base, segs, names, lambda out, src=src: shutil.copyfileobj(src, out))
            if why:
                reject(name, why)  # a duplicate or clashing name is never dropped silently
                continue
            files += 1
            total += info.size
    return rejected


def safe_extract_zip(data: bytes, dest: Path, *, limits: Limits = Limits()) -> list:
    """``safe_extract_tar`` for a zip (a Python wheel, 1.2.0): the same checks of every name and size. The size counts as
    it is unpacked, whatever the archive says of itself."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    base, budget, names = dest.resolve(), path_budget(dest), NameSet()
    rejected, files, total = [], 0, 0

    def copy(src, out):
        size = 0
        while True:
            part = src.read(1 << 16)
            if not part:
                return size
            size += len(part)
            if size > limits.max_file_bytes or total + size > limits.max_total_bytes:
                raise _Oversize
            out.write(part)

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            name, segs, why = info.filename, _segments(info.filename), None
            kind = stat.S_IFMT(info.external_attr >> 16)
            if info.is_dir() or not segs:
                continue
            if _is_absolute(name):
                why = "absolute"
            elif ".." in segs:
                why = "traversal"
            elif kind and not stat.S_ISREG(kind):
                why = "link" if stat.S_ISLNK(kind) else "special"
            elif info.file_size > limits.max_file_bytes:
                why = "oversize"
            elif files >= limits.max_files:
                why = "too_many_files"
            elif total + info.file_size > limits.max_total_bytes:
                why = "total_size"
            else:
                why = path_problem("/".join(segs), budget=budget)
            if not why:
                got = []
                try:
                    with zf.open(info) as src:
                        why = write_new(base, segs, names, lambda out, src=src: got.append(copy(src, out)))
                except _Oversize:
                    base.joinpath(*segs).unlink(missing_ok=True)
                    why = "oversize"
            if why:
                rejected.append({"name": name, "reason": why})
                continue
            files += 1
            total += got[0]
    return rejected


class _Oversize(Exception):
    pass


def _is_link(path: str, st) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_POINT)


def is_vcs_folder(name: str) -> bool:
    """A clone's ``.git`` folder (any letter case). The local copy leaves it out, as a GitHub download has none:
    what is not copied is neither scanned nor installed."""
    return name.lower() == ".git"


def copy_local(src: Path, dest: Path, *, limits: Limits = Limits()) -> list:
    src = Path(src)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    base = dest.resolve()
    budget = path_budget(base)  # as the download paths: a name that cannot be written is rejected first
    rejected = []
    files = 0
    total = 0
    for root, dirnames, filenames in os.walk(src, followlinks=False):
        rel_root = Path(root).relative_to(src)
        keep = []
        for d in sorted(dirnames):
            rel = (rel_root / d).as_posix()
            st = os.lstat(os.path.join(root, d))
            is_link = _is_link(d, st)
            if not is_link and is_vcs_folder(d):
                continue  # a clone's history: a download from GitHub never holds it, so neither does the copy
            why = "link" if is_link else path_problem(rel, budget=budget)
            if why:
                rejected.append({"name": rel, "reason": why})
            else:
                keep.append(d)
        dirnames[:] = keep
        for f in sorted(filenames):
            rel = (rel_root / f).as_posix()
            full = os.path.join(root, f)
            st = os.lstat(full)
            if _is_link(f, st):
                rejected.append({"name": rel, "reason": "link"})
                continue
            if not stat.S_ISREG(st.st_mode):
                rejected.append({"name": rel, "reason": "special"})
                continue
            why = path_problem(rel, budget=budget)
            if why:
                rejected.append({"name": rel, "reason": why})
                continue
            if st.st_size > limits.max_file_bytes:
                rejected.append({"name": rel, "reason": "oversize"})
                continue
            if files >= limits.max_files:
                rejected.append({"name": rel, "reason": "too_many_files"})
                continue
            if total + st.st_size > limits.max_total_bytes:
                rejected.append({"name": rel, "reason": "total_size"})
                continue
            target = base.joinpath(*_segments(rel))
            if not _within(base, target):
                rejected.append({"name": rel, "reason": "traversal"})
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(full, "rb") as fin, open(target, "xb") as out:
                shutil.copyfileobj(fin, out)
            files += 1
            total += st.st_size
    return rejected


def tree_hash(root: Path) -> str:
    root = Path(root)
    entries = []
    for cur, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames
                       if not os.path.islink(os.path.join(cur, d))]
        for f in filenames:
            full = os.path.join(cur, f)
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode) or _is_link(f, st):
                continue
            h = hashlib.sha256()
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            rel = Path(full).relative_to(root).as_posix()
            entries.append((rel, h.hexdigest()))
    entries.sort()
    outer = hashlib.sha256()
    for rel, digest in entries:
        outer.update(rel.encode("utf-8") + b"\0" + digest.encode("ascii") + b"\n")
    return outer.hexdigest()


@dataclass
class QuarantineMeta:
    id: str
    source: str
    kind: str
    repo: "RepoRef | None"
    sha: "str | None"
    subpath: str
    official: bool
    tree_hash: str
    fetched_at: str
    rejected: list
    patches: list
    meta_findings: list
    agent_raise: "dict | None"
    scan: "dict | None" = None  # {"verdict", "tree_hash", "at"} of the last scan
    # the author's measured history at fetch time (verdict.author_record), None for a local folder (R40)
    author: "dict | None" = None
    # 1.1.4: the repository calls itself an MCP server (meta.says_mcp_server), read at fetch time
    says_mcp: "bool | None" = None
    # 1.2.0: the packages that the install command of an MCP server downloads (mcp_package.download)
    packages: list = field(default_factory=list)
    package_check: "dict | None" = None  # what the last scan says of them (mcp_package.join)


def _qroot() -> Path:
    return uas_home() / "quarantine"


def _check_id(qid: str) -> None:
    if not isinstance(qid, str) or not _ID_RE.fullmatch(qid):
        raise ValueError("invalid quarantine id")


def files_dir(qid: str) -> Path:
    _check_id(qid)
    return _qroot() / qid / "files"


def new_quarantine(label: str) -> tuple:
    from .install_checks import latin_name  # 1.5.2: of a Russian name only "python" was left
    clean = re.sub(r"[^a-z0-9]+", "-", (latin_name(label) or str(label)).lower())[:40].strip("-") or "q"
    qid = "%s-%s" % (clean, secrets.token_hex(4))
    path = files_dir(qid)
    path.mkdir(parents=True, exist_ok=False)
    return qid, path


def discard(qid: str) -> None:
    """Remove a quarantine whose fetch failed, so no failure leaves a folder behind."""
    _check_id(qid)
    shutil.rmtree(_qroot() / qid, ignore_errors=True)


def _meta_path(qid: str) -> Path:
    _check_id(qid)
    return _qroot() / qid / "meta.json"


def save_meta(qid: str, meta: QuarantineMeta) -> None:
    path = _meta_path(qid)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(to_jsonable(meta), ensure_ascii=False, indent=2)
    path.write_text(text, encoding="utf-8", newline="\n")


def check_writable(qid: str) -> None:
    """Raises the ``OSError`` that ``save_meta`` would end with, before the work whose result it stores (full run of
    1.1.1: in the sandbox of Codex ``scan`` read a big candidate to the end, then could not write). Writes nothing."""
    with open(_meta_path(qid), "r+b"):
        pass


def load_meta(qid: str) -> QuarantineMeta:
    raw = json.loads(_meta_path(qid).read_text(encoding="utf-8"))
    repo = raw.get("repo")
    raw["repo"] = RepoRef(**repo) if repo else None
    raw["meta_findings"] = [
        Finding(**{**f, "severity": Severity(f["severity"])})
        for f in raw.get("meta_findings", [])
    ]
    return QuarantineMeta(**raw)


# ---- GitHub fetch ------------------------------------------------------------------------------
MAX_RAW_FILES = 300  # a subpath with more files comes from the commit archive (one request)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fetch_files(gh, owner: str, repo: str, sha: str, sub: str, entries, dest: Path, limits: Limits) -> list:
    """Write the files of ``entries`` (all under ``sub``) one by one from raw.githubusercontent.com.

    Tree paths are untrusted: each one is checked like an archive member (same reject reasons, so
    scan() reports every one as unscannable) before it is fetched or written.  A symbolic link
    (mode 120000) is rejected, not fetched; a submodule is not part of the repository's files (the
    commit archive leaves it out too)."""
    base = Path(dest).resolve()
    budget = path_budget(dest)
    prefix = sub + "/"
    rejected = []
    files = total = 0
    names = NameSet()

    def reject(name, reason):
        rejected.append({"name": name, "reason": reason})

    for e in entries:
        rel = e.path[len(prefix):]
        if e.type in ("tree", "commit"):
            continue
        if e.type != "blob":
            reject(rel, "special")
            continue
        if e.mode == LINK_MODE:
            reject(rel, "link")
            continue
        why = path_problem(rel, full=e.path, budget=budget)
        if why:
            reject(rel, why)
            continue
        if e.size is not None and e.size > limits.max_file_bytes:
            reject(rel, "oversize")
            continue
        if files >= limits.max_files:
            reject(rel, "too_many_files")
            continue
        if e.size is not None and total + e.size > limits.max_total_bytes:
            reject(rel, "total_size")
            continue
        segs = rel.split("/")
        if names.clash(segs):  # known before the download
            reject(rel, "collision")
            continue
        try:
            data = gh.raw(owner, repo, sha, e.path, max_bytes=limits.max_file_bytes)
        except TooLarge:  # the listing's size is not trusted
            reject(rel, "oversize")
            continue
        except ValueError:  # the raw client refuses the path (control characters and the like)
            reject(rel, "bad_path")
            continue
        if len(data) > limits.max_file_bytes:
            reject(rel, "oversize")
            continue
        if total + len(data) > limits.max_total_bytes:
            reject(rel, "total_size")
            continue
        why = write_new(base, segs, names, lambda out, data=data: out.write(data))
        if why:
            reject(rel, why)
            continue
        files += 1
        total += len(data)
    return rejected


def _fetch_archive(gh, owner: str, repo: str, sha: str, sub: str, dest: Path, limits: Limits) -> list:
    from .meta import TargetError
    data = gh.tarball(owner, repo, sha)
    try:
        return safe_extract_tar(data, dest, subpath=sub, limits=limits)
    except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
        raise TargetError("bad_archive", "The downloaded archive could not be read (%s)"
                          % type(exc).__name__) from None


def fetch_github(gh, ref: RepoRef, *, official: bool, official_list=None, popular=None,
                 limits: Limits = Limits(), third_party_http=None, warnings: list | None = None,
                 catalog_pin: bool = False) -> tuple:
    """Fetch ``ref`` at one commit into a new quarantine: (quarantine id, QuarantineMeta).

    The commit is resolved once and that sha is used for everything: the default-branch check of an
    official source (``official``: the repository is on the official list), the listing and the
    download.  A renamed or moved repository, or an official one whose commit is not on its default
    branch (or cannot be confirmed), is not official and gets a high repo-jacking finding.  With a
    subpath (a folder, a file link, or a skill name from skills.sh / ``--skill``), up to
    MAX_RAW_FILES files come one by one over raw.githubusercontent.com; more files, no subpath, or a
    listing GitHub truncated (never used partially) take the commit archive.  Non-official copies get
    the name checks (typosquat, official marketplace name) in ``meta_findings``, which scan()
    includes.  With ``third_party_http`` (an Http) the same non-official copies also get other services'
    security ratings (``high`` and ``critical`` only, ruling R28) in ``meta_findings``: they can only
    raise the verdict, official copies are never asked, and a lookup that fails adds a warning to
    ``warnings`` and nothing else.  The tree hash is stored for every copy, official ones too.  ``catalog_pin``
    (1.1.1): ``ref`` is the commit an official catalog pins for the folder it lists, the catalog's own word for that
    version, so it is not asked to be on the default branch.  Any failure leaves no quarantine behind."""
    # imported here: the scanner imports this module (Limits), and meta imports the scanner
    from . import meta as quick, moves
    from .meta import TargetError
    from .scanner.manifests import detect_kind
    lst = official_list if official_list is not None else load_official()
    owner, name = ref.owner, ref.repo
    findings = []
    info = gh.repo(owner, name)  # read once: its default branch serves the steps below
    moved = quick.renamed_finding(ref, info)
    if moved is None and not official and moves.earlier(info.full_name):  # 1.1.4: fetched by the new address
        moved = quick.moved_finding(moves.earlier(info.full_name), info.full_name)
    if moved is not None:
        findings.append(moved)
        official = False
    # resolved once; never re-resolved below
    sha = gh.resolve_ref(owner, name, ref.ref, default_branch=info.default_branch)
    if official and not catalog_pin:
        bad = quick.default_branch_finding(gh, owner, name, sha, default_branch=info.default_branch)
        if bad is not None:
            findings.append(bad)
            official = False
    sub, listed, files = ref.subpath, False, None
    if sub:
        try:
            entries = gh.tree(owner, name, sha)
        except TreeTruncated:
            entries = None
        if entries is not None:
            listed = True
            sub = quick.locate_subpath(entries, sub, quick.skill_name_reader(gh, owner, name, sha, entries))
            if sub:
                files = [e for e in entries if e.path.startswith(sub + "/")]
    qid, dest = new_quarantine(sub.rsplit("/", 1)[-1] if sub else name)
    try:
        if files is not None and sum(1 for e in files if e.type == "blob") <= MAX_RAW_FILES:
            rejected = _fetch_files(gh, owner, name, sha, sub, files, dest, limits)
        else:
            rejected = _fetch_archive(gh, owner, name, sha, sub, dest, limits)
        if not rejected and not any(dest.iterdir()):
            if not sub:
                raise TargetError("empty", "The repository has no files to fetch")
            hint = "" if listed else ("; the file list is too large to search for a skill by name, "
                                      "give the folder link")
            raise TargetError("not_found", "Nothing found at '%s' in this repository%s" % (sub, hint))
        if not official:
            findings += quick.fetched_name_findings(dest, owner=owner, repo=name, subpath=sub,
                                                    official_list=lst, popular=popular)
            if third_party_http is not None:
                from .search.providers_extra import clean_skill_names, skill_names_from_paths
                inside = _skill_md_paths(dest)
                names = skill_names_from_paths(inside, sub, "" if sub else name) + quick.local_skill_names(dest, sub, name)
                findings += quick.third_party_lookup(third_party_http, "%s/%s" % (owner, name), clean_skill_names(names), warnings,
                                                     quick.skill_folders(inside))
        author = None
        if not official:  # R40: one account lookup (the quick check asks the same address, so it is cached)
            try:
                created = gh.user_created_at(info.owner_login)
            except Exception:  # not known: the author is then neither new nor established
                created = None
            top = dest / "SKILL.md"
            called = quick.name_at_top(top.read_bytes() if top.is_file() else None, sub)
            author = quick.author_history(third_party_http, owner, name, quick.skills_sh_slug(ref.subpath, sub, called or name),
                                          info.owner_login, quick._age_days(created, datetime.now(timezone.utc)),
                                          info.stars)
        source = tree_link("%s/%s" % (owner, name), sub, sha)
        meta = QuarantineMeta(
            id=qid, source=source, kind=detect_kind(dest), repo=RepoRef(owner, name, ref.ref, sub),
            sha=sha, subpath=sub, official=official, tree_hash=tree_hash(dest), fetched_at=_now(),
            rejected=rejected, patches=[], meta_findings=findings, agent_raise=None, author=author,
            says_mcp=quick.says_mcp_server(info.description))
        save_meta(qid, meta)
    except BaseException:
        discard(qid)
        raise
    return qid, meta


MAX_SKILL_FOLDERS = 5000  # folders of a copy looked at for skills


def _skill_md_paths(dest: Path) -> list:
    """The relative paths of the SKILL.md files of a copy, at any depth, in the order of the quick check: the skills that
    ratings are asked for, and the folder that a rating of one skill of a set is tied to (1.0.2). 1.5.2 (dbhub): only
    skills/<name> and <name> were looked at, so a rating of plugin/skills/setup that the list had shown was gone."""
    out = []
    for n, (folder, dirs, files) in enumerate(os.walk(dest)):  # links are not followed
        if n >= MAX_SKILL_FOLDERS:
            break
        dirs.sort()
        if "SKILL.md" in files:
            out.append((Path(folder) / "SKILL.md").relative_to(dest).as_posix())
    return sorted(out)
