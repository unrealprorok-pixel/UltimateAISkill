"""Quarantine: safe extraction of untrusted archives/folders, tree hash, metadata.

Nothing here executes or imports candidate code. Archives are never extracted
with ``tarfile.extract``/``extractall``; every entry is checked first and
files are written explicitly with exclusive creation.
"""
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path

from .models import Finding, RepoRef, Severity, to_jsonable
from .paths import uas_home

_RESERVED = {"CON", "PRN", "AUX", "NUL"}
_RESERVED |= {"COM%d" % i for i in range(1, 10)}
_RESERVED |= {"LPT%d" % i for i in range(1, 10)}
_BAD_CHARS = set('<>:"|?*')
_ID_RE = re.compile(r"^[a-z0-9-]+$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_REPARSE_POINT = 0x400


@dataclass
class Limits:
    max_files: int = 5000
    max_total_bytes: int = 100_000_000
    max_file_bytes: int = 10_000_000


def _is_absolute(name: str) -> bool:
    return name.startswith(("/", "\\")) or bool(_DRIVE_RE.match(name))


def _segments(name: str) -> list:
    return [s for s in name.replace("\\", "/").split("/") if s not in ("", ".")]


def _bad_windows_segment(seg: str) -> bool:
    if any(c in _BAD_CHARS or ord(c) < 32 for c in seg):
        return True
    if seg.endswith((".", " ")):
        return True
    return seg.split(".")[0].rstrip().upper() in _RESERVED


def _bad_windows_name(segs) -> bool:
    return any(_bad_windows_segment(s) for s in segs)


def _within(base: Path, target: Path) -> bool:
    return target.resolve().is_relative_to(base)


def safe_extract_tar(data: bytes, dest: Path, *, subpath: str = "",
                     strip_components: int = 1, limits: Limits = Limits()) -> list:
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    base = dest.resolve()
    sub = _segments(subpath)
    rejected = []
    files = 0
    total = 0

    def reject(name, reason):
        rejected.append({"name": name, "reason": reason})

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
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
            if _bad_windows_name(segs):
                reject(name, "windows_name")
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
            target = base.joinpath(*segs)
            if not _within(base, target):
                reject(name, "traversal")
                continue
            src = tf.extractfile(info)
            if src is None:
                reject(name, "special")
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                if not _within(base, target.parent):
                    reject(name, "traversal")
                    continue
                with open(target, "xb") as out:
                    shutil.copyfileobj(src, out)
            except (FileExistsError, NotADirectoryError):
                continue  # duplicate entry or file/dir clash: first one wins
            files += 1
            total += info.size
    return rejected


def _is_link(path: str, st) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_POINT)


def copy_local(src: Path, dest: Path, *, limits: Limits = Limits()) -> list:
    src = Path(src)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    base = dest.resolve()
    rejected = []
    files = 0
    total = 0
    for root, dirnames, filenames in os.walk(src, followlinks=False):
        rel_root = Path(root).relative_to(src)
        keep = []
        for d in sorted(dirnames):
            rel = (rel_root / d).as_posix()
            st = os.lstat(os.path.join(root, d))
            if _is_link(d, st):
                rejected.append({"name": rel, "reason": "link"})
            elif _bad_windows_segment(d):
                rejected.append({"name": rel, "reason": "windows_name"})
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
            if _bad_windows_segment(f):
                rejected.append({"name": rel, "reason": "windows_name"})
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


def _qroot() -> Path:
    return uas_home() / "quarantine"


def _check_id(qid: str) -> None:
    if not isinstance(qid, str) or not _ID_RE.match(qid):
        raise ValueError("invalid quarantine id")


def files_dir(qid: str) -> Path:
    _check_id(qid)
    return _qroot() / qid / "files"


def new_quarantine(label: str) -> tuple:
    clean = re.sub(r"[^a-z0-9]+", "-", str(label).lower())[:40].strip("-") or "q"
    qid = "%s-%s" % (clean, secrets.token_hex(4))
    path = files_dir(qid)
    path.mkdir(parents=True, exist_ok=False)
    return qid, path


def _meta_path(qid: str) -> Path:
    _check_id(qid)
    return _qroot() / qid / "meta.json"


def save_meta(qid: str, meta: QuarantineMeta) -> None:
    path = _meta_path(qid)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(to_jsonable(meta), ensure_ascii=False, indent=2)
    path.write_text(text, encoding="utf-8", newline="\n")


def load_meta(qid: str) -> QuarantineMeta:
    raw = json.loads(_meta_path(qid).read_text(encoding="utf-8"))
    repo = raw.get("repo")
    raw["repo"] = RepoRef(**repo) if repo else None
    raw["meta_findings"] = [
        Finding(**{**f, "severity": Severity(f["severity"])})
        for f in raw.get("meta_findings", [])
    ]
    return QuarantineMeta(**raw)
