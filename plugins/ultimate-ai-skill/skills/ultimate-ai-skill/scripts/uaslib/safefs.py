"""Link-safe file operations for the installer: no link or junction is ever followed.

A symbolic link, a Windows junction and any other reparse point count as links (ruling R25.2): they
are never written through, never descended into, and a link is only ever removed as itself -- on
Python before 3.12, ``shutil.rmtree`` on a junction deletes what it points to, so it is not used.
"""
import contextlib
import os
import secrets
import stat
import tempfile
import time
from pathlib import Path

# Python 3.13+ gives a folder made with mode 0o700 on Windows an owner-only access list, which the Windows
# sandbox of some apps (DeepSeek Harness) cannot write into: there a folder keeps the access list it inherits.
WINDOWS = os.name == "nt"

# A folder just written may be locked for a moment on Windows (antivirus, search indexer).
_RETRY_DELAYS = (0.05, 0.2, 0.5)


def is_link(path) -> bool:
    """True for a symbolic link, a Windows junction or any other reparse point (never followed)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    isjunction = getattr(os.path, "isjunction", None)  # Python 3.12+
    return bool(isjunction and isjunction(path))


def plain_tree(root) -> bool:
    """True when ``root`` is a real folder holding only folders and regular files (no link anywhere)."""
    stack = [str(root)]
    while stack:
        cur = stack.pop()
        if is_link(cur):
            return False
        with os.scandir(cur) as it:
            for e in it:
                if is_link(e.path):
                    return False
                st = os.lstat(e.path)
                if stat.S_ISDIR(st.st_mode):
                    stack.append(e.path)
                elif not stat.S_ISREG(st.st_mode):
                    return False
    return True


def _retried(move, src, dst) -> None:
    for delay in _RETRY_DELAYS + (None,):
        try:
            move(src, dst)
            return
        except PermissionError:
            if delay is None:
                raise
            time.sleep(delay)


def rename(src, dst) -> None:
    _retried(os.rename, src, dst)


def replace(src, dst) -> None:
    """``os.replace`` onto a file that a reader may hold open for a moment (on Windows that fails while the
    file is open), tried again with the same delays as ``rename``."""
    _retried(os.replace, src, dst)


def _unlink(path: str) -> None:
    try:
        os.unlink(path)
    except PermissionError:  # a read-only file on Windows
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        os.unlink(path)


def remove_tree(path) -> None:
    """Delete a folder of ours without ever following a link: a link found inside (only a race can
    put one there) is removed as a link, and what it points to is not touched."""
    path = str(path)
    if is_link(path):
        try:
            os.unlink(path)
        except OSError:
            os.rmdir(path)  # a junction or a directory symlink on Windows: removes the link itself
        return
    with os.scandir(path) as it:
        entries = list(it)
    for e in entries:
        if is_link(e.path) or e.is_dir(follow_symlinks=False):
            remove_tree(e.path)  # a link is removed as itself above
        else:
            _unlink(e.path)
    os.rmdir(path)


@contextlib.contextmanager
def scratch_dir(prefix: str):
    """A new empty folder in the system's temporary folder, removed (never following a link) on exit.

    Unlike ``tempfile.mkdtemp`` it is not made with mode 0o700 on Windows, where that mode means an owner-only
    access list (Python 3.13+) that a sandboxed app cannot write into; the user's own temporary folder is
    private already. Elsewhere it is made with mode 0o700."""
    base = tempfile.gettempdir()
    for _attempt in range(100):
        path = os.path.join(base, prefix + secrets.token_hex(6))
        try:
            if WINDOWS:
                os.mkdir(path)
            else:
                os.mkdir(path, 0o700)
        except FileExistsError:
            continue
        break
    else:
        raise FileExistsError("no free name for a temporary folder in %s" % base)
    try:
        yield path
    finally:
        if is_link(path) or os.path.isdir(path):
            remove_tree(path)


def sibling(dest: Path, tag: str) -> Path:
    """A staging name next to ``dest``; short, so it fits wherever the quarantine path fitted."""
    return dest.with_name(".uas-%s-%s" % (tag, secrets.token_hex(4)))


def same_path(a, b) -> bool:
    """The two paths are spelled the same way (case-insensitively where the system is)."""
    return os.path.normcase(str(a)) == os.path.normcase(str(b))


def resolved(path) -> "Path | None":
    """``path`` with every link resolved (a missing tail is kept as written); None if impossible."""
    try:
        return Path(path).resolve()
    except (OSError, RuntimeError):  # RuntimeError: a link loop on Python 3.10-3.12
        return None
