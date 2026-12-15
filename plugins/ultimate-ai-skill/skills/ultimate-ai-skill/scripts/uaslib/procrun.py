"""Starting ``claude`` and ``codex`` for plugin installs (ruling R26.1).

- Never through a shell.
- Never a program from the current folder: the program is looked up only in the absolute folders of
  PATH (with PATHEXT on Windows), and started by that absolute path. ``shutil.which`` is not used: on
  Windows it searches the current folder first (always before Python 3.12, and whenever
  NoDefaultCurrentDirectoryInExePath is unset), so a ``claude.cmd`` planted in a project would run.
- A Windows .cmd/.bat launcher runs through cmd.exe, which reads its arguments again: it is started
  only when its path and every argument hold nothing cmd.exe could misread.
- Never longer than the timeout, with everything the program started: the output goes to temporary
  files, not pipes, so a child that inherited them can never make us wait; on a timeout the whole
  process tree is stopped. On Windows the program is created suspended, put in a Job Object
  (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) and only then resumed, so no child escapes the job; the job
  is terminated on a timeout and closed when the command ends, which also stops anything the command
  left running. If a job cannot be used, ``taskkill /T /F`` from the system folder stops the tree.
  On POSIX the program leads a new session and its whole process group is killed.
"""
import os
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

from .paths import uas_home

OUTPUT_MAX = 1024 * 1024  # of stdout (its start) and stderr (its end) kept for the caller

# cmd.exe runs a .cmd/.bat launcher (an npm shim, say) and reads its arguments again: & | < > ^ ( )
# split or redirect the command, % and ! expand variables even inside quotes, and a " ends the
# quoting Python adds. Such a launcher is started only when every argument, and its own path, holds
# nothing but letters, digits and these characters (ruling R26.1).
_BATCH_SAFE_PUNCT = frozenset(" -_.:/\\@+~")


def is_batch(exe) -> bool:
    # Windows drops a trailing space or dot from a file name: "tool.cmd ." still runs tool.cmd
    return str(exe).rstrip(" .").lower().endswith((".cmd", ".bat"))


def batch_safe(argv) -> bool:
    return all(isinstance(a, str) and a and all(ch.isalnum() or ch in _BATCH_SAFE_PUNCT for ch in a)
               for a in argv)


# ---- finding the program --------------------------------------------------------------------------
def _runnable(p: Path) -> bool:
    try:
        return p.is_file() and (os.name == "nt" or os.access(p, os.X_OK))
    except OSError:
        return False


def _path_folders() -> list:
    """The absolute folders of PATH; an empty, relative or drive-relative entry (".", "bin", "\\x")
    would be the current folder or depend on it, so it is skipped."""
    out = []
    for d in os.environ.get("PATH", os.defpath).split(os.pathsep):
        d = d.strip().strip('"') if os.name == "nt" else d
        if d and Path(d).is_absolute():
            out.append(Path(d))
    return out


def _gh_folders() -> list:
    """Where the GitHub CLI is installed on Windows (its own installer; winget without administrator rights) and
    by Homebrew: a running app keeps the PATH it started with and does not see a program installed since. Last, our
    own folder, where ``sign-in`` puts it (``github_login``)."""
    ours = [uas_home() / "tools" / "gh"] if uas_home().is_absolute() else []
    if os.name != "nt":
        return ([Path("/opt/homebrew/bin"), Path("/usr/local/bin")] if sys.platform == "darwin" else []) + ours
    own = [(v, ("GitHub CLI",)) for v in ("ProgramFiles", "ProgramW6432")]
    own += [("LOCALAPPDATA", ("Microsoft", "WinGet", "Links")),
            ("LOCALAPPDATA", ("Microsoft", "WinGet", "Packages",
                              "GitHub.cli_Microsoft.Winget.Source_8wekyb3d8bbwe", "bin"))]
    out = []
    for var, parts in own:
        base = Path(os.environ.get(var, "").strip())
        folder = base.joinpath(*parts)
        if base.is_absolute() and folder not in out:
            out.append(folder)
    return out + ours


def find_program(name, batch: bool = True) -> "str | None":
    """The absolute path of program ``name``: an absolute path as given, or the first match in an
    absolute PATH folder (with PATHEXT on Windows). Never the current folder, never a relative path,
    never a name that Windows would read as another file: a trailing space or dot is dropped there
    ("tool.cmd " runs tool.cmd), and a ':' after the drive names a data stream. ``batch=False``: a
    launcher (.cmd, .bat) is passed over and the search goes on."""
    if not isinstance(name, str) or not name or "\0" in name:
        return None
    given = Path(name)
    if given.name != given.name.rstrip(" .") or (os.name == "nt" and ":" in given.name):
        return None
    if given.is_absolute():
        return str(given) if _runnable(given) else None
    if given.name != name or name in (".", ".."):  # "bin/claude", ".\\claude": relative paths are not run
        return None
    if os.name == "nt":
        exts = [e.strip().lower() for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if e.strip()]
        names = [name] if name.lower().endswith(tuple(exts)) else [name + e for e in exts]
        names = [n for n in names if n == n.rstrip(" .") and ":" not in n]  # a PATHEXT of ".CMD." or "."
        names = names if batch else [n for n in names if not is_batch(n)]
    else:
        names = [name]
    for folder in _path_folders():
        for n in names:
            if _runnable(folder / n):
                return str(folder / n)
    if name == "claude" and sys.platform == "darwin":  # after PATH: the desktop app's own copy
        return app_bundled_claude(Path.home())
    if name == "agy":  # after PATH: Antigravity's own folder, which it does not put on PATH on Windows
        own = Path.home() / ".gemini" / "bin" / ("agy.exe" if os.name == "nt" else "agy")
        return str(own) if _runnable(own) else None
    if name == "gh":
        for folder in _gh_folders():
            own = folder / ("gh.exe" if os.name == "nt" else "gh")
            if _runnable(own):
                return str(own)
    return None


_VERSION = re.compile(r"\d+(?:\.\d+)*")
_APP_CLI = ("claude.app", "Contents", "MacOS", "claude")


def app_bundled_claude(home) -> "str | None":
    """Claude Code inside the Claude desktop app on macOS (the 3-PC test: not on PATH, so every install
    ended in commands for the user): the newest ``claude-code/<version>/<build>/claude.app/Contents/MacOS/
    claude`` under ``~/Library/Application Support/Claude``, else a ``claude-code-fixed/<build>/`` one. Only
    folder names are read; nothing is started here."""
    base = Path(home) / "Library" / "Application Support" / "Claude"
    found = []
    try:
        versions = [d for d in (base / "claude-code").iterdir() if d.is_dir() and _VERSION.fullmatch(d.name)]
    except OSError:
        versions = []
    for d in sorted(versions, key=lambda d: tuple(int(x) for x in d.name.split(".")), reverse=True):
        found += _builds(d)
        if found:
            return found[0]
    found = _builds(base / "claude-code-fixed")
    return found[0] if found else None


def _builds(folder: Path) -> list:
    try:
        builds = sorted(d for d in folder.iterdir() if d.is_dir())
    except OSError:
        return []
    return [str(d.joinpath(*_APP_CLI)) for d in builds if _runnable(d.joinpath(*_APP_CLI))]


# ---- Windows: a job object for the whole process tree ---------------------------------------------
_CREATE_SUSPENDED = 0x00000004
_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_EXTENDED_LIMITS = 9  # JobObjectExtendedLimitInformation
_INVALID_HANDLE = -1


class _WinJob:
    """A Windows Job Object (kernel32 through ctypes, standard library only): every process in it is
    killed when it is terminated or closed."""

    def __init__(self, k32, ctypes, handle):
        self.k32, self.ctypes, self.handle = k32, ctypes, handle

    @classmethod
    def create(cls) -> "_WinJob | None":
        """A new job, or None when job objects cannot be used here."""
        if os.name != "nt":
            return None
        try:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            H, D, B = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL
            for fn, args, res in (("CreateJobObjectW", [ctypes.c_void_p, wintypes.LPCWSTR], H),
                                  ("SetInformationJobObject", [H, ctypes.c_int, ctypes.c_void_p, D], B),
                                  ("AssignProcessToJobObject", [H, H], B),
                                  ("TerminateJobObject", [H, ctypes.c_uint], B),
                                  ("OpenProcess", [D, B, D], H),
                                  ("OpenThread", [D, B, D], H),
                                  ("ResumeThread", [H], D),
                                  ("CreateToolhelp32Snapshot", [D, D], H),
                                  ("Thread32First", [H, ctypes.c_void_p], B),
                                  ("Thread32Next", [H, ctypes.c_void_p], B),
                                  ("CloseHandle", [H], B)):
                f = getattr(k32, fn)
                f.argtypes, f.restype = args, res

            class Basic(ctypes.Structure):
                _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                            ("LimitFlags", D), ("MinimumWorkingSetSize", ctypes.c_size_t),
                            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", D),
                            ("Affinity", ctypes.c_size_t), ("PriorityClass", D), ("SchedulingClass", D)]

            class Extended(ctypes.Structure):
                _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", ctypes.c_uint64 * 6),
                            ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                            ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

            handle = k32.CreateJobObjectW(None, None)
            if not handle:
                return None
            info = Extended()
            info.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
            if not k32.SetInformationJobObject(handle, _JOB_EXTENDED_LIMITS, ctypes.byref(info), ctypes.sizeof(info)):
                k32.CloseHandle(handle)
                return None
            return cls(k32, ctypes, handle)
        except (ImportError, OSError, AttributeError, ValueError):
            return None

    def adopt(self, pid: int) -> bool:
        proc = self.k32.OpenProcess(0x0101, False, pid)  # PROCESS_SET_QUOTA | PROCESS_TERMINATE
        if not proc:
            return False
        try:
            return bool(self.k32.AssignProcessToJobObject(self.handle, proc))
        finally:
            self.k32.CloseHandle(proc)

    def resume(self, pid: int) -> bool:
        """Resume the threads of a process created suspended (Toolhelp snapshot, documented API)."""
        ctypes = self.ctypes
        D = ctypes.c_uint32

        class ThreadEntry(ctypes.Structure):
            _fields_ = [("dwSize", D), ("cntUsage", D), ("th32ThreadID", D), ("th32OwnerProcessID", D),
                        ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long), ("dwFlags", D)]

        snap = self.k32.CreateToolhelp32Snapshot(0x00000004, 0)  # TH32CS_SNAPTHREAD
        if not snap or snap == ctypes.c_void_p(_INVALID_HANDLE).value:
            return False
        resumed = 0
        try:
            entry = ThreadEntry()
            entry.dwSize = ctypes.sizeof(entry)
            more = self.k32.Thread32First(snap, ctypes.byref(entry))
            while more:
                if entry.th32OwnerProcessID == pid:
                    thread = self.k32.OpenThread(0x0002, False, entry.th32ThreadID)  # THREAD_SUSPEND_RESUME
                    if thread:
                        if self.k32.ResumeThread(thread) != 0xFFFFFFFF:
                            resumed += 1
                        self.k32.CloseHandle(thread)
                more = self.k32.Thread32Next(snap, ctypes.byref(entry))
        finally:
            self.k32.CloseHandle(snap)
        return resumed > 0

    def terminate(self) -> None:
        self.k32.TerminateJobObject(self.handle, 1)

    def close(self) -> None:
        self.k32.CloseHandle(self.handle)  # KILL_ON_JOB_CLOSE: whatever is still in it is stopped


def _system_folder() -> str:
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.WinDLL("kernel32").GetSystemDirectoryW(buf, 260):
            return buf.value
    except (ImportError, OSError, AttributeError):
        pass
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def _taskkill_tree(pid: int) -> None:
    try:
        subprocess.run([os.path.join(_system_folder(), "taskkill.exe"), "/T", "/F", "/PID", str(pid)],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       shell=False, check=False, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


# ---- running ---------------------------------------------------------------------------------------
def _wait(proc, timeout, stop) -> "int | None":
    """The exit code, or None once ``stop()`` has stopped the tree after the timeout."""
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        stop()
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()
        return None


def _run_tree(argv: list, out, err, cwd, timeout) -> "int | None":
    kw = {"stdin": subprocess.DEVNULL, "stdout": out, "stderr": err, "shell": False,
          "cwd": None if cwd is None else str(cwd)}
    if os.name != "nt":
        proc = subprocess.Popen(argv, start_new_session=True, **kw)

        def stop():
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass

        return _wait(proc, timeout, stop)
    job = _WinJob.create()
    if job is None:
        proc = subprocess.Popen(argv, **kw)
        return _wait(proc, timeout, lambda: _taskkill_tree(proc.pid))
    try:
        proc = subprocess.Popen(argv, creationflags=_CREATE_SUSPENDED, **kw)
        in_job = job.adopt(proc.pid)  # before it runs: nothing it starts can escape the job
        if not job.resume(proc.pid):
            proc.kill()
            proc.wait()
            raise OSError("the program could not be resumed after it was created")
        # outside the job (Windows before 8, inside a job without nesting): taskkill /T stops the tree
        return _wait(proc, timeout, job.terminate if in_job else (lambda: _taskkill_tree(proc.pid)))
    finally:
        job.close()


def _read(f, tail: bool) -> str:
    f.seek(0, os.SEEK_END)
    size = f.tell()
    f.seek(max(0, size - OUTPUT_MAX) if tail else 0)
    return f.read(OUTPUT_MAX).decode("utf-8", errors="replace").replace("\r\n", "\n")


class Runner:
    """Starts ``claude``, ``codex`` and ``agy`` for plugin installs: never through a shell, never from the
    current folder, never waiting for input, never longer than ``timeout`` seconds with everything
    it started (a timeout is a failure: the caller then gives the user the commands to run)."""

    timeout = 120

    def which(self, exe: str) -> "str | None":
        return find_program(exe)

    def run(self, argv: list, cwd=None) -> tuple:
        argv = [str(a) for a in argv]
        exe = find_program(argv[0])
        if exe is None:
            return 127, "", "program not found in the folders of PATH: %s" % argv[0]
        if is_batch(exe) and not batch_safe([exe] + argv[1:]):
            return 126, "", ("not started: %s is a batch launcher, and cmd.exe could misread these "
                             "arguments" % exe)
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            try:
                code = _run_tree([exe] + argv[1:], out, err, cwd, self.timeout)
            except FileNotFoundError as e:
                return 127, "", "program not found: %s" % e
            except OSError as e:
                return 126, "", "could not start the program: %s" % e
            stdout, stderr = _read(out, tail=False), _read(err, tail=True)
        if code is None:
            return 124, stdout, ("no answer within %d s: the program and everything it started were "
                                 "stopped%s" % (self.timeout, "\n" + stderr if stderr else ""))
        return code, stdout, stderr
