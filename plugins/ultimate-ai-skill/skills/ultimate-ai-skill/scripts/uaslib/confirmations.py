"""When each confirm code was given: ``uninstall <name>`` without ``--confirm``, and an install refused because a copy
of that name is installed (reinstalled with ``--replace --confirm``).

Self-test of 1.0.3: Codex ran ``uninstall`` and its ``--confirm`` in one script, with no question in the chat, and
the window of the app that approves a command showed only a long script. A code now works only some seconds after
the answer that gave it, the time a user needs to read the question and answer it; a script that runs both steps
takes less. A code used sooner is dropped, so the step that gives it must run again and its answer, with the
instruction to ask, reaches the agent once more. Every new answer starts the wait again.

Full run of 1.1.0 (5.3, 5.4): the code of a reinstall the user had declined («нет, не надо») still worked two steps
later, after a question window the agent opened itself. A code now answers one question only: it is gone after
``KEEP`` seconds, and as soon as a new check or search starts (``forget``): the user has moved on.

The records sit next to the install ledger, read and written under its lock: an agent may list several skills at
once, in parallel. Only the time and the code are kept; a record older than ``KEEP`` seconds is dropped."""
import json
import os
import secrets
import time

from . import safefs
from .ledger import InstallError, Ledger, no_write_access
from .safefs import is_link

WAIT = 3.0  # seconds; both steps in one script take less than two. 1.4.2: five were more than a quick "yes" in a window
KEEP = 600  # ten minutes: the time to read a question and answer it, not to come back to it another day
FILE = "confirmations.json"
_MAX_BYTES = 1024 * 1024

OK, UNKNOWN, TOO_SOON = "ok", "unknown", "too_soon"


def _path(ledger: Ledger):
    return ledger.path.with_name(FILE)


def _read(ledger: Ledger) -> dict:
    path = _path(ledger)
    if is_link(path):
        raise InstallError("unsafe_path", "%s is a link; it is not read or written" % path)
    try:
        with open(path, "rb") as fh:
            raw = fh.read(_MAX_BYTES + 1)
        data = json.loads(raw.decode("utf-8")) if len(raw) <= _MAX_BYTES else {}
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return {}  # unreadable: no code was given, so every one is refused until it is given again
    now = time.time()
    return {k: v for k, v in data.items()
            if isinstance(k, str) and isinstance(v, dict) and isinstance(v.get("code"), str)
            and type(v.get("at")) in (int, float) and now - v["at"] < KEEP} if isinstance(data, dict) else {}


def _write(ledger: Ledger, data: dict) -> None:
    path = _path(ledger)
    if is_link(path):
        raise InstallError("unsafe_path", "%s is a link; it is not read or written" % path)
    tmp = path.with_name(".%s.%s.tmp" % (path.name, secrets.token_hex(4)))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "xb") as fh:
            fh.write(json.dumps(data, ensure_ascii=True, sort_keys=True).encode("ascii") + b"\n")
        safefs.replace(tmp, path)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if isinstance(e, PermissionError):
            raise no_write_access(path.parent, path) from None
        raise InstallError("confirm_failed", "The confirm code could not be recorded in %s: %s" % (path, e)) from None


def issue(ledger: Ledger, key: str, code: str, name: str) -> None:
    """``code`` was given now for ``key`` (``uninstall:<name>``, ``replace:<quarantine id>``), about the installed
    ``name``."""
    with ledger.locked():
        data = _read(ledger)
        data[key] = {"code": code, "at": time.time(), "name": name}
        _write(ledger, data)


def check(ledger: Ledger, key: str, code: str) -> tuple:
    """(``OK``, the installed name it was given about); (``UNKNOWN``, None) when ``code`` was not given for ``key``
    (or was dropped); (``TOO_SOON``, None) when it was given less than ``WAIT`` seconds ago (or at a time still to
    come): then it is dropped."""
    with ledger.locked():
        data = _read(ledger)
        record = data.get(key)
        if record is None or record["code"] != code.strip().lower() or not isinstance(record.get("name"), str):
            return UNKNOWN, None
        if time.time() - record["at"] >= WAIT:  # a time still to come is too soon as well
            return OK, record["name"]
        del data[key]
        _write(ledger, data)
        return TOO_SOON, None


def forget(ledger: Ledger) -> None:
    """A new check or search started: every code given before works no more."""
    if not _path(ledger).exists():
        return
    with ledger.locked():
        if _read(ledger):
            _write(ledger, {})


def drop(ledger: Ledger, key: str) -> None:
    """After the change it allowed: the code is used."""
    with ledger.locked():
        data = _read(ledger)
        if data.pop(key, None) is not None:
            _write(ledger, data)
