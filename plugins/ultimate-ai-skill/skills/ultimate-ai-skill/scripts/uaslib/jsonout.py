"""JSON output helpers: always UTF-8, regardless of the console encoding."""
import json
import sys
from contextlib import contextmanager
from typing import NoReturn

from .models import to_jsonable


def _one(value) -> str:
    return json.dumps(value, ensure_ascii=False)


def dumps(payload: dict) -> str:
    """JSON with one line for each field and, in a list of objects, for each object: short to read, and a part of
    it (one candidate, one finding) is still one line."""
    rows = []
    for key, value in to_jsonable(payload).items():
        if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
            text = "[\n  %s]" % ",\n  ".join(_one(v) for v in value)
        else:
            text = _one(value)
        rows.append("%s: %s" % (_one(key), text))
    return "{%s}" % ",\n ".join(rows)


# Claude Code puts an answer of more than 30,000 bytes into a file and shows only its start. Full run of 1.4.1: bytes,
# not characters, and a Russian letter is two of them.
MAX_BYTES = 29500


def size(payload: dict) -> int:
    """The bytes this answer takes when it is printed."""
    return len(dumps(payload).encode("utf-8"))


def _write(payload: dict) -> None:
    from .http import signed_in_hints  # GitHub's limit reached by a signed-in user: no "sign in" in the answer
    data = dumps(signed_in_hints(to_jsonable(payload)))
    sys.stdout.flush()
    sys.stdout.buffer.write((data + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def emit(payload: dict) -> None:
    out = {"ok": True}
    out.update(payload)
    _write(out)


# The last field after an install, a removal, a clean-up and of the list of installs. They follow a short "yes" or
# "show me", the whole text before it is English, and Claude Code then told the user the result in English too.
REPLY_IN = ("The language of the user's own messages in this chat, even if the last one is one word like yes: not the "
            "language of this answer or of the instructions.")


def emit_reply(payload: dict) -> None:
    emit({**payload, "reply_in": REPLY_IN})


class Failed(Exception):
    """What ``fail`` raises inside ``collecting``; ``error`` is what it would have printed."""

    def __init__(self, error: dict):
        super().__init__(error["code"])
        self.error = error


_collecting = False


@contextmanager
def collecting():
    """Inside, ``fail`` raises ``Failed`` instead of printing and leaving: one of several targets failed, the
    others go on."""
    global _collecting
    before, _collecting = _collecting, True
    try:
        yield
    finally:
        _collecting = before


def fail(code: str, message: str, exit_code: int = 1, **extra) -> NoReturn:
    """Print the error (``extra`` fields go next to code and message) and exit with ``exit_code``."""
    error = {"code": code, "message": message}
    error.update(extra)
    if _collecting:
        raise Failed(error)
    _write({"ok": False, "error": error})
    raise SystemExit(exit_code)
