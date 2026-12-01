"""JSON output helpers: always UTF-8, regardless of the console encoding."""
import json
import sys
from typing import NoReturn

from .models import to_jsonable


def _write(payload: dict) -> None:
    data = json.dumps(to_jsonable(payload), ensure_ascii=False, indent=2)
    sys.stdout.flush()
    sys.stdout.buffer.write((data + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def emit(payload: dict) -> None:
    out = {"ok": True}
    out.update(payload)
    _write(out)


def fail(code: str, message: str, exit_code: int = 1, **extra) -> NoReturn:
    """Print the error (``extra`` fields go next to code and message) and exit with ``exit_code``."""
    error = {"code": code, "message": message}
    error.update(extra)
    _write({"ok": False, "error": error})
    raise SystemExit(exit_code)
