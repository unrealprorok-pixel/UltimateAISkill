"""No internet in the tests: only names of this computer are looked up. ``tests/__init__.py`` closes it for the tests, and
a command that a test starts goes through this file: python tests/offline.py <program> <arguments>."""
import runpy
import socket
import sys
from pathlib import Path

HERE = (None, "", "localhost", "127.0.0.1", "::1")
_look_up = socket.getaddrinfo


def _only_here(host, *args, **kwargs):
    if (host.decode("ascii", "replace") if isinstance(host, bytes) else host) in HERE:
        return _look_up(host, *args, **kwargs)
    raise socket.gaierror(socket.EAI_NONAME, "no internet in the tests: %r" % (host,))


def close():
    socket.getaddrinfo = _only_here


if __name__ == "__main__":
    close()
    del sys.argv[0]
    sys.path[0] = str(Path(sys.argv[0]).resolve().parent)
    runpy.run_path(sys.argv[0], run_name="__main__")
