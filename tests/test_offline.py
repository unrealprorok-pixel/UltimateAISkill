"""1.4.0: no test reaches the internet, and a command ends although a registry has not answered. The check of a plugin asks
about the packages of its servers, so ``fetch`` of a folder began to ask the real registries in the tests; one run on
GitHub never came to an end."""
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests.helpers import UAS, make_tree, run_cli, time_limit

STUCK = """
import atexit, importlib.util, sys, threading
spec = importlib.util.spec_from_file_location("uas_cli", sys.argv[1])
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
atexit.register(lambda: print("the slow way out"))
if sys.argv[2] == "waits":
    threading.Thread(target=threading.Event().wait, daemon=True).start()
def command(argv=None):
    print("x" * 200000)
    if sys.argv[3] == "fails":
        sys.exit(1)
    return 0
cli.main = command
cli.run()
"""


class NoInternet(unittest.TestCase):
    def test_a_test_cannot_ask_a_real_host(self):
        with self.assertRaises(OSError):
            socket.getaddrinfo("registry.npmjs.org", 443)

    def test_nor_can_a_command_that_it_starts(self):
        with tempfile.TemporaryDirectory() as td:
            src = make_tree(Path(td) / "p", {
                ".claude-plugin/plugin.json": '{"name": "p"}',
                ".mcp.json": json.dumps({"mcpServers": {"a": {"command": "npx", "args": ["-y", "chalk@5.6.2"]}}})})
            code, out = run_cli("fetch", str(src), env={"UAS_HOME": str(Path(td) / "home")})
        self.assertEqual(code, 0, out)
        self.assertEqual(out["compared"], ["npm:chalk"])  # the registry would have given its version


class TheWayOut(unittest.TestCase):
    def leave(self, *how):
        t = time.monotonic()
        p = subprocess.run([sys.executable, "-B", "-c", STUCK, str(UAS), *how], capture_output=True, timeout=time_limit(60))
        self.assertLess(time.monotonic() - t, time_limit(30))
        self.assertEqual(p.stderr, b"")
        self.assertTrue(p.stdout.startswith(b"x" * 200000))
        return p.returncode, b"the slow way out" in p.stdout

    def test_a_request_that_never_returns_holds_nobody(self):
        self.assertEqual(self.leave("waits", "ends"), (0, False))
        self.assertEqual(self.leave("waits", "fails"), (1, False))

    def test_without_one_the_program_ends_as_usual(self):
        self.assertEqual(self.leave("quiet", "ends"), (0, True))
        self.assertEqual(self.leave("quiet", "fails"), (1, True))


if __name__ == "__main__":
    unittest.main()
