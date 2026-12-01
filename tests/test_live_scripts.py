"""The live scripts under tests/live/ are not run here (they need the network); only their pure helpers are."""
import importlib.util
import sys
import unittest
from pathlib import Path

LIVE = Path(__file__).resolve().parent / "live"


def load(name):
    spec = importlib.util.spec_from_file_location("live_" + name, LIVE / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    old = sys.dont_write_bytecode
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    return mod


class FakeHttp:
    user_agent = "UltimateAISkill/0.1.0 (+https://example.invalid/x)"

    def __init__(self, robots):
        self.robots = robots

    def get_text(self, url, max_bytes=0):
        if isinstance(self.robots, Exception):
            raise self.robots
        return self.robots


class RecordRobotsTest(unittest.TestCase):
    def test_uses_our_rfc9309_matcher(self):
        # a leading "Allow: /" must not beat the longer Disallow (stdlib robotparser before 3.14 gets this wrong)
        http = FakeHttp("User-agent: *\nAllow: /\nDisallow: /api/\n")
        record = load("record")
        self.assertFalse(record.robots_allow(http, "https://x.example/api/v1/search?q=a"))
        self.assertTrue(record.robots_allow(http, "https://x.example/skills/a"))

    def test_bom_does_not_drop_the_first_group(self):
        record = load("record")
        http = FakeHttp(chr(0xFEFF) + "User-agent: *\nDisallow: /api/\n")
        self.assertFalse(record.robots_allow(http, "https://x.example/api/v1/search"))

    def test_named_group_wins_and_unreadable_is_refused(self):
        record = load("record")
        http = FakeHttp("User-agent: UltimateAISkill\nDisallow: /\n\nUser-agent: *\nAllow: /\n")
        self.assertFalse(record.robots_allow(http, "https://x.example/a"))
        self.assertFalse(record.robots_allow(FakeHttp(OSError("down")), "https://x.example/a"))


if __name__ == "__main__":
    unittest.main()
