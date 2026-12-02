"""The live scripts under tests/live/ are not run here (they need the network); only their pure helpers are."""
import contextlib
import importlib.util
import io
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
        err = io.StringIO()
        with contextlib.redirect_stderr(err):  # the script says why it records nothing
            self.assertFalse(record.robots_allow(FakeHttp(OSError("down")), "https://x.example/a"))
        self.assertIn("robots.txt of x.example not readable", err.getvalue())


class PopularScriptsTest(unittest.TestCase):
    """Pure helpers of popular20.py, refresh_popular_names.py and category_coverage.py (no network)."""

    def test_report_text_has_no_home_path(self):
        popular = load("popular20")
        text = popular.cell(r"C:\Users\Someone Name\x\a|b" + chr(10) + "c")
        self.assertNotIn("Someone", text)
        self.assertNotIn("\\", text)
        self.assertNotIn("|", text)
        self.assertNotIn("\n", text)

    def test_anonymise_covers_posix_home_folders(self):
        popular = load("popular20")
        for raw in ("/Users/alice/x/y", "see /home/bob/.cache/z", r"C:\Users\Carol\a"):
            out = popular.anonymise(raw)
            for name in ("alice", "bob", "Carol"):
                self.assertNotIn(name, out)

    def test_capabilities_text(self):
        popular = load("popular20")
        self.assertEqual(popular.caps_text({"network": [], "runs_programs": []}), "none")
        self.assertEqual(popular.caps_text({"network": ["a.com", "b.com"], "runs_programs": []}), "network: a.com, b.com")

    def test_noise_gate_drops_names_that_make_ordinary_names_look_like_typosquats(self):
        refresh = load("refresh_popular_names")
        sys.path.insert(0, str(Path(refresh.SKILL) / "scripts"))
        corpus = [("semgrep", "code-security"), ("someone", "pdf-extractor")]
        kept, dropped = refresh.noise_gate({}, {"codex-security": "openai", "claude-cookbook": "anthropics"}, {}, corpus)
        self.assertEqual(kept, {"claude-cookbook": "anthropics"})
        self.assertEqual([d[0] for d in dropped], ["codex-security"])

    def test_category_report_marks_few_and_zero(self):
        cov = load("category_coverage")
        rows = {"a.x": {"id": "a.x", "ok": True, "count": 0, "top3": [], "sources": [], "warnings": [], "missing": [],
                        "error": None}, "a.y": {"id": "a.y", "ok": True, "count": 2, "top3": ["n"], "sources": ["github"],
                                                "warnings": [], "missing": [], "error": None}}
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "r.md"
            cov.report(rows, [("a", "a.x", "X"), ("a", "a.y", "Y")], out)
            text = out.read_text(encoding="utf-8")
        self.assertIn("0 with 3 or more", text)
        self.assertIn("| a | a.x | 0 |", text)
        self.assertIn("\u043c\u0430\u043b\u043e", text)


if __name__ == "__main__":
    unittest.main()
