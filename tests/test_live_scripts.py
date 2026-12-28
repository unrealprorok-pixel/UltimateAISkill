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

    def test_a_brand_part_counts_only_for_its_own_owner(self):
        # issue #18: "superpowers" in a name of 101-skills (a repository of copies) is not obra's product
        refresh = load("refresh_popular_names")
        for name, owner, ok in (("superpowers-helper", "obra", True), ("superpowers-helper", "101-skills", False),
                                ("hyperframes-cli", "heygen-com", True), ("hyperframes-cli", "HeyGen-Com", True),
                                ("hyperframes-cli", "someone", False), ("remotion-best-practices", "remotion-dev", True),
                                ("pdf-viewer", "anthropics", False), ("ai-image-generation", "101-skills", False)):
            with self.subTest(name=name, owner=owner):
                self.assertIs(refresh.distinctive(name, owner)[0], ok)
        self.assertIn("another owner", refresh.distinctive("superpowers-helper", "101-skills")[1])
        for part, owners in refresh.BRAND_PARTS.items():
            with self.subTest(part=part):
                self.assertTrue(owners and all(o == o.lower() for o in owners))

    def corpus(self, refresh, *, sitemap=None, fail=(), files_failed=False):
        """``corpus_names`` over fake sources: the skills.sh sitemap and one marketplace."""
        saved = list(sys.path)
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), saved))  # put back as it was
        sys.path.insert(0, str(Path(refresh.SKILL) / "scripts"))
        from unittest import mock
        from uaslib.search import providers_mkt as mk, providers_skills_sh as sh, registry

        class Entry:
            def __init__(self, owner, skill):
                self.owner, self.skill = owner, skill

        def sh_load(prov):
            if "sh" in fail:
                raise OSError("unreachable")
            prov._files_failed = files_failed
            return [Entry("o", n) for n in (sitemap or ["a-b", "c-d"])]

        def mkt_load(prov):
            if "mkt" in fail:
                raise ValueError("bad json")
            return {"plugins": [{"name": "e-f"}]}

        specs = [registry.SourceSpec(sh.SOURCE_ID, "main", sh.SITEMAP_URL, True, True),
                 registry.SourceSpec("mkt_x", "marketplace", "https://github.com/acme/mkt", True, True),
                 registry.SourceSpec("off", "main", "https://example.invalid/", True, False)]
        prov = mock.Mock(repo="acme/mkt")
        registry._load_builtin()  # a source registered under patch.dict would be gone after it, for every later test
        with mock.patch.object(registry, "load_sources", return_value=specs), \
                mock.patch.dict(registry.PROVIDER_CLASSES, {"mkt_x": mk.MarketplaceProvider}), \
                mock.patch.object(sh.SkillsShSitemap, "_load", sh_load), \
                mock.patch.object(mk, "MarketplaceProvider", return_value=prov) as cls, \
                mock.patch.object(mk, "_plugins", side_effect=lambda data: data["plugins"]):
            registry.PROVIDER_CLASSES["mkt_x"] = cls
            prov._load = lambda: mkt_load(prov)
            return refresh.corpus_names(None, None)

    def test_a_partial_corpus_is_reported_and_refuses_the_write(self):
        # issue #18: the noise gate must see every name a user could meet before the file is rewritten
        refresh = load("refresh_popular_names")
        corpus, _notes, missing = self.corpus(refresh)
        self.assertEqual(sorted(corpus), [("acme", "e-f"), ("o", "a-b"), ("o", "c-d")])
        self.assertEqual(missing, [])
        self.assertIsNone(refresh.write_refusal(corpus, missing))
        for kw, gone in (({"fail": ("sh",)}, ["skills_sh_sitemap"]), ({"fail": ("mkt",)}, ["mkt_x"]),
                         ({"files_failed": True}, ["skills_sh_sitemap"])):
            with self.subTest(**kw):
                corpus, _notes, missing = self.corpus(refresh, **kw)
                self.assertEqual(missing, gone)
                self.assertIn("partial", refresh.write_refusal(corpus, missing))
        self.assertIn("no corpus", refresh.write_refusal([], []))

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
        self.assertIn("| a | a.y | 2 |", text)
        self.assertIn("| few |", text)  # English: the report is published (test_self_scan)


if __name__ == "__main__":
    unittest.main()
