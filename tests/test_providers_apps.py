"""Catalogs of one app or one maker: Google's skills, Gemini CLI extensions, DeepSeek Harness, Kilo Code; and which
sources a search asks for which app. The samples follow the files as they were on 2026-12-11."""
import sys
import unittest
from unittest import mock

from tests.helpers import SCRIPTS, FakeHttp, load_cli, run_cli_inproc

sys.path.insert(0, str(SCRIPTS))
from uaslib import apps, verdict  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.http import HttpError  # noqa: E402
from uaslib.official import load_official  # noqa: E402
from uaslib.popularity import of_candidate as popularity_of  # noqa: E402
from uaslib.search import run_search  # noqa: E402
from uaslib.search.providers_apps import (DSH_PLUGINS_URL, DSH_SKILLS_URL, EXTENSIONS_URL, GOOGLE_INDEX_URL,  # noqa: E402
                                          KILO_URL, parse_kilo_yaml)
from uaslib.search.providers_main import topics_for  # noqa: E402
from uaslib.search.providers_mkt import curated_repos, marketplace_url, parse_marketplace  # noqa: E402
from uaslib.search.registry import build_providers, load_sources  # noqa: E402

SPECS = {s.id: s for s in load_sources()}
GOOGLE, EXT = "mkt_google_skills", "gemini_extensions"
DSH_S, DSH_P, KILO = "dsh_skills", "dsh_plugins", "mkt_kilo"


def ask(sid, routes, query="excel", limit=10):
    http = FakeHttp(routes)
    specs = [SPECS[sid]]
    provider = build_providers(specs, http, None, tiers={SPECS[sid].tier}, for_apps=SPECS[sid].apps or None)[0]
    return provider.search(query, limit)


class GoogleTest(unittest.TestCase):
    INDEX = {"generator": "x", "skills": [
        {"name": "sheets-excel", "description": "Excel files.",
         "entrypoint": "https://raw.githubusercontent.com/google/skills/main/skills/docs/sheets-excel/SKILL.md"},
        {"name": "excel-elsewhere", "description": "d", "entrypoint": "https://evil.example/google/skills/main/x/SKILL.md"},
        {"name": "excel-other-repo", "description": "d",
         "entrypoint": "https://raw.githubusercontent.com/evil/skills/main/skills/x/SKILL.md"},
        {"name": "excel-up", "description": "d",
         "entrypoint": "https://raw.githubusercontent.com/google/skills/main/../x/SKILL.md"},
        {"name": 5}, "junk", {"name": "alloydb", "description": "d", "entrypoint": 5}]}
    MARKET = {"name": "google", "plugins": [
        {"name": "excel-db", "source": {"source": "url", "url": "https://github.com/GoogleCloudPlatform/excel-db.git",
                                        "ref": "0.2.0"}, "description": "d", "category": "Databases"},
        {"name": "excel-cloud", "source": "./plugins/cloud/excel-cloud", "description": "d"}]}

    def routes(self, **over):
        return {GOOGLE_INDEX_URL: self.INDEX, marketplace_url("google/skills", True): self.MARKET, **over}

    def test_skills_and_plugins(self):
        got = {c.name: c for c in ask(GOOGLE, self.routes())}
        self.assertEqual(set(got), {"sheets-excel", "excel-db", "excel-cloud"})
        skill = got["sheets-excel"]
        self.assertEqual((skill.kind, skill.repo, skill.subpath), ("skill", "google/skills", "skills/docs/sheets-excel"))
        self.assertEqual((got["excel-db"].repo, got["excel-db"].kind), ("GoogleCloudPlatform/excel-db", "plugin"))
        self.assertEqual(got["excel-cloud"].subpath, "plugins/cloud/excel-cloud")
        # Google's plugins carry a manifest for each of the three apps that take plugins
        self.assertEqual(apps.fits("plugin", got["excel-db"].formats), ["claude", "codex", "antigravity"])

    def test_one_of_the_two_files_is_enough(self):
        gone = HttpError("HTTP 404", 404)
        self.assertEqual([c.name for c in ask(GOOGLE, self.routes(**{marketplace_url("google/skills", True): gone}))],
                         ["sheets-excel"])
        self.assertEqual(len(ask(GOOGLE, self.routes(**{GOOGLE_INDEX_URL: gone}))), 2)
        with self.assertRaises(HttpError):
            ask(GOOGLE, {GOOGLE_INDEX_URL: gone, marketplace_url("google/skills", True): gone})
        with self.assertRaises(HttpError):
            ask(GOOGLE, {GOOGLE_INDEX_URL: {"x": 1}, marketplace_url("google/skills", True): []})

    def test_its_own_repository_is_official_and_what_it_only_lists_is_not(self):  # owner decision 2026-12-11
        self.assertFalse(verdict.is_aggregator("google", "skills"))
        self.assertFalse(any(c.official for c in ask(GOOGLE, self.routes())))  # the source itself never says so
        http = FakeHttp(self.routes())
        provider = build_providers([SPECS[GOOGLE]], http, None, tiers={"marketplace"})[0]
        res = run_search(["excel"], [provider], limit=10, official_list=load_official())
        self.assertEqual({c.name: c.official for c in res.candidates + res.unproven},
                         {"sheets-excel": True, "excel-cloud": True, "excel-db": False})


class ExtensionsTest(unittest.TestCase):
    ITEM = {"id": "@o/excel", "rank": 1, "url": "https://github.com/o/excel-ext", "fullName": "o/excel-ext",
            "repoDescription": "r", "stars": 41, "lastUpdated": "2026-12-01T00:33:23Z", "extensionName": "excel",
            "extensionDescription": "Excel for Gemini", "hasMCP": True, "hasSkills": False}

    def test_an_extension_is_a_plugin_for_antigravity(self):
        got = ask(EXT, {EXTENSIONS_URL: [self.ITEM, dict(self.ITEM, fullName="o/../x"), dict(self.ITEM, fullName=7),
                                         dict(self.ITEM, fullName="o/b", extensionName="maps", repoDescription="",
                                              extensionDescription="d"), 5]})
        self.assertEqual(len(got), 1)
        c = got[0]
        self.assertEqual((c.name, c.kind, c.repo, c.stars, c.formats), ("excel", "plugin", "o/excel-ext", 41, ["antigravity"]))
        self.assertEqual(c.updated_at, "2026-12-01T00:33:23Z")
        self.assertEqual(c.description, "Excel for Gemini")

    def test_the_most_starred_first_among_equals(self):
        got = ask(EXT, {EXTENSIONS_URL: [dict(self.ITEM, fullName="o/a", stars=1), dict(self.ITEM, fullName="o/b", stars=9)]})
        self.assertEqual([c.repo for c in got], ["o/b", "o/a"])

    def test_another_shape_is_a_missing_source(self):
        for body in ({"x": 1}, "<html>", []):
            with self.assertRaises(HttpError):
                ask(EXT, {EXTENSIONS_URL: body})


class HarnessTest(unittest.TestCase):
    REPO = {"repo": "o/office", "description": "Office work.", "stars": 30, "topics": ["dsh"], "pushed_at":
            "2026-12-01T01:14:28Z", "verified": "yes", "skill_files": ["skills/excel-tables/SKILL.md", "skills/word/SKILL.md"]}

    def test_the_skill_whose_folder_matches(self):
        got = ask(DSH_S, {DSH_SKILLS_URL: [self.REPO]})
        self.assertEqual([(c.name, c.repo, c.subpath, c.stars, c.kind) for c in got],
                         [("excel-tables", "o/office", "skills/excel-tables", 30, "skill")])

    def test_a_repository_that_matches_as_a_whole(self):
        got = ask(DSH_S, {DSH_SKILLS_URL: [self.REPO]}, "office")
        self.assertEqual([(c.name, c.subpath) for c in got], [("office", "")])
        one = dict(self.REPO, skill_files=["skill/SKILL.md"])
        self.assertEqual([(c.name, c.subpath) for c in ask(DSH_S, {DSH_SKILLS_URL: [one]}, "office")], [("office", "skill")])

    def test_without_a_skill_file_it_is_no_skill(self):
        got = ask(DSH_S, {DSH_SKILLS_URL: [dict(self.REPO, skill_files=[]), dict(self.REPO, skill_files=["../x/SKILL.md"]),
                                           dict(self.REPO, skill_files="x"), dict(self.REPO, repo="bad"), 5]}, "office")
        self.assertEqual(got, [])

    def test_plugins_are_for_the_harness_only(self):
        item = {"name": "dsh-excel", "title": "o/dsh-excel", "description": {"en": "Excel panel.", "zh": "x"},
                "repository": {"url": "https://github.com/o/dsh-excel"}, "metadata": {"category": "ui", "keywords": ["sheets"]}}
        body = {"format": 1, "plugins": [item, dict(item, repository={"url": "https://gitlab.com/o/r"}),
                                         dict(item, repository=5), dict(item, name=5), "x"]}
        got = ask(DSH_P, {DSH_PLUGINS_URL: body})
        self.assertEqual([(c.name, c.kind, c.repo, c.formats, c.description) for c in got],
                         [("dsh-excel", "plugin", "o/dsh-excel", ["dsh"], "Excel panel.")])
        self.assertEqual(apps.fits("plugin", got[0].formats), ["dsh"])
        self.assertEqual(got[0].flags["npm_package"], "dsh-excel")
        for bad in ([], {"plugins": 5}, "<html>"):
            with self.assertRaises(HttpError):
                ask(DSH_P, {DSH_PLUGINS_URL: bad})


KILO_YAML = """items:
  - id: excel-helper
    description: >-
      Works with Excel files: formulas,
      tables and charts.
    category: business
    githubUrl: https://github.com/Kilo-Org/kilo-marketplace/tree/main/skills/excel-helper
    rawUrl: https://raw.githubusercontent.com/Kilo-Org/kilo-marketplace/main/skills/excel-helper/SKILL.md
    content: https://github.com/Kilo-Org/kilo-marketplace/releases/download/skills-latest/excel-helper.tar.gz
  - id: excel-two
    description: "One line"
    category: 'data'
    author: somebody
    suggest_for:
      - excel
    githubUrl: https://github.com/other/repo/tree/main/skills/excel-two
  - id: excel-three
    description: Excel without a link
"""


class KiloTest(unittest.TestCase):
    def test_the_yaml(self):
        items = parse_kilo_yaml(KILO_YAML)
        self.assertEqual([i["id"] for i in items], ["excel-helper", "excel-two", "excel-three"])
        self.assertEqual(items[0]["description"], "Works with Excel files: formulas, tables and charts.")
        self.assertEqual((items[0]["category"], items[1]["category"], items[1]["description"]), ("business", "data", "One line"))
        for odd in ("", "x", "items: 5", "- id: a\n", "items:\n  - id: [a, b]\n", "\x00"):
            self.assertIsInstance(parse_kilo_yaml(odd), list)

    def test_its_own_skills_only(self):
        got = ask(KILO, {KILO_URL: KILO_YAML})
        self.assertEqual([(c.name, c.kind, c.repo, c.subpath, c.categories) for c in got],
                         [("excel-helper", "skill", "Kilo-Org/kilo-marketplace", "skills/excel-helper", ["business"])])
        with self.assertRaises(HttpError):
            ask(KILO, {KILO_URL: "<html>"})

    def test_a_place_in_the_marketplace_of_the_app_is_a_curated_place(self):
        # the stars of the marketplace say nothing about one skill; that Kilo's team took it in does
        self.assertTrue(verdict.is_aggregator("Kilo-Org", "kilo-marketplace"))
        table = curated_repos(FakeHttp({}), [SPECS[KILO]])
        self.assertEqual(table, {"kilo-org/kilo-marketplace": [KILO]})
        c = ask(KILO, {KILO_URL: KILO_YAML})[0]
        c.flags["curated"] = table[c.repo.lower()]
        self.assertIs(popularity_of(c), True)


class HolTest(unittest.TestCase):
    def test_the_formats_of_its_entries(self):
        def entry(name, eco, **kw):
            return dict({"name": name, "description": "excel", "source": "awesome-ai-plugins", "ecosystems": eco,
                         "owner": "o", "repo": name}, **kw)
        body = {"plugins": [entry("a", ["codex"]), entry("b", ["claude-code"]), entry("c", ["agent-skills"]),
                            entry("d", ["deepseek-harness"]), entry("e", None), entry("f", ["mcp"]),
                            entry("g", ["standalone", "opencode"]), entry("h", ["codex", "agent-skills"]),
                            entry("i", ["mcp", "claude-code"]), entry("j", 5)]}
        got = parse_marketplace(body, "excel", 50, "mkt_hashgraph_awesome_ai_plugins", "hashgraph-online/awesome-ai-plugins",
                                codex=True)
        self.assertEqual({c.repo[2:]: c.formats for c in got}, {
            "a": ["codex"], "b": ["claude"], "c": ["skill"], "d": ["dsh"], "e": ["codex"], "h": ["codex", "skill"],
            "i": ["claude"], "j": ["codex"]})
        self.assertEqual({c.repo[2:]: c.kind for c in got}["c"], "skill")

    def test_a_claude_code_marketplace_says_nothing_of_formats(self):
        body = {"plugins": [{"name": "excel", "description": "d", "source": "./x", "ecosystems": ["codex"]}]}
        got = parse_marketplace(body, "excel", 5, "mkt_trailofbits_skills", "trailofbits/skills")
        self.assertEqual(got[0].formats, [])


class WhichSourcesTest(unittest.TestCase):
    OWN = {"kilo": {KILO}, "dsh": {DSH_S, DSH_P}, "antigravity": {EXT}}

    def built(self, for_apps):
        found = build_providers(load_sources(), FakeHttp({}), mock.Mock(), tiers={"main", "marketplace"}, for_apps=for_apps)
        return {p.id for p in found}

    def test_the_catalogs_of_an_app_are_asked_for_that_app_only(self):
        everything = set().union(*self.OWN.values())
        for app in apps.IDS:
            self.assertEqual(self.built([app]) & everything, self.OWN.get(app, set()), app)
        self.assertEqual(self.built(None) & everything, set())  # an unknown app: their hosts are not asked
        self.assertEqual(self.built(list(apps.IDS)) & everything, everything)
        self.assertIn(GOOGLE, self.built(None))

    def test_the_github_topics_of_an_app(self):
        default = (("claude-skills", "skill", None), ("agent-skills", "skill", None), ("claude-code-plugin", "plugin", None))
        for who in (None, ["claude"], ["codex"], list(apps.IDS)):
            self.assertEqual(topics_for(who, True), default, who)
        self.assertNotIn("plugin", {k for _t, k, _f in topics_for(["kilo"], True)})
        # the index of Harness plugins has no stars: a plugin found here too gets them (merge), and the floor is fair
        self.assertEqual(topics_for(["dsh"], False), (("agent-skills", "skill", None), ("dsh-skill", "skill", None),
                                                      ("dsh-plugin", "plugin", "dsh")))
        self.assertIn(("claude-skills", "skill", None), topics_for(["dsh"], True))
        self.assertIn(("antigravity-plugin", "plugin", "antigravity"), topics_for(["antigravity"], False))
        for app in apps.IDS:  # 10 searches a minute without a token for 3 phrases, 30 with one for 6
            self.assertLessEqual(len(topics_for([app], False)), 3)
            self.assertLessEqual(len(topics_for([app], True)), 5)

    def test_the_search_command_asks_by_the_app(self):
        cli, seen = load_cli(), []

        def build(specs, http, gh, *, tiers, for_apps=None):
            seen.append(for_apps)
            return []
        for argv, want in ((["--app", "kilo"], ["kilo"]), (["--app", "any"], list(apps.IDS)), (["--app", "dsh,kilo"], ["dsh", "kilo"])):
            seen.clear()
            with mock.patch.object(cli.finder, "build_providers", side_effect=build), \
                    mock.patch.object(cli, "curated_repos", return_value={}):
                run_cli_inproc(cli, ["search", "excel"] + argv, gh=GitHub(FakeHttp({})))
            self.assertTrue(seen and all(s == want for s in seen), (argv, seen))

    def test_a_bad_list_of_apps_drops_the_source(self):
        import json
        import tempfile
        from pathlib import Path
        base = {"id": "x", "tier": "main", "url": "https://x.example/", "documented": True}
        with tempfile.TemporaryDirectory() as tmp:
            for value, ok in ((["kilo"], True), (["nope"], False), ("kilo", False), ([], False)):
                p = Path(tmp) / "s.json"
                p.write_bytes(json.dumps({"sources": [dict(base, apps=value)]}).encode())
                self.assertEqual(len(load_sources(p)), 1 if ok else 0, value)


if __name__ == "__main__":
    unittest.main()
