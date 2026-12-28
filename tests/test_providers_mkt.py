"""Task 18: community marketplaces (marketplace.json), the sickn33 index and the curated lists."""
import json
import re
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tests.helpers import SCRIPTS, FakeHttp

sys.path.insert(0, str(SCRIPTS))
from uaslib.http import HttpError  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.search import run_search as _run_search, score  # noqa: E402


def run_search(*args, **kw):  # R49: the popularity floor has its own tests (test_popularity)
    kw.setdefault("floor", False)
    return _run_search(*args, **kw)
from uaslib.search.providers_mkt import (  # noqa: E402
    MARKETPLACE_MAX_BYTES, MarketplaceProvider, Sickn33Provider, curated_readme_url, curated_repos,
    marketplace_url, parse_marketplace, sickn33_index_url,
)
from uaslib.search.registry import SourceSpec, build_providers, load_sources  # noqa: E402

RESPONSES = Path(__file__).resolve().parent / "data" / "responses"
REPO_RE = re.compile(r"^[\w.-]+/[\w.-]+$")
SPECS = {s.id: s for s in load_sources()}
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def sample(name):
    return (RESPONSES / name).read_text(encoding="utf-8")


def mkt(sid, repo, body, codex=False):
    """A provider whose marketplace file is ``body`` (a str or a JSON-able object)."""
    http = FakeHttp({marketplace_url(repo, codex): body})
    return MarketplaceProvider(SPECS[sid], http, None)


TRAIL = "mkt_trailofbits_skills"
COMM = "mkt_claude_plugins_community"
HASH = "mkt_hashgraph_awesome_ai_plugins"
SICK = "mkt_sickn33_agentic_awesome_skills"
OBRA = "mkt_obra_superpowers"


def trail(body=None):
    return mkt(TRAIL, "trailofbits/skills", body if body is not None else sample("mkt_trailofbits.json"))


def inline(plugins, sid=TRAIL, repo="trailofbits/skills", codex=False):
    return mkt(sid, repo, {"name": "m", "plugins": plugins}, codex)


def one(source, name="widget", **extra):
    got = inline([dict({"name": name, "description": "a widget", "source": source}, **extra)]).search("widget", 10)
    return got[0] if got else None


class UrlTest(unittest.TestCase):
    def test_urls_are_built_from_validated_names(self):
        self.assertEqual(marketplace_url("a/b"), "https://raw.githubusercontent.com/a/b/HEAD/.claude-plugin/marketplace.json")
        self.assertEqual(marketplace_url("hashgraph-online/awesome-ai-plugins", True),
                         "https://raw.githubusercontent.com/hashgraph-online/awesome-ai-plugins/HEAD/.agents/plugins/marketplace.json")
        self.assertEqual(curated_readme_url("a/b"), "https://raw.githubusercontent.com/a/b/HEAD/README.md")
        self.assertEqual(sickn33_index_url("a/b"), "https://raw.githubusercontent.com/a/b/HEAD/skills_index.json")
        for bad in ("a/b/c", "../x", "a/..", "a b/c", "a/b?x=1", "", "a\\b/c"):
            with self.assertRaises(ValueError):
                marketplace_url(bad)
            with self.assertRaises(ValueError):
                curated_readme_url(bad)

    def test_the_codex_file_is_read_only_for_hashgraph(self):
        p = MarketplaceProvider(SPECS[HASH], FakeHttp({}), None)
        self.assertTrue(p.codex)
        self.assertFalse(MarketplaceProvider(SPECS[TRAIL], FakeHttp({}), None).codex)

    def test_sources_are_registered(self):
        ids = [p.id for p in build_providers(list(SPECS.values()), FakeHttp({}), None, tiers={"marketplace"})]
        self.assertEqual(len(ids), 9)  # Kilo Code's own is asked for Kilo Code only (test_providers_apps)
        self.assertIn(SICK, ids)
        self.assertTrue(all(i.startswith("mkt_") for i in ids))
        # curated lists are not providers: they only add a flag
        self.assertEqual(build_providers(list(SPECS.values()), FakeHttp({}), None, tiers={"curated"}), [])


class MarketplaceMappingTest(unittest.TestCase):
    def test_relative_source_becomes_subpath(self):
        got = trail().search("audit", 10)
        self.assertGreaterEqual(len(got), 1)
        for c in got:
            self.assertIsInstance(c, Candidate)
            self.assertTrue(c.name)
            self.assertRegex(c.repo, REPO_RE)
            self.assertEqual(c.repo, "trailofbits/skills")
            self.assertTrue(c.subpath.startswith("plugins/"), c.subpath)
            self.assertEqual(c.kind, "plugin")
            self.assertEqual(c.sources, [TRAIL])
            self.assertEqual(c.flags["community_marketplace"], "trailofbits/skills")
            self.assertTrue(c.url.startswith("https://github.com/trailofbits/skills"), c.url)
            self.assertFalse(c.official)
            self.assertIsNone(c.quick_check)
        self.assertIn("audit-context-building", [c.name for c in got])
        self.assertEqual({c.subpath for c in got if c.name == "audit-context-building"}, {"plugins/audit-context-building"})

    def test_github_source_object(self):
        c = one({"source": "github", "repo": "Some-Owner/some.repo"})
        self.assertEqual((c.repo, c.subpath), ("Some-Owner/some.repo", ""))
        self.assertEqual(c.flags["community_marketplace"], "trailofbits/skills")
        c = one({"source": "github", "repo": "a/b", "path": "plugins/x", "ref": "v1"})
        self.assertEqual((c.repo, c.subpath), ("a/b", "plugins/x"))

    def test_git_subdir_and_github_url_sources(self):
        c = one({"source": "git-subdir", "url": "a/b", "path": "pkgs/w", "ref": "main", "sha": "1" * 40})
        self.assertEqual((c.repo, c.subpath), ("a/b", "pkgs/w"))
        c = one({"source": "git-subdir", "url": "https://github.com/a/b.git", "path": "pkgs/w"})
        self.assertEqual((c.repo, c.subpath), ("a/b", "pkgs/w"))
        c = one({"source": "url", "url": "https://github.com/obra/superpowers.git"})  # a whole repository
        self.assertEqual((c.repo, c.subpath), ("obra/superpowers", ""))

    def test_npm_source_skipped(self):
        for source in ({"source": "npm", "package": "@a/b"}, {"source": "archive", "url": "https://a.example/x.zip"},
                       {"source": "command", "command": "make"}, {"source": "pip", "package": "x"},
                       {"source": "url", "url": "https://gitlab.com/a/b.git"},
                       {"source": "url", "url": "https://example.com/github.com/a/b"},
                       {"source": "git-subdir", "url": "https://gitlab.com/a/b", "path": "x"},
                       {"source": "github"}, {"source": 5}, {}, 5, None, [], "plugins/x", "http://x/y"):
            self.assertIsNone(one(source), source)

    def test_hostile_sources_are_dropped(self):
        for source in ("./../x", "./plugins/../../x", "/etc/passwd", ".\\plugins\\x", "./plugins\\x", "./a/./b",
                       "./a//b", "~/x", "./-x", "C:/x", "./plugins/x --y", "./" + "a/" * 150,
                       {"source": "github", "repo": "a/b/c"}, {"source": "github", "repo": "../x"},
                       {"source": "github", "repo": "javascript:alert(1)"},
                       {"source": "github", "repo": "a/b", "path": "../x"},
                       {"source": "github", "repo": "a/b", "path": "/abs"},
                       {"source": "github", "repo": "a/b", "path": "a\\b"},
                       {"source": "git-subdir", "url": "a/b", "path": "../x"},
                       {"source": "git-subdir", "url": "javascript:alert(1)", "path": "x"},
                       {"source": "git-subdir", "url": "https://github.com/a/b/tree/main/skills/x", "path": "y"},
                       {"source": "url", "url": "javascript:alert(1)"},
                       {"source": "url", "url": "https://github.com/a/b/blob/main/x.md"},
                       {"source": "url", "url": "https://github.com/a/b/tree/feature/x/skills"},
                       {"source": "url", "url": "http://github.com/a/b"},
                       {"source": "local", "path": "../x"}):
            self.assertIsNone(one(source), source)

    def test_dot_slash_forms(self):
        self.assertEqual(one("./plugins/x").subpath, "plugins/x")
        self.assertEqual(one("./plugins/x/").subpath, "plugins/x")
        self.assertEqual(one("./").subpath, "")
        self.assertEqual(one(".").subpath, "")

    def test_matching_uses_name_description_category_and_keywords(self):
        plugins = [
            {"name": "alpha", "description": "x", "source": "./a"},
            {"name": "beta", "description": "does spreadsheets", "source": "./b"},
            {"name": "gamma", "description": "x", "category": "Spreadsheet tools", "source": "./c"},
            {"name": "delta", "description": "x", "keywords": ["spreadsheet", "excel"], "source": "./d"},
            {"name": "zeta", "description": "unrelated", "source": "./z"},
        ]
        got = {c.name for c in inline(plugins).search("spreadsheet", 10)}
        self.assertEqual(got, {"beta", "gamma", "delta"})
        # R32: excel and spreadsheet are synonyms; the entry that names the word itself ranks first
        excel = inline(plugins).search("EXCEL", 10)
        self.assertEqual({c.name for c in excel}, {"beta", "gamma", "delta"})
        self.assertEqual(excel[0].name, "delta")
        self.assertEqual(excel[0].matched, [{"query": "EXCEL", "field": "keywords"}])
        self.assertEqual({c.name for c in inline(plugins).search("alpha", 10)}, {"alpha"})
        self.assertEqual(inline(plugins).search("   ", 10), [])
        self.assertEqual(inline(plugins).search("spreadsheet excel", 10)[0].name, "delta")  # all words must occur
        self.assertEqual(len(inline(plugins).search("spreadsheet", 2)), 2)

    def test_category_is_cleaned_into_categories(self):
        p = {"name": "w", "description": "x", "category": "  Dev\u202e tools\n", "source": "./w"}
        c = inline([p]).search("w", 5)[0]
        self.assertEqual(c.categories, ["Dev tools"])
        c = inline([dict(p, category=5)]).search("w", 5)[0]
        self.assertEqual(c.categories, [])

    def test_provider_never_takes_trust_fields_from_remote_data(self):
        p = {"name": "w", "description": "x", "source": "./w", "official": True, "quick_check": {"mark": "green"},
             "sources": ["evil"], "flags": {"curated": ["a", "b"]}, "verified": True}
        c = inline([p]).search("w", 5)[0]
        self.assertFalse(c.official)
        self.assertIsNone(c.quick_check)
        self.assertEqual(c.sources, [TRAIL])
        self.assertEqual(c.flags, {"community_marketplace": "trailofbits/skills"})

    def test_entries_pointing_at_the_same_place_are_listed_once(self):
        plugins = [{"name": "w one", "description": "x", "source": "./w"},
                   {"name": "w two", "description": "x", "source": "./w"}]
        self.assertEqual(len(inline(plugins).search("w", 10)), 1)

    def test_non_dict_entries_and_odd_fields_are_tolerated(self):
        plugins = [1, None, "x", [], {"name": 5, "source": "./a"}, {"source": "./b"},
                   {"name": "w", "description": {"x": 1}, "keywords": "w", "source": "./w"}]
        got = inline(plugins).search("w", 10)
        self.assertEqual([c.subpath for c in got], ["w"])


class RecordedSamplesTest(unittest.TestCase):
    def test_claude_plugins_community_sample(self):
        p = mkt(COMM, "anthropics/claude-plugins-community", sample("mkt_claude_plugins_community.json"))
        raw = json.loads(sample("mkt_claude_plugins_community.json"))["plugins"]
        words = {w for e in raw for w in re.findall(r"[a-z]{4,}", e["name"].lower())}
        got = []
        for w in sorted(words):
            got += p.search(w, 20)
        self.assertGreaterEqual(len(got), 4)
        for c in got:
            self.assertRegex(c.repo, REPO_RE)
            self.assertFalse(c.official)
            self.assertEqual(c.flags["community_marketplace"], "anthropics/claude-plugins-community")
            self.assertEqual(c.sources, [COMM])
        shapes = {(c.repo, c.subpath) for c in got}
        # a git-subdir entry (url + path) and a "./name" entry in the marketplace's own repository
        self.assertTrue(any(sub and repo != "anthropics/claude-plugins-community" for repo, sub in shapes), shapes)
        self.assertTrue(any(repo == "anthropics/claude-plugins-community" and sub for repo, sub in shapes), shapes)

    def test_codex_marketplace_format(self):
        p = mkt(HASH, "hashgraph-online/awesome-ai-plugins", sample("mkt_hashgraph.json"), codex=True)
        got = p.search("registry", 10)
        self.assertGreaterEqual(len(got), 1)
        c = got[0]
        self.assertEqual((c.repo, c.subpath), ("hashgraph-online/registry-broker-codex-plugin", ""))
        self.assertEqual(c.flags["community_marketplace"], "hashgraph-online/awesome-ai-plugins")
        self.assertEqual(c.categories, ["Development & Workflow"])
        self.assertEqual(c.sources, [HASH])
        # the entry's "source" is a label ("awesome-ai-plugins"), never a path
        self.assertEqual(c.subpath, "")
        self.assertEqual(p.http.requests, [marketplace_url("hashgraph-online/awesome-ai-plugins", True)])

    def test_codex_local_source_and_policy(self):
        body = {"name": "m", "plugins": [
            {"name": "w-local", "source": {"source": "local", "path": "./plugins/w"}, "category": "Tools",
             "policy": {"installation": "AVAILABLE"}},
            {"name": "w-off", "source": {"source": "local", "path": "./plugins/off"},
             "policy": {"installation": "NOT_AVAILABLE"}},
            {"name": "w-bad", "source": {"source": "local", "path": "../x"}},
            {"name": "w-owner", "owner": "o", "repo": "r.x", "url": "https://github.com/o/r.x/tree/dev"},
            {"name": "w-badowner", "owner": "o/p", "repo": "r"},
        ]}
        got = {c.name: c for c in mkt(HASH, "hashgraph-online/awesome-ai-plugins", body, codex=True).search("w", 10)}
        self.assertEqual(sorted(got), ["w-local", "w-owner"])
        self.assertEqual((got["w-local"].repo, got["w-local"].subpath), ("hashgraph-online/awesome-ai-plugins", "plugins/w"))
        self.assertEqual((got["w-owner"].repo, got["w-owner"].subpath), ("o/r.x", ""))

    def test_owner_and_repo_fields_are_read_only_in_the_codex_format(self):
        body = {"name": "m", "plugins": [{"name": "w", "owner": "o", "repo": "r", "source": "./w"}]}
        c = mkt(TRAIL, "trailofbits/skills", body).search("w", 5)[0]
        self.assertEqual((c.repo, c.subpath), ("trailofbits/skills", "w"))

    def test_obra_sample_uses_github_url_sources(self):
        got = mkt(OBRA, "obra/superpowers-marketplace", sample("mkt_obra.json")).search("superpowers", 10)
        self.assertGreaterEqual(len(got), 1)
        self.assertIn("obra/superpowers", {c.repo for c in got})

    def test_anthropics_community_marketplace_is_never_official(self):
        body = {"name": "m", "plugins": [
            {"name": "w-self", "description": "x", "source": {"source": "github", "repo": "anthropics/claude-plugins-community"}},
            {"name": "w-sub", "description": "x", "source": "./w"}]}
        p = mkt(COMM, "anthropics/claude-plugins-community", body)
        for c in p.search("w", 10):
            self.assertFalse(c.official)
        res = run_search(["w"], [p], now=NOW)
        self.assertEqual(len(res.candidates), 2)
        for c in res.candidates:
            self.assertFalse(c.official, c)
            self.assertEqual(c.flags["community_marketplace"], "anthropics/claude-plugins-community")
        # and a real official repository listed by a community marketplace keeps the status from official.py only
        body = {"name": "m", "plugins": [{"name": "w", "description": "x", "source": {"source": "github", "repo": "anthropics/skills"}}]}
        res = run_search(["w"], [mkt(COMM, "anthropics/claude-plugins-community", body)], now=NOW)
        self.assertTrue(res.candidates[0].official)


class MarketplaceFailureTest(unittest.TestCase):
    def test_wrong_shapes_raise_http_error(self):
        for body in ("not json", "[1, 2]", "5", "null", '{"plugins": 5}', '{"name": "x"}', '{"plugins": {"a": 1}}', "[[" * 5000):
            with self.assertRaises(HttpError, msg=body[:20]):
                trail(body).search("w", 5)
        self.assertEqual(trail('{"plugins": []}').search("w", 5), [])  # a real empty answer

    def test_parser_returns_empty_on_anything_odd(self):
        for data in (None, 5, "x", [], {}, {"plugins": 5}, {"plugins": [None]}, [1]):
            self.assertEqual(parse_marketplace(data, "w", 5, "x", "a/b"), [])

    def test_a_huge_file_is_capped(self):
        p = trail()
        p.search("audit", 5)
        self.assertEqual(p.http.max_bytes[marketplace_url("trailofbits/skills")], MARKETPLACE_MAX_BYTES)
        self.assertLessEqual(MARKETPLACE_MAX_BYTES, 20_000_000)
        # over the cap: Http raises TooLarge (an HttpError), the provider lets it through
        big = MarketplaceProvider(SPECS[TRAIL], FakeHttp({marketplace_url("trailofbits/skills"):
                                                          "x" * (MARKETPLACE_MAX_BYTES + 1)}), None)
        with self.assertRaises(HttpError):
            big.search("w", 5)

    def test_plugins_past_the_entry_cap_are_never_read(self):
        entry = {"name": "filler", "description": "x", "source": "./f"}
        plugins = [dict(entry, source="./f%d" % i) for i in range(25_000)] + [
            {"name": "needle", "description": "x", "source": "./needle"}]
        self.assertEqual(inline(plugins).search("needle", 5), [])
        self.assertEqual(len(inline(plugins).search("filler", 5)), 5)

    def test_http_failure_propagates_as_missing_source(self):
        err = HttpError("HTTP 404", 404, "u")
        p = MarketplaceProvider(SPECS[TRAIL], FakeHttp({marketplace_url("trailofbits/skills"): err}), None)
        with self.assertRaises(HttpError):
            p.search("w", 5)
        res = run_search(["w"], [p], now=NOW)
        self.assertEqual(res.missing_sources, [TRAIL])
        self.assertEqual(res.candidates, [])

    def test_the_parsed_file_is_kept_per_instance(self):
        p = trail()
        p.search("audit", 5)
        p.search("static", 5)
        self.assertEqual(len(p.http.requests), 1)

    def test_a_failed_fetch_is_not_kept(self):
        url = marketplace_url("trailofbits/skills")
        p = MarketplaceProvider(SPECS[TRAIL], FakeHttp({url: HttpError("HTTP 500", 500, url)}), None)
        for _ in range(2):
            with self.assertRaises(HttpError):
                p.search("w", 5)
        self.assertEqual(len(p.http.requests), 2)

    def test_provider_with_a_hostile_spec_url_cannot_build_a_request(self):
        spec = SourceSpec("mkt_x", "marketplace", "https://github.com/a/b/c/../../../etc", True, True)
        with self.assertRaises(ValueError):
            MarketplaceProvider(spec, FakeHttp({}), None)
        spec = SourceSpec("mkt_x", "marketplace", "https://example.com/a/b", True, True)
        with self.assertRaises(ValueError):
            MarketplaceProvider(spec, FakeHttp({}), None)


SICK_URL = sickn33_index_url("sickn33/agentic-awesome-skills")


def sick(routes):
    return Sickn33Provider(SPECS[SICK], FakeHttp(routes), None)


class Sickn33Test(unittest.TestCase):
    def test_index_sample(self):
        p = sick({SICK_URL: sample("mkt_sickn33_skills_index.json")})
        got = p.search("excel", 10)
        self.assertGreaterEqual(len(got), 1)
        for c in got:
            self.assertRegex(c.repo, REPO_RE)
            self.assertEqual(c.repo, "sickn33/agentic-awesome-skills")
            self.assertTrue(c.subpath.startswith("skills/"), c.subpath)
            self.assertEqual(c.kind, "skill")
            self.assertEqual(c.sources, [SICK])
            self.assertEqual(c.flags["community_marketplace"], "sickn33/agentic-awesome-skills")
            self.assertTrue(c.categories and all(isinstance(x, str) and x for x in c.categories))
            self.assertFalse(c.official)
        self.assertEqual(p.http.requests, [SICK_URL])

    def test_category_and_hostile_paths(self):
        index = [{"id": "w1", "path": "skills/w1", "category": "data", "name": "w1", "description": "w"},
                 {"id": "w2", "path": "../w2", "category": "data", "name": "w2", "description": "w"},
                 {"id": "w3", "path": "/abs", "name": "w3", "description": "w"},
                 {"id": "w4", "path": "skills\\w4", "name": "w4", "description": "w"},
                 {"id": "w5", "path": "skills/w5", "name": "w5", "description": "w", "category": 5, "risk": "critical"},
                 {"id": "w6", "name": "w6", "description": "w"}, 7, None]
        got = {c.name: c for c in sick({SICK_URL: index}).search("w", 10)}
        self.assertEqual(sorted(got), ["w1", "w5"])
        self.assertEqual(got["w1"].categories, ["data"])
        self.assertEqual(got["w5"].categories, [])
        # its "risk" says what the skill does (critical: "modifies state"), by its own author: no rating of danger
        self.assertNotIn("third_party_risk", got["w5"].flags)

    def test_fallback_to_the_marketplace_file_on_404(self):
        mp = marketplace_url("sickn33/agentic-awesome-skills")
        body = {"name": "m", "plugins": [{"name": "w-bundle", "description": "x", "source": "./plugins/w", "category": "c"}]}
        p = sick({SICK_URL: HttpError("HTTP 404", 404, SICK_URL), mp: body})
        got = p.search("w", 10)
        self.assertEqual([(c.repo, c.subpath, c.sources) for c in got],
                         [("sickn33/agentic-awesome-skills", "plugins/w", [SICK])])
        self.assertEqual(p.http.requests, [SICK_URL, mp])
        p.search("w", 10)
        self.assertEqual(p.http.requests, [SICK_URL, mp])  # the choice and the parsed file are kept

    def test_other_errors_are_not_a_fallback(self):
        for err in (HttpError("HTTP 500", 500, SICK_URL), HttpError("request failed", None, SICK_URL)):
            p = sick({SICK_URL: err, marketplace_url("sickn33/agentic-awesome-skills"): {"plugins": []}})
            with self.assertRaises(HttpError):
                p.search("w", 5)
            self.assertEqual(p.http.requests, [SICK_URL])

    def test_wrong_index_shapes_raise(self):
        for body in ("not json", "5", "null", '{"skills": 5}'):
            with self.assertRaises(HttpError, msg=body):
                sick({SICK_URL: body}).search("w", 5)
        self.assertEqual(sick({SICK_URL: "[]"}).search("w", 5), [])

    def test_index_is_capped(self):
        p = sick({SICK_URL: "x" * (MARKETPLACE_MAX_BYTES + 1)})
        with self.assertRaises(HttpError):
            p.search("w", 5)
        self.assertEqual(p.http.requests, [SICK_URL])  # too large is not a fallback either


# ---- curated lists -----------------------------------------------------------------------------
CURATED = [s for s in load_sources() if s.tier == "curated"]


def readme_routes(texts):
    return {curated_readme_url(re.match(r"https://github.com/(.+)", s.url).group(1)): texts.get(s.id, "")
            for s in CURATED}


class CuratedTest(unittest.TestCase):
    def test_curated_links_extracted_and_normalized(self):
        text = "\n".join([
            "- [A](https://github.com/Some-Owner/Some-Repo)",
            "- [B](https://github.com/some-owner/some-repo.git)",
            "- [C](http://www.github.com/Other/Thing/tree/main/skills/x#readme)",
            "- <https://github.com/third/party/blob/main/SKILL.md>",
            "- see https://github.com/fourth/proj.",
            "- [issue](https://github.com/only/issues/issues/12) and [pr](https://github.com/only/issues/pull/3)",
            "- ![badge](https://github.com/badge/repo/actions/workflows/ci.yml/badge.svg)",
            "- [owner only](https://github.com/justowner) and [also](https://github.com/justowner/)",
            "- [bad](https://github.com/a/b/c) [worse](https://github.com/../x) [x](https://github.com/%2e%2e/x)",
            "- [other host](https://notgithub.com/x/y) [text](https://evilgithub.com/x/y)",
        ])
        warnings = []
        got = curated_repos(FakeHttp(readme_routes({"curated_composio": text})), CURATED, warnings)
        self.assertEqual(got["some-owner/some-repo"], ["curated_composio"])
        self.assertEqual(got["other/thing"], ["curated_composio"])
        self.assertEqual(got["third/party"], ["curated_composio"])
        self.assertEqual(got["fourth/proj"], ["curated_composio"])
        self.assertEqual(got["a/b"], ["curated_composio"])  # "github.com/a/b/c" is the repo a/b
        for absent in ("only/issues", "badge/repo", "justowner", "x/y", "../x"):
            self.assertNotIn(absent, got)
        for key, ids in got.items():
            self.assertEqual(key, key.lower())
            self.assertRegex(key, REPO_RE)
            self.assertEqual(ids, sorted(set(ids), key=ids.index))
        self.assertEqual(warnings, [])

    def test_recorded_readme(self):
        got = curated_repos(FakeHttp(readme_routes({"curated_composio": sample("curated_composio_readme.md")})), CURATED)
        self.assertIn("anthropics/skills", got)
        self.assertIn("smerchek/claude-epub-skill", got)
        self.assertNotIn("user-attachments/assets", got)
        self.assertNotIn("composiohq/awesome-claude-skills", got)  # the list itself
        self.assertGreaterEqual(len(got), 10)
        self.assertTrue(all(ids == ["curated_composio"] for ids in got.values()))

    def test_reserved_paths_and_the_lists_own_repo_are_excluded(self):
        text = "\n".join("https://github.com/%s/%s" % (o, r) for o, r in [
            ("orgs", "x"), ("topics", "claude"), ("features", "actions"), ("sponsors", "someone"),
            ("marketplace", "actions"), ("apps", "dependabot"), ("settings", "profile"), ("user-attachments", "assets"),
            ("login", "oauth"), ("ComposioHQ", "awesome-claude-skills"), ("composiohq", "Awesome-Claude-Skills"),
            ("ok", "kept")])
        got = curated_repos(FakeHttp(readme_routes({"curated_composio": text})), CURATED)
        self.assertEqual(sorted(got), ["ok/kept"])

    def test_repo_in_several_lists_maps_to_all_of_them(self):
        a = "https://github.com/ok/kept https://github.com/only/composio"
        b = "[x](https://github.com/OK/Kept) https://github.com/ok/kept.git"
        got = curated_repos(FakeHttp(readme_routes({"curated_composio": a, "curated_voltagent": b})), CURATED)
        self.assertEqual(got["ok/kept"], ["curated_composio", "curated_voltagent"])
        self.assertEqual(got["only/composio"], ["curated_composio"])

    def test_one_failing_list_does_not_break_the_others(self):
        routes = readme_routes({"curated_composio": "https://github.com/ok/kept", "curated_voltagent": "https://github.com/ok/kept"})
        bad = curated_readme_url("VoltAgent/awesome-agent-skills")
        routes[bad] = HttpError("HTTP 500", 500, bad)
        routes[curated_readme_url("travisvn/awesome-claude-skills")] = HttpError("HTTP 404", 404, "u")
        routes[curated_readme_url("BehiSecc/awesome-claude-skills")] = "x" * (3 * 1024 * 1024)  # over the cap
        warnings = []
        got = curated_repos(FakeHttp(routes), CURATED, warnings)
        self.assertEqual(got, {"ok/kept": ["curated_composio"]})
        self.assertEqual(sorted(w["source"] for w in warnings),
                         ["curated_behisecc", "curated_travisvn", "curated_voltagent"])
        for w in warnings:
            self.assertEqual(w["code"], "source_failed")
            self.assertIn(w["source"], w["message"])

    def test_works_without_a_warnings_list_and_with_nothing_to_do(self):
        self.assertEqual(curated_repos(FakeHttp({}), []), {})
        got = curated_repos(FakeHttp({u: HttpError("x", 500, u) for u in readme_routes({})}), CURATED)
        self.assertEqual(got, {})

    def test_disabled_and_other_tier_specs_are_ignored(self):
        off = [SourceSpec(s.id, s.tier, s.url, s.documented, False) for s in CURATED]
        http = FakeHttp({})
        self.assertEqual(curated_repos(http, off), {})
        self.assertEqual(curated_repos(http, [SPECS[TRAIL]]), {})
        self.assertEqual(http.requests, [])

    def test_the_readme_is_capped_and_read_once_per_list(self):
        http = FakeHttp(readme_routes({}))
        curated_repos(http, CURATED)
        self.assertEqual(len(http.requests), len(CURATED))
        self.assertEqual(len(http.requests), 6)
        for url in http.requests:
            self.assertTrue(url.startswith("https://raw.githubusercontent.com/"), url)
            self.assertLessEqual(http.max_bytes[url], 5_000_000)

    def test_a_hostile_spec_url_is_skipped(self):
        spec = SourceSpec("curated_x", "curated", "https://github.com/a/b/../../c", True, True)
        warnings = []
        self.assertEqual(curated_repos(FakeHttp({}), [spec], warnings), {})
        self.assertEqual([w["source"] for w in warnings], ["curated_x"])


def cand(repo, **kw):
    return Candidate(name=kw.pop("name", repo.split("/")[1]), kind="skill", repo=repo, **kw)


class StubProvider:
    id = "stub"
    hosts = ()

    def __init__(self, cands):
        self.cands = cands

    def search(self, query, limit):
        return list(self.cands)


class CuratedInSearchTest(unittest.TestCase):
    def test_curated_flag_applied_in_search(self):
        p = StubProvider([cand("Some/Repo"), cand("other/thing", subpath="s"), cand("plain/one")])
        curated = {"some/repo": ["curated_composio", "curated_voltagent"], "other/thing": ["curated_composio"]}
        res = run_search(["x"], [p], curated=curated, now=NOW)
        flags = {c.repo: c.flags.get("curated") for c in res.candidates}
        self.assertEqual(flags, {"Some/Repo": ["curated_composio", "curated_voltagent"],
                                 "other/thing": ["curated_composio"], "plain/one": None})
        self.assertEqual(res.candidates[0].repo, "Some/Repo")  # two lists outrank one, one outranks none
        self.assertEqual(res.candidates[-1].repo, "plain/one")

    def test_default_is_no_curated_flag(self):
        res = run_search(["x"], [StubProvider([cand("a/b")])], now=NOW)
        self.assertNotIn("curated", res.candidates[0].flags)
        res = run_search(["x"], [StubProvider([cand("a/b")])], curated={}, now=NOW)
        self.assertNotIn("curated", res.candidates[0].flags)

    def test_malformed_curated_map_is_ignored(self):
        for bad in ("x", 5, [1], {"a/b": "curated_composio"}, {"a/b": [1, None]}, {5: ["x"]}, {"a/b": []}):
            res = run_search(["x"], [StubProvider([cand("a/b")])], curated=bad, now=NOW)
            self.assertNotIn("curated", res.candidates[0].flags, bad)

    def test_remote_data_cannot_set_the_curated_flag(self):
        evil = cand("a/b", flags={"curated": ["x", "y"]})
        res = run_search(["x"], [StubProvider([evil])], curated={"c/d": ["curated_composio"]}, now=NOW)
        self.assertNotIn("curated", res.candidates[0].flags)
        res = run_search(["x"], [StubProvider([evil])], now=NOW)
        self.assertNotIn("curated", res.candidates[0].flags)

    def test_score_uses_the_curated_count_capped_at_two(self):
        def s(n):
            return score(cand("a/b", flags={"curated": ["l%d" % i for i in range(n)]}), NOW)
        self.assertAlmostEqual(s(1) - s(0), 0.5)
        self.assertAlmostEqual(s(2) - s(0), 1.0)
        self.assertAlmostEqual(s(3), s(2))
        self.assertAlmostEqual(s(6), s(2))

    def test_curated_ids_survive_the_merge_with_other_sources(self):
        a, b = StubProvider([cand("a/b")]), StubProvider([cand("A/B")])
        b.id = "stub2"
        res = run_search(["x"], [a, b], curated={"a/b": ["curated_composio"]}, now=NOW)
        self.assertEqual(len(res.candidates), 1)
        self.assertEqual(res.candidates[0].flags["curated"], ["curated_composio"])


if __name__ == "__main__":
    unittest.main()
