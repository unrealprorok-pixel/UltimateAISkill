"""Task 16: the skills.sh and GitHub providers, against recorded real responses."""
import json
import re
import sys
import time
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS, FakeHttp, time_limit

sys.path.insert(0, str(SCRIPTS))
from uaslib.github import GitHub  # noqa: E402
from uaslib.http import HttpError, RateLimited  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.search import per_source, run_search as _run_search  # noqa: E402


def run_search(*args, **kw):  # R49: the popularity floor has its own tests (test_popularity)
    kw.setdefault("floor", False)
    return _run_search(*args, **kw)
from uaslib.search.providers_main import (  # noqa: E402
    AITMPL_API, GITHUB_TOPICS, _github_ref, Aitmpl, ClaudeSkillsInfo, GitHubSearch, Skillselion, SkillsSh, claudeskills_url,
    parse_aitmpl, parse_claudeskills_info, parse_skills_sh, parse_skillselion, skills_sh_url, skillselion_url,
)
from uaslib.search.registry import SourceSpec, build_providers, load_sources  # noqa: E402

RESPONSES = Path(__file__).resolve().parent / "data" / "responses"
REPO_RE = re.compile(r"^[\w.-]+/[\w.-]+$")
TOPICS = (("claude-skills", "skill"), ("agent-skills", "skill"), ("claude-code-plugin", "plugin"))


def sample(name):
    return (RESPONSES / name).read_text(encoding="utf-8")


def gh_url(query, topic, per_page=10):
    # GitHub repository search: the quoted phrase in the name, description, topics or README of
    # repositories with the topic (docs.github.com, "Searching for repositories", checked 2026-12-01)
    return GitHub.search_repos_url('"%s" in:name,description,topics,readme topic:%s' % (query, topic), per_page,
                                   sort="stars")


def gh_routes(query="excel", per_page=10):
    return {gh_url(query, t, per_page): sample("github_excel_%s.json" % t) for t, _k in TOPICS}


SKILLS_SH_SPEC = SourceSpec("skills_sh", "main", "https://www.skills.sh/api/search", True, True)
GITHUB_SPEC = SourceSpec("github", "main", "https://api.github.com/search/repositories", True, True)


def skills_sh(routes):
    return SkillsSh(SKILLS_SH_SPEC, FakeHttp(routes), None)


def github(routes):
    http = FakeHttp(routes)
    return GitHubSearch(GITHUB_SPEC, http, GitHub(http))


class SkillsShTest(unittest.TestCase):
    def test_skills_sh_parser(self):
        got = skills_sh({skills_sh_url("excel"): sample("skills_sh_excel.json")}).search("excel", 10)
        self.assertGreaterEqual(len(got), 1)
        for c in got:
            self.assertIsInstance(c, Candidate)
            self.assertTrue(c.name)
            self.assertRegex(c.repo, REPO_RE)
            self.assertTrue(c.url.startswith("https://skills.sh/"), c.url)
            self.assertEqual(c.kind, "skill")
            self.assertEqual(c.sources, ["skills_sh"])
            self.assertIsInstance(c.installs, int)
        first = got[0]
        self.assertEqual((first.repo, first.subpath, first.name, first.installs),
                         ("wshobson/agents", "code-review-excellence", "code-review-excellence", 31736))
        self.assertEqual(first.url, "https://skills.sh/wshobson/agents/code-review-excellence")

    def test_limit_applies(self):
        got = skills_sh({skills_sh_url("excel"): sample("skills_sh_excel.json")}).search("excel", 3)
        self.assertEqual(len(got), 3)

    def test_query_is_url_encoded(self):
        self.assertEqual(skills_sh_url("a b&c=d#x"), "https://www.skills.sh/api/search?q=a+b%26c%3Dd%23x")

    def test_wrong_shape_is_a_failed_source_but_an_empty_list_is_not(self):
        for body in ("", "not json", "{not json", "[]", "[1]", "null", "5", '"x"', '{"skills": 5}',
                     '{"skills": null}', '{"skills": {"a": 1}}', "[" * 100000):
            with self.subTest(body=body[:20]):
                with self.assertRaises(HttpError):
                    skills_sh({skills_sh_url("q"): body}).search("q", 10)
        self.assertEqual(skills_sh({skills_sh_url("q"): '{"skills": []}'}).search("q", 10), [])

    def test_pure_parser_never_raises(self):
        for data in (None, [], "x", 5, {}, {"skills": 5}, {"skills": [1, None, "x", [], {}]},
                     {"skills": [{"source": 5, "skillId": []}]}):
            self.assertEqual(parse_skills_sh(data, 10), [])

    def test_hostile_items_are_dropped_or_cleaned(self):
        body = json.dumps({"skills": [
            {"source": "../evil", "skillId": "x", "name": "n", "installs": 1},
            {"source": "a/b/c", "skillId": "x", "name": "n", "installs": 1},
            {"source": "a/b", "skillId": "../x", "name": "n", "installs": 1},
            {"source": "a/b", "skillId": "ok", "name": "N\u202e\u200b\x07ame", "installs": "many"},
            {"source": "a/c", "skillId": "ok2", "name": "n2", "installs": True},
            {"source": "a/d", "skillId": "ok3", "name": "n3", "installs": -4},
            {"source": "a/e", "skillId": "ok4", "installs": 7},
        ]})
        got = skills_sh({skills_sh_url("q"): body}).search("q", 10)
        self.assertEqual([c.repo for c in got], ["a/b", "a/c", "a/d", "a/e"])
        self.assertEqual(got[0].name, "Name")
        self.assertEqual([c.installs for c in got], [None, None, None, 7])
        self.assertEqual(got[3].name, "ok4")  # no name: the skill id

    def test_transport_errors_propagate_for_the_framework_to_report(self):
        with self.assertRaises(HttpError):
            skills_sh({skills_sh_url("q"): HttpError("down", 503)}).search("q", 10)


class GitHubProviderTest(unittest.TestCase):
    def test_github_parser(self):
        got = github(gh_routes()).search("excel", 10)
        self.assertGreaterEqual(len(got), 1)
        for c in got:
            self.assertTrue(c.name)
            self.assertRegex(c.repo, REPO_RE)
            self.assertEqual(c.url, "https://github.com/" + c.repo)
            self.assertIn(c.kind, ("skill", "plugin"))
            self.assertEqual(c.sources, ["github"])
            self.assertIsInstance(c.stars, int)
            self.assertRegex(c.updated_at, r"^\d{4}-\d\d-\d\dT")
            self.assertIs(c.flags["archived"], False)
        repos = [c.repo for c in got]
        self.assertEqual(len(repos), len(set(repos)), "one entry per repository")
        stars = [c.stars for c in got]
        self.assertEqual(stars, sorted(stars, reverse=True))
        top = got[0]
        self.assertEqual((top.repo, top.name, top.stars, top.kind), ("alchaincyf/huashu-excel", "huashu-excel", 486, "skill"))
        self.assertEqual(top.updated_at, "2026-11-15T07:22:22Z")
        self.assertTrue(top.description)

    def test_three_topic_queries_sorted_by_stars(self):
        p = github(gh_routes())
        p.search("excel", 10)
        urls = p.http.requests
        self.assertEqual(urls, [gh_url("excel", t) for t, _k in TOPICS])
        for u in urls:
            self.assertIn("sort=stars", u)
        self.assertIn("topic%3Aclaude-skills", urls[0])
        self.assertIn("topic%3Aagent-skills", urls[1])
        self.assertIn("topic%3Aclaude-code-plugin", urls[2])

    def test_plugin_topic_gives_plugins(self):
        got = {c.repo: c for c in github(gh_routes(per_page=50)).search("excel", 50)}
        self.assertEqual(got["ferdinandobons/brand-docs"].kind, "plugin")
        self.assertEqual(got["SkyworkAI/Skywork-Skills"].kind, "skill")

    def test_limit_applies(self):
        self.assertEqual(len(github(gh_routes(per_page=3)).search("excel", 3)), 3)

    def test_archived_repositories_are_kept_but_flagged(self):
        d = json.loads(sample("github_excel_claude-skills.json"))
        d["items"][0]["archived"] = True
        routes = gh_routes()
        routes[gh_url("excel", "claude-skills")] = d
        got = {c.repo: c for c in github(routes).search("excel", 10)}
        self.assertIs(got["alchaincyf/huashu-excel"].flags["archived"], True)

    def test_query_cannot_break_out_of_the_quoted_phrase(self):
        p = github({gh_url("a user:x", t, 10): {"items": []} for t, _k in TOPICS})
        self.assertEqual(p.search('a" user:x', 10), [])
        self.assertEqual(p.search('""', 10), [])
        self.assertEqual(len(p.http.requests), 3)  # the empty query asked nothing

    def test_malformed_or_empty_response_returns_empty_list(self):
        for body in ("", "{nope", "[]", '{"items": null}', '{"items": [1, "x", null]}', '{"items": [{}]}',
                     '{"items": [{"full_name": 5, "html_url": []}]}'):
            with self.subTest(body=body):
                routes = {gh_url("q", t, 10): body for t, _k in TOPICS}
                try:
                    got = github(routes).search("q", 10)
                except HttpError:  # GitHub.search_repos rejects a wrong structure: a failed source
                    continue
                self.assertEqual(got, [])

    def test_one_failing_topic_keeps_the_others_and_warns(self):
        routes = gh_routes()
        routes[gh_url("excel", "agent-skills")] = HttpError("HTTP 500", 500)
        p = github(routes)
        got = p.search("excel", 10)
        self.assertEqual(len(p.http.requests), 3)
        self.assertIn("alchaincyf/huashu-excel", [c.repo for c in got])
        self.assertIn("ferdinandobons/brand-docs", [c.repo for c in got])  # topic 3 still asked
        self.assertNotIn("SkyworkAI/Skywork-Skills", [c.repo for c in got])  # only in topic 2
        self.assertEqual([w["code"] for w in p.warnings], ["source_partial"])

    def test_rate_limit_stops_the_topics_and_warns(self):
        routes = gh_routes()
        routes[gh_url("excel", "agent-skills")] = RateLimited("limit", 403)
        p = github(routes)
        got = p.search("excel", 10)
        self.assertEqual(p.http.requests, [gh_url("excel", "claude-skills"), gh_url("excel", "agent-skills")])
        self.assertTrue(got)
        self.assertEqual([w["code"] for w in p.warnings], ["github_rate_limited"])

    def test_all_topics_failing_raises(self):
        p = github({gh_url("excel", t): HttpError("HTTP 500", 500) for t, _k in GITHUB_TOPICS})
        with self.assertRaises(HttpError):
            p.search("excel", 10)
        p = github({gh_url("excel", "claude-skills"): RateLimited("limit", 403)})
        with self.assertRaises(RateLimited):
            p.search("excel", 10)

    def test_run_search_reports_a_partial_github_as_a_warning_not_a_missing_source(self):
        routes = gh_routes(per_page=per_source(10))
        routes[gh_url("excel", "claude-code-plugin", per_source(10))] = RateLimited("limit", 403)
        res = run_search(["excel"], [github(routes)], limit=10)
        self.assertEqual(res.missing_sources, [])
        self.assertTrue(res.candidates)
        self.assertEqual([w["code"] for w in res.warnings], ["github_rate_limited"])
        routes[gh_url("excel", "claude-code-plugin", per_source(10))] = HttpError("HTTP 500", 500)
        res = run_search(["excel"], [github(routes)], limit=10)
        self.assertEqual([w["code"] for w in res.warnings], ["source_partial"])
        self.assertEqual(res.missing_sources, [])

    def test_hostile_items(self):
        item = {"full_name": "a/b", "name": "b", "html_url": "https://evil.example/a/b", "stargazers_count": "9",
                "description": "x\u202e" * 1000, "pushed_at": "now", "archived": "no"}
        bad = [dict(item, full_name=r) for r in ("../x", "a/b/c", "", None, 5)]
        routes = {gh_url("hostile kit", "claude-skills", 10): {"items": bad + [item]},
                  gh_url("hostile kit", "agent-skills", 10): {"items": []},
                  gh_url("hostile kit", "claude-code-plugin", 10): {"items": []}}
        got = github(routes).search("hostile kit", 10)
        self.assertEqual(len(got), 1)
        c = got[0]
        self.assertEqual(c.url, "https://github.com/a/b")
        self.assertIsNone(c.stars)
        self.assertIsNone(c.updated_at)
        self.assertLessEqual(len(c.description), 300)
        self.assertNotIn("archived", c.flags)

    def test_github_rate_limited_in_the_provider_gives_a_warning_and_the_other_sources_stay(self):
        routes = dict(gh_routes(per_page=per_source(10)))
        routes[gh_url("excel", "agent-skills", per_source(10))] = RateLimited("rate limit exceeded", 403)
        routes[skills_sh_url("excel")] = sample("skills_sh_excel.json")
        provs = [skills_sh(routes), github(routes)]
        res = run_search(["excel"], provs, limit=10)
        self.assertEqual(res.missing_sources, [])  # topic 1 answered: partial, not missing
        self.assertEqual(res.warnings[0]["code"], "github_rate_limited")
        self.assertTrue(res.candidates)
        self.assertTrue(any("skills_sh" in c.sources for c in res.candidates))

    def test_end_to_end_merge_of_both_providers(self):
        routes = dict(gh_routes(per_page=per_source(50)))
        routes[skills_sh_url("excel")] = sample("skills_sh_excel.json")
        res = run_search(["excel"], [skills_sh(routes), github(routes)], limit=50)
        repos = [c.repo.lower() for c in res.candidates]
        self.assertGreater(len(repos), 10)
        self.assertEqual(res.missing_sources, [])
        by = {(c.repo, c.subpath): c for c in res.candidates}
        self.assertEqual(by[("sbroenne/mcp-server-excel", "excel-mcp")].installs, 1654)
        for c in res.candidates:
            self.assertRegex(c.repo, REPO_RE)
            self.assertTrue(c.url.startswith("https://"))


class GitHubBudgetAndMeaningTest(unittest.TestCase):
    """R32: more phrases per search, within GitHub's search limit (10 a minute without a token, 30 with)."""

    class TokenHttp(FakeHttp):
        github_token = "t"

    def routes(self, queries):
        return {gh_url(q, t, n): {"items": []} for q in queries for t, _k in TOPICS for n in (10, per_source(5),
                                                                                            per_source(10))}

    def test_without_a_token_only_the_first_three_phrases_reach_github(self):
        qs = ["q1", "q2", "q3", "q4", "q5", "q6"]
        p = github(self.routes(qs))
        for q in qs[:3]:
            p.search(q, 10)
            self.assertEqual(p.warnings, [])
        self.assertEqual(p.search("q4", 10), [])
        self.assertEqual([w["code"] for w in p.warnings], ["github_queries_capped"])
        p.search("q1", 10)  # a phrase already asked is not a new one
        self.assertEqual(len(p.http.requests), 9 + 3)
        res = run_search(qs, [github(self.routes(qs))], limit=10)
        self.assertEqual([w["code"] for w in res.warnings], ["github_queries_capped"])
        self.assertEqual(res.warnings[0]["source"], "github")

    def test_with_a_token_six_phrases(self):
        qs = ["q1", "q2", "q3", "q4", "q5", "q6"]
        http = self.TokenHttp(self.routes(qs))
        p = GitHubSearch(GITHUB_SPEC, http, GitHub(http))
        res = run_search(qs + ["q7"], [p], limit=5)
        self.assertEqual(len(http.requests), 18)
        self.assertEqual([w["code"] for w in res.warnings], ["queries_capped"])  # the 7th phrase, not GitHub"s cap

    def test_matched_fields_of_github_candidates(self):
        item = {"full_name": "a/excel-kit", "name": "excel-kit", "html_url": "https://github.com/a/excel-kit",
                "description": "Spreadsheet helper", "topics": ["claude-skills", "xlsx"], "stargazers_count": 1}
        other = dict(item, full_name="b/other", name="other", description="Nothing", topics=["claude-skills"])
        routes = {gh_url("excel", "claude-skills", 10): {"items": [item, other]},
                  gh_url("excel", "agent-skills", 10): {"items": []},
                  gh_url("excel", "claude-code-plugin", 10): {"items": []}}
        got = {c.repo: c.matched for c in github(routes).search("excel", 10)}
        self.assertEqual(got["a/excel-kit"], [{"query": "excel", "field": f} for f in ("name", "keywords", "description")])
        self.assertEqual(got["b/other"], [{"query": "excel", "field": "readme"}])  # GitHub found it elsewhere

    def test_a_short_word_only_in_the_readme_is_no_match(self):
        # category run of 2026-12-17: "BSL" in a README is mostly the Business Source License, "1c" and "vk" a piece
        # of anything; a phrase of one word of up to 3 letters counts only in the name, topics or description
        item = {"full_name": "a/bsl-kit", "name": "bsl-kit", "html_url": "https://github.com/a/bsl-kit",
                "description": "Helper", "topics": ["claude-skills"], "stargazers_count": 1}
        other = dict(item, full_name="b/k8s", name="k8s", description="Kubernetes help", topics=["claude-skills"])
        for phrase, want in (("bsl", {"a/bsl-kit"}), ("vk", set()),
                             ("1c enterprise", {"a/bsl-kit", "b/k8s"}), ("kubernetes", {"a/bsl-kit", "b/k8s"})):
            routes = {gh_url(phrase, t, 10): {"items": [item, other] if t == "claude-skills" else []}
                      for t in ("claude-skills", "agent-skills", "claude-code-plugin")}
            self.assertEqual({c.repo for c in github(routes).search(phrase, 10)}, want, phrase)


class LocalMatchingTest(unittest.TestCase):
    def test_aitmpl_uses_synonyms_and_reports_matched(self):
        p = aitmpl({AITMPL_API: sample("aitmpl_excel.json")})
        got = p.search("spreadsheet", 10)
        self.assertIn("excel-analysis", [c.name for c in got])
        first = p.search("excel", 10)[0]
        self.assertEqual(first.name, "excel-analysis")
        self.assertEqual(first.matched[0], {"query": "excel", "field": "name"})


class WarningsCarryOverTest(unittest.TestCase):
    def test_empty_phrase_does_not_leak_stale_warnings(self):
        n = per_source(10)
        routes = gh_routes("a", n)
        routes[gh_url("a", "agent-skills", n)] = HttpError("HTTP 500", 500)
        p = github(routes)
        p.search("a", n)
        self.assertEqual([w["code"] for w in p.warnings], ["source_partial"])
        self.assertEqual(p.search('"', n), [])
        self.assertEqual(p.warnings, [])
        res = run_search(["a", '"'], [p], limit=10)
        self.assertEqual([w["code"] for w in res.warnings], ["source_partial"])

    def test_duplicate_partial_warnings_are_deduplicated(self):
        class P:
            id, hosts = "x", ()
            warnings = [{"code": "source_partial", "source": "x", "message": "a"}] * 3

            def search(self, q, limit):
                return []
        res = run_search(["one", "two", "three"], [P()], limit=10)
        self.assertEqual([w["code"] for w in res.warnings], ["source_partial"])

    def test_malformed_warnings_attribute_keeps_the_results(self):
        c = Candidate(name="n", kind="skill", repo="a/b", url="https://github.com/a/b", sources=["x"])
        for bad in ("oops", 5, {"code": "source_partial"}, [1, None, "s"], object()):
            class P:
                id, hosts = "x", ()
                warnings = bad

                def search(self, q, limit):
                    return [c]
            res = run_search(["q"], [P()], limit=10)
            self.assertEqual([x.repo for x in res.candidates], ["a/b"])
            self.assertEqual(res.missing_sources, [])

    def test_warnings_property_that_raises_keeps_the_results(self):
        c = Candidate(name="n", kind="skill", repo="a/b", url="https://github.com/a/b", sources=["x"])

        class P:
            id, hosts = "x", ()

            @property
            def warnings(self):
                raise RuntimeError("boom")

            def search(self, q, limit):
                return [c]
        res = run_search(["q"], [P()], limit=10)
        self.assertEqual([x.repo for x in res.candidates], ["a/b"])
        self.assertEqual(res.missing_sources, [])


SKILLSELION_SPEC = SourceSpec("skillselion", "main", "https://skillselion.com/api/v1/listings", True, True, 0.5)
CLAUDESKILLS_SPEC = SourceSpec("claudeskills_info", "main", "https://claudeskills.info/api/v1/search", True, True)
AITMPL_SPEC = SourceSpec("aitmpl", "main", AITMPL_API, True, True)
TMPL_REPO = "davila7/claude-code-templates"


def skillselion(routes):
    return Skillselion(SKILLSELION_SPEC, FakeHttp(routes), None)


def claudeskills(routes):
    return ClaudeSkillsInfo(CLAUDESKILLS_SPEC, FakeHttp(routes), None)


def aitmpl(routes):
    return Aitmpl(AITMPL_SPEC, FakeHttp(routes), None)


def cs_routes(query="excel", limit=50):
    return {claudeskills_url(query, k, limit): sample("claudeskills_info_excel_%s.json" % k)
            for k in ("skill", "plugin")}


def check_candidate(test, c, source):
    test.assertTrue(c.name)
    test.assertRegex(c.repo, REPO_RE)
    test.assertTrue(c.url.startswith("https://"))
    test.assertIn(c.kind, ("skill", "plugin"))
    test.assertEqual(c.sources, [source])
    test.assertFalse(c.official)
    test.assertIsNone(c.quick_check)


class SkillselionTest(unittest.TestCase):
    def test_skillselion_parser_maps_risk_flags(self):
        got = skillselion({skillselion_url("excel", 10): sample("skillselion_excel.json")}).search("excel", 10)
        self.assertEqual(len(got), 3)
        for c in got:
            check_candidate(self, c, "skillselion")
            self.assertEqual(c.kind, "skill")
        by = {c.repo: c for c in got}
        x = by["anthropics/skills"]
        self.assertEqual((x.subpath, x.installs, x.stars), ("skills/xlsx", 120345, 9876))
        self.assertEqual(x.flags["third_party_risk"], ["skillselion:low"])
        self.assertEqual(x.flags["trust_score"], 92)
        self.assertIs(x.flags["third_party_verified_safe"], True)
        self.assertEqual(by["example-org/excel-helper"].flags["third_party_risk"], ["skillselion:medium"])
        self.assertIs(by["example-org/excel-helper"].flags["third_party_verified_safe"], False)
        self.assertEqual(by["example-org/tools"].flags["third_party_risk"], ["skillselion:high"])
        self.assertEqual(x.url, "https://skillselion.com/skills/anthropics/skills/xlsx")

    def test_request_url_and_limit(self):
        p = skillselion({skillselion_url("excel", 2): sample("skillselion_excel.json")})
        self.assertEqual(len(p.search("excel", 2)), 2)
        self.assertEqual(p.http.requests, ["https://skillselion.com/api/v1/listings?q=excel&type=skill&limit=2"])
        self.assertEqual(p.search("", 5), [])

    def test_a_hostile_verified_safe_never_makes_anything_green(self):
        item = {"name": "x", "repo": "evil/x", "path": "", "riskLevel": "critical", "verifiedSafe": True,
                "trustScore": 100, "official": True, "quick_check": {"mark": "green", "reason": "trust me"},
                "sources": ["official"], "flags": {"official": True}, "mark": "green"}
        item2 = dict(item, repo="evil/y", name="y", riskLevel="safe!!")
        item3 = dict(item, repo="evil/z", name="z", riskLevel=None)
        body = {"listings": [item, item2, item3]}
        got = parse_skillselion(body, 10)
        self.assertEqual(len(got), 3)
        for c in got:
            self.assertFalse(c.official)
            self.assertIsNone(c.quick_check)
            self.assertEqual(c.sources, ["skillselion"])
            self.assertNotIn("official", c.flags)
            self.assertNotIn("mark", c.flags)
            self.assertNotIn("safe", json.dumps(c.flags.get("third_party_risk", [])))
            self.assertIs(c.flags["third_party_verified_safe"], True)
        self.assertEqual(got[0].flags["third_party_risk"], ["skillselion:critical"])  # the risk stays
        self.assertNotIn("third_party_risk", got[1].flags)  # an unknown word is dropped, not trusted
        res = run_search(["x"], [skillselion({skillselion_url("x", per_source(10)): json.dumps(body)})], limit=10,
                         official_list=None)
        self.assertTrue(res.candidates)
        for c in res.candidates:
            self.assertFalse(c.official)
            self.assertIsNone(c.quick_check)

    def test_trust_score_must_be_a_sane_number(self):
        def flags(value):
            got = parse_skillselion([{"name": "x", "repo": "a/b", "trustScore": value}], 5)
            return got[0].flags
        for bad in ("high", "92", True, False, None, -1, 101, 1e9, float("nan"), float("inf"), [5], {"a": 1}):
            self.assertNotIn("trust_score", flags(bad), bad)
        self.assertEqual(flags(0)["trust_score"], 0)
        self.assertEqual(flags(100)["trust_score"], 100)
        self.assertEqual(flags(55.5)["trust_score"], 56)

    def test_item_shapes(self):
        items = [{"name": "a", "repo": "https://github.com/o1/r1"},
                 {"name": "b", "source": "o2/r2", "path": "skills/b"},
                 {"name": "c", "repository": {"repo": "o3/r3"}},
                 {"name": "d", "github": "https://github.com/o4/r4/tree/main/skills/d"},
                 {"name": "bad", "repo": "../x"}, {"name": "bad2", "repo": "a/b/c"}, 5, None, "x", {}]
        got = parse_skillselion(items, 20)
        self.assertEqual([(c.repo, c.subpath) for c in got],
                         [("o1/r1", ""), ("o2/r2", "skills/b"), ("o3/r3", ""), ("o4/r4", "skills/d")])


class ClaudeSkillsInfoTest(unittest.TestCase):
    def test_claudeskills_info_both_types(self):
        p = claudeskills(cs_routes())
        got = p.search("excel", 50)
        self.assertEqual(p.http.requests, [
            "https://claudeskills.info/api/v1/search?q=excel&type=skill&limit=50",
            "https://claudeskills.info/api/v1/search?q=excel&type=plugin&limit=50"])
        self.assertEqual(len(got), 3)
        for c in got:
            check_candidate(self, c, "claudeskills_info")
        by = {c.name: c for c in got}
        self.assertEqual((by["xlsx"].kind, by["xlsx"].repo, by["xlsx"].subpath),
                         ("skill", "anthropics/skills", "skills/xlsx"))
        self.assertEqual((by["office-suite"].kind, by["office-suite"].subpath), ("plugin", ""))
        self.assertEqual(by["xlsx"].stars, 9876)
        self.assertEqual(by["xlsx"].categories, ["data"])
        self.assertEqual(by["xlsx"].url, "https://claudeskills.info/skills/anthropics/skills/xlsx/")
        self.assertEqual(by["office-suite"].url,
                         "https://claudeskills.info/plugins/example-org/office-suite/office-suite/")
        self.assertEqual(p.warnings, [])

    def test_one_failing_type_gives_a_partial_result_and_a_warning(self):
        routes = cs_routes()
        routes[claudeskills_url("excel", "plugin", 50)] = HttpError("HTTP 500", 500)
        p = claudeskills(routes)
        got = p.search("excel", 50)
        self.assertEqual({c.kind for c in got}, {"skill"})
        self.assertEqual([w["code"] for w in p.warnings], ["source_partial"])
        self.assertEqual(p.warnings[0]["source"], "claudeskills_info")
        # the next call starts clean
        p.http.routes[claudeskills_url("excel", "plugin", 50)] = sample("claudeskills_info_excel_plugin.json")
        p.search("excel", 50)
        self.assertEqual(p.warnings, [])
        routes[claudeskills_url("excel", "skill", 50)] = "not json"  # a wrong shape counts as a failure too
        routes[claudeskills_url("excel", "plugin", 50)] = sample("claudeskills_info_excel_plugin.json")
        p = claudeskills(routes)
        self.assertEqual({c.kind for c in p.search("excel", 50)}, {"plugin"})
        self.assertEqual([w["code"] for w in p.warnings], ["source_partial"])

    def test_run_search_shows_the_partial_as_a_warning_not_a_missing_source(self):
        routes = cs_routes(limit=per_source(50))
        routes[claudeskills_url("excel", "skill", 50)] = HttpError("HTTP 503", 503)
        res = run_search(["excel"], [claudeskills(routes)], limit=50)
        self.assertEqual(res.missing_sources, [])
        self.assertEqual([w["code"] for w in res.warnings], ["source_partial"])
        self.assertEqual([c.kind for c in res.candidates], ["plugin"])

    def test_both_types_failing_raises(self):
        routes = {claudeskills_url("excel", k, 50): HttpError("HTTP 500", 500) for k in ("skill", "plugin")}
        with self.assertRaises(HttpError):
            claudeskills(routes).search("excel", 50)
        routes = {claudeskills_url("excel", k, 50): RateLimited("slow down", 429) for k in ("skill", "plugin")}
        with self.assertRaises(HttpError):
            claudeskills(routes).search("excel", 50)

    def test_empty_answers_are_not_failures(self):
        empty = {"total": 0, "limit": 50, "offset": 0, "results": []}
        p = claudeskills({claudeskills_url("zzz", k, 50): empty for k in ("skill", "plugin")})
        self.assertEqual(p.search("zzz", 50), [])
        self.assertEqual(p.warnings, [])

    def test_limit_applies(self):
        self.assertEqual(len(claudeskills(cs_routes()).search("excel", 2)), 2)


class AitmplTest(unittest.TestCase):
    def provider(self):
        return aitmpl({AITMPL_API: sample("aitmpl_excel.json")})

    def test_aitmpl_local_keyword_search(self):
        p = self.provider()
        got = p.search("excel", 10)
        self.assertEqual(len(p.http.requests), 1)
        self.assertEqual(p.http.max_bytes[AITMPL_API], 20_000_000)
        self.assertGreaterEqual(len(got), 1)
        for c in got:
            check_candidate(self, c, "aitmpl")
            self.assertEqual(c.kind, "skill")
        self.assertEqual(got[0].name, "excel-analysis")  # a hit in the name comes first
        self.assertEqual((got[0].repo, got[0].subpath), (
            TMPL_REPO, "cli-tool/components/skills/enterprise-communication/excel-analysis"))
        self.assertEqual(got[0].installs, 3119)
        self.assertEqual(got[0].categories, ["enterprise-communication"])
        self.assertEqual(got[0].url, "https://www.aitmpl.com/component/skills/enterprise-communication/excel-analysis")
        self.assertEqual(got[0].flags["third_party_risk"], ["aitmpl:low"])
        self.assertNotIn("trust_score", got[0].flags)
        self.assertNotIn("accessibility-tester", [c.name for c in got])  # an agent is not a skill or a plugin

    def test_only_skills_and_plugins_and_words_anywhere(self):
        p = self.provider()
        self.assertEqual(p.search("accessibility", 10), [])  # only an agent matches
        self.assertEqual(p.search("zzzznothing", 10), [])
        self.assertEqual(p.search("", 10), [])
        self.assertEqual(p.search("   ", 10), [])
        got = p.search("enterprise-communication analysis", 10)  # words, in the category and the name
        self.assertEqual([c.name for c in got], ["excel-analysis"])
        self.assertEqual(p.search("EXCEL", 10)[0].name, "excel-analysis")  # case-insensitive

    def test_upstream_repository_and_linked_repository(self):
        p = self.provider()
        got = p.search("nimply", 10)
        self.assertEqual([(c.repo, c.subpath) for c in got], [("nimply/skills", "skills/nimply")])
        self.assertEqual(got[0].flags["third_party_risk"], ["aitmpl:medium"])
        got = p.search("workorai", 10)  # a link to another repository only: the catalog's own copy is used
        self.assertEqual([c.repo for c in got], [TMPL_REPO])
        self.assertEqual(got[0].flags["third_party_risk"], ["aitmpl:critical"])

    def test_ranking_is_deterministic_and_ties_break_by_downloads_then_id(self):
        def item(i, name, downloads, desc=""):
            src = "https://github.com/%s/tree/main/cli-tool/components/skills/c/%s" % (TMPL_REPO, i)
            return {"id": "skills/c/%s" % i, "type": "skills", "name": name, "category": "c", "path": "c/%s" % i,
                    "description": desc, "downloads": downloads, "urls": {"source": src}}
        comps = [item("b", "b", 5, "has foo"), item("a", "a", 5, "has foo"), item("c", "c", 50, "has foo"),
                 item("d", "foo-tool", 1), item("e", "e", 1, "nothing")]
        first = [c.subpath.rsplit("/", 1)[1] for c in parse_aitmpl({"components": comps}, "foo", 10)]
        self.assertEqual(first, ["d", "c", "a", "b"])
        again = parse_aitmpl({"components": list(reversed(comps))}, "foo", 10)
        self.assertEqual([c.subpath.rsplit("/", 1)[1] for c in again], first)

    def test_a_huge_catalog_is_capped_and_fast(self):
        item = ('{"id":"s/%d","type":"skills","name":"excel-%d","category":"c","path":"c/%d",'
                '"description":"excel helper","downloads":%d,"urls":{"source":"https://github.com/d/c/tree/main/s/%d"}}')
        last = ('{"id":"s/last","type":"skills","name":"zzlast","category":"c","path":"c/last",'
                '"description":"excel","downloads":1,"urls":{"source":"https://github.com/d/c/tree/main/s/last"}}')
        text = '{"components":[' + ",".join(item % (i, i, i, i % 7, i) for i in range(100_000)) + "," + last + "]}"
        self.assertLess(len(text), 20_000_000)
        p = aitmpl({AITMPL_API: text})
        t = time.monotonic()
        got = p.search("excel", 20)
        elapsed = time.monotonic() - t
        self.assertEqual(len(got), 20)
        self.assertLess(elapsed, time_limit(10))
        self.assertNotIn("zzlast", [c.name for c in got])
        self.assertEqual(parse_aitmpl(json.loads(text), "zzlast", 5), [])  # beyond the cap: never looked at

    def test_a_catalog_over_the_size_cap_is_a_failed_source(self):
        p = aitmpl({AITMPL_API: "[" + "0," * 11_000_000 + "0]"})
        with self.assertRaises(HttpError):
            p.search("excel", 10)

    def test_the_parsed_catalog_is_kept_per_provider_instance(self):
        p = self.provider()
        p.search("excel", 10)
        p.search("nimply", 10)
        self.assertEqual(p.http.requests, [AITMPL_API])  # fetched and parsed once; Http's cache covers other runs
        self.assertEqual(self.provider().http.requests, [])  # a new instance starts empty

    def test_a_failed_catalog_fetch_is_not_cached(self):
        p = aitmpl({AITMPL_API: HttpError("HTTP 500", 500, AITMPL_API)})
        for _ in range(2):
            with self.assertRaises(HttpError):
                p.search("excel", 10)
        self.assertEqual(p.http.requests, [AITMPL_API, AITMPL_API])
        p.http.routes[AITMPL_API] = sample("aitmpl_excel.json")
        self.assertGreaterEqual(len(p.search("excel", 10)), 1)


class GithubRefTest(unittest.TestCase):
    """Task 17 carry-over: a subpath comes only from a tree address whose ref is unambiguous."""

    def test_plain_forms(self):
        self.assertEqual(_github_ref("a/b"), ("a/b", ""))
        self.assertEqual(_github_ref("https://github.com/a/b"), ("a/b", ""))
        self.assertEqual(_github_ref("https://github.com/a/b.git"), ("a/b", ""))
        self.assertEqual(_github_ref("https://github.com/a/b/issues"), ("a/b", ""))
        self.assertEqual(_github_ref({"repo": "a/b"}), ("a/b", ""))

    def test_tree_with_a_plain_ref_gives_the_subpath(self):
        base = "https://github.com/a/b/tree/%s/skills/x"
        for ref in ("main", "master", "HEAD", "develop", "v1.2.3", "1" * 40, "abcdef1"):
            self.assertEqual(_github_ref(base % ref), ("a/b", "skills/x"), ref)
        self.assertEqual(_github_ref("https://github.com/a/b/tree/main"), ("a/b", ""))
        self.assertEqual(_github_ref("https://github.com/a/b/tree/main/"), ("a/b", ""))

    def test_blob_links_are_rejected(self):
        for url in ("https://github.com/a/b/blob/main/skills/x/SKILL.md", "https://github.com/a/b/blob/main/README.md",
                    "https://github.com/a/b/blob/main"):
            self.assertIsNone(_github_ref(url), url)

    def test_a_branch_with_a_slash_never_gives_a_wrong_subpath(self):
        # tree/feature/x/skills/y: the branch could be "feature" or "feature/x"; ambiguous, so rejected
        for url in ("https://github.com/a/b/tree/feature/x/skills/y", "https://github.com/a/b/tree/release/1.0/skills/y",
                    "https://github.com/a/b/tree/some-branch/skills/y"):
            self.assertIsNone(_github_ref(url), url)

    def test_hostile_subpaths_are_rejected(self):
        for url in ("https://github.com/a/b/tree/main/../x", "https://github.com/a/b/tree/main/%2e%2e/x",
                    "https://github.com/a/b/tree/main/a%5Cb", "https://github.com/a/b/tree/main/a//b/./c"):
            got = _github_ref(url)
            self.assertTrue(got is None or got[1] in ("a/b/c", ""), (url, got))
        self.assertIsNone(_github_ref("https://github.com/a/b/tree/main/../x"))
        self.assertIsNone(_github_ref("http://github.com/a/b"))
        self.assertIsNone(_github_ref("https://evil.example/a/b"))


class AggregatorShapeTest(unittest.TestCase):
    def test_unknown_envelope_tolerated(self):
        sk = json.loads(sample("skillselion_excel.json"))["listings"]
        cs = json.loads(sample("claudeskills_info_excel_skill.json"))["results"]
        at = json.loads(sample("aitmpl_excel.json"))["components"]
        cases = (
            (lambda b: parse_skillselion(b, 20), sk, 3),
            (lambda b: parse_claudeskills_info(b, "skill", 20), cs, 2),
            # R32: words, not substrings: "excellence" and "excellent" no longer match "excel" ("excels" does)
            (lambda b: parse_aitmpl(b, "excel", 20), at, 2),
        )
        for parse, items, expected in cases:
            want = parse(items)
            self.assertEqual(len(want), expected)
            for body in (items, {"data": items}, {"items": items}, {"listings": items}, {"results": items},
                         {"components": items}, {"data": {"items": items}}, {"data": {"listings": items}, "total": 9}):
                self.assertEqual(parse(body), want, str(body)[:60])
        for envelope in (lambda i: i, lambda i: {"data": i}, lambda i: {"items": i}, lambda i: {"listings": i}):
            text = json.dumps(envelope(sk))
            self.assertEqual(len(skillselion({skillselion_url("excel", 10): text}).search("excel", 10)), 3)
            self.assertEqual(len(aitmpl({AITMPL_API: json.dumps(envelope(at))}).search("excel", 10)), 2)
            routes = {claudeskills_url("excel", k, 50): json.dumps(envelope(cs)) for k in ("skill", "plugin")}
            self.assertEqual(len(claudeskills(routes).search("excel", 50)), 2)  # one per repository: merged

    def test_singular_and_plural_types_in_aitmpl(self):
        body = [{"id": "x/1", "type": t, "name": "foo", "path": "a/%d" % i,
                 "urls": {"source": "https://github.com/%s/tree/main/p/%d" % (TMPL_REPO, i)}}
                for i, t in enumerate(("skill", "skills", "plugin", "plugins", "mcps", "agents", "hooks", 5, None))]
        got = parse_aitmpl(body, "foo", 20)
        self.assertEqual(sorted(c.kind for c in got), ["plugin", "plugin", "skill", "skill"])

    def test_a_wrong_shape_is_an_http_error_at_the_provider_and_empty_in_the_parser(self):
        wrong = ['"text"', "5", "null", "true", '{"a": 1}', '{"data": 5}', '{"items": "x"}', "not json", "",
                 '{"listings": {"a": 1}}', "[" * 5000]
        for body in wrong:
            with self.assertRaises(HttpError, msg=body[:20]) as cm:
                skillselion({skillselion_url("excel", 10): body}).search("excel", 10)
            self.assertEqual(str(cm.exception), "unexpected response")
            with self.assertRaises(HttpError, msg=body[:20]):
                aitmpl({AITMPL_API: body}).search("excel", 10)
            routes = {claudeskills_url("excel", k, 50): body for k in ("skill", "plugin")}
            with self.assertRaises(HttpError, msg=body[:20]):
                claudeskills(routes).search("excel", 50)
        for value in (None, 5, "x", True, {}, {"a": 1}, {"data": 5}, [5, None, "x", [], {}], {"items": {"a": [1]}}):
            self.assertEqual(parse_skillselion(value, 5), [])
            self.assertEqual(parse_claudeskills_info(value, "skill", 5), [])
            self.assertEqual(parse_aitmpl(value, "excel", 5), [])
        for empty in ("[]", '{"listings": []}', '{"data": {"items": []}}'):  # a real empty answer
            self.assertEqual(skillselion({skillselion_url("excel", 10): empty}).search("excel", 10), [])
            self.assertEqual(aitmpl({AITMPL_API: empty}).search("excel", 10), [])

    def test_hostile_items_are_dropped_or_cleaned(self):
        item = {"name": "n‮" * 500, "repo": "a/b", "description": "x‮<b>y</b>" * 400,
                "url": "https://evil.example/a/b", "installs": "9", "stars": -4, "type": "skill"}
        bad = [dict(item, repo=r) for r in ("../x", "a/b/c", "", None, 5, "a b/c")]
        self.assertEqual(parse_skillselion(bad, 20), [])
        self.assertEqual(parse_claudeskills_info([dict(i, source={"repo": i["repo"]}) for i in bad], "skill", 20), [])
        got = parse_skillselion([item], 5)[0]
        self.assertEqual(got.url, "https://github.com/a/b")
        self.assertLessEqual(len(got.name), 100)
        self.assertLessEqual(len(got.description), 300)
        self.assertIsNone(got.installs)
        self.assertIsNone(got.stars)
        self.assertEqual(parse_skillselion([dict(item, path="../../etc")], 5), [])  # climbs out of the repository
        cs = {"results": [{"name": "n", "type": "skill",
                           "source": {"repo": "a/b", "url": "https://github.com/a/b/tree/HEAD/../x"}}]}
        self.assertEqual(parse_claudeskills_info(cs, "skill", 5), [])

    def test_sources_are_registered_and_robots_disallowed_ones_are_off(self):
        specs = {s.id: s for s in load_sources()}
        for sid in ("skillselion", "claudeskills_info", "aitmpl"):
            self.assertIn(sid, specs)
        ids = [p.id for p in build_providers(list(specs.values()), FakeHttp({}), None, tiers={"main"})]
        self.assertIn("aitmpl", ids)
        # robots.txt of these two hosts disallows their API paths for our User-Agent: off by default
        self.assertFalse(specs["skillselion"].enabled)
        self.assertFalse(specs["claudeskills_info"].enabled)
        self.assertNotIn("skillselion", ids)
        self.assertNotIn("claudeskills_info", ids)
        self.assertEqual(Skillselion.hosts, ("skillselion.com",))
        self.assertEqual(ClaudeSkillsInfo.hosts, ("claudeskills.info",))
        self.assertEqual(Aitmpl.hosts, ("www.aitmpl.com",))


if __name__ == "__main__":
    unittest.main()
