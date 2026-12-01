"""Task 16: the skills.sh and GitHub providers, against recorded real responses."""
import json
import re
import sys
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS, FakeHttp

sys.path.insert(0, str(SCRIPTS))
from uaslib.github import GitHub  # noqa: E402
from uaslib.http import HttpError, RateLimited  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.search import per_source, run_search  # noqa: E402
from uaslib.search.providers_main import GITHUB_TOPICS, GitHubSearch, SkillsSh, parse_skills_sh, skills_sh_url  # noqa: E402
from uaslib.search.registry import SourceSpec  # noqa: E402

RESPONSES = Path(__file__).resolve().parent / "data" / "responses"
REPO_RE = re.compile(r"^[\w.-]+/[\w.-]+$")
TOPICS = (("claude-skills", "skill"), ("agent-skills", "skill"), ("claude-code-plugin", "plugin"))


def sample(name):
    return (RESPONSES / name).read_text(encoding="utf-8")


def gh_url(query, topic, per_page=10):
    return GitHub.search_repos_url('"%s" topic:%s' % (query, topic), per_page, sort="stars")


def gh_routes(query="excel", per_page=10):
    return {gh_url(query, t, per_page): sample("github_excel_%s.json" % t) for t, _k in TOPICS}


SKILLS_SH_SPEC = SourceSpec("skills_sh", "main", "https://skills.sh/api/search", True, True)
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
        self.assertEqual(skills_sh_url("a b&c=d#x"), "https://skills.sh/api/search?q=a+b%26c%3Dd%23x")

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
        routes = {gh_url("q", "claude-skills", 10): {"items": bad + [item]},
                  gh_url("q", "agent-skills", 10): {"items": []},
                  gh_url("q", "claude-code-plugin", 10): {"items": []}}
        got = github(routes).search("q", 10)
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


if __name__ == "__main__":
    unittest.main()
