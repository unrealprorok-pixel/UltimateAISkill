"""R49/R50: the popularity floor of a list (soft).

A non-official candidate is "proven" when ANY holds: at least 20 installs (from any source, the largest after the
merge), at least 5 stars of its own repository (an aggregator repository's stars do not count: a community
marketplace or curated list of data/sources.json, ``verdict.is_aggregator``), or at least one curated-list entry.
Official candidates are always shown.  A candidate whose own repository's stars are not known yet is settled by
the quick check (meta's repository stars) when it is in the quick-checked set; still unknown means not proven.

``candidates[]`` holds the proven ones only; ``hidden_unproven`` counts the others and ``unproven[]`` lists them
(ranked, at most 20, not quick-checked).  Quick checks go to proven or unknown candidates only, in rank order.
The category search uses the same floor.  ``meta`` says ``proven`` too, from what it knows."""
import json
import sys
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from unittest import mock

from tests.helpers import GH_API, SCRIPTS, FakeHttp, github_routes, load_cli, run_cli_inproc, skills_sh_listed, temp_uas_home

sys.path.insert(0, str(SCRIPTS))
from uaslib import categories, popularity  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.meta import quick_check  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.official import load_official  # noqa: E402
from uaslib.search import MAX_UNPROVEN, finish, run_search  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
AGGREGATOR = "anthropics/claude-plugins-community"  # a community marketplace in data/sources.json


def cand(repo, **kw):
    kw.setdefault("name", repo.split("/")[1])
    kw.setdefault("kind", "skill")
    kw.setdefault("sources", ["p"])
    return Candidate(repo=repo, **kw)


class Fake:
    hosts = ()

    def __init__(self, cands, pid="p"):
        self.id, self.cands = pid, cands

    def search(self, query, limit):
        return [replace(c, sources=[self.id]) for c in self.cands]


def search(cands, **kw):
    kw.setdefault("official_list", load_official())
    return run_search(["x"], [Fake(cands)], now=NOW, **kw)


class RuleTest(unittest.TestCase):
    def state(self, **kw):
        return popularity.proven(owner=kw.pop("owner", "acme"), repo=kw.pop("repo", "xl"), **kw)

    def test_constants_in_one_place(self):
        self.assertEqual((popularity.PROVEN_MIN_INSTALLS, popularity.PROVEN_MIN_STARS), (20, 5))

    def test_installs(self):
        self.assertIs(self.state(installs=19, stars=0), False)
        self.assertIs(self.state(installs=20, stars=0), True)
        self.assertIs(self.state(installs=20, stars=None), True)

    def test_stars_of_its_own_repository(self):
        self.assertIs(self.state(stars=4), False)
        self.assertIs(self.state(stars=5), True)
        self.assertIs(self.state(stars=None), None)  # not known yet: the quick check can settle it
        self.assertIs(self.state(installs=5, stars=None), None)

    def test_aggregator_stars_do_not_count(self):
        owner, repo = AGGREGATOR.split("/")
        self.assertIs(self.state(owner=owner, repo=repo, stars=100_000), False)
        self.assertIs(self.state(owner=owner, repo=repo, stars=None), False)  # its stars can never settle it
        self.assertIs(self.state(owner=owner, repo=repo, stars=100_000, installs=20), True)

    def test_curated_and_official(self):
        self.assertIs(self.state(stars=0, curated=True), True)
        self.assertIs(self.state(stars=0, official=True), True)
        self.assertIs(popularity.proven(owner="", repo="", official=True), True)
        self.assertIs(popularity.proven(owner="", repo=""), False)

    def test_odd_counts_are_unknown_not_proven(self):
        for bad in (True, -5, "100", 3.5):
            self.assertIs(self.state(installs=bad, stars=0), False)
            self.assertIs(self.state(stars=bad), None)


class SearchFloorTest(unittest.TestCase):
    def test_only_proven_ones_are_shown_and_the_rest_are_listed(self):
        cands = [cand("a/installs", installs=500), cand("a/stars", stars=10), cand("a/curated", stars=0),
                 cand("a/few", installs=3, stars=1), cand("%s" % AGGREGATOR, stars=90_000),
                 cand("a/unknown"), cand("anthropics/skills", name="xlsx")]
        with mock.patch("uaslib.search._apply_curated", lambda cs, cur: [c.flags.__setitem__("curated", ["l"])
                                                                         for c in cs if c.repo == "a/curated"]):
            res = search(cands)
        self.assertEqual({c.repo for c in res.candidates},
                         {"a/installs", "a/stars", "a/curated", "anthropics/skills"})
        self.assertEqual(res.hidden_unproven, 3)
        self.assertEqual({c.repo for c in res.unproven}, {"a/few", AGGREGATOR, "a/unknown"})
        self.assertTrue(all(c.quick_check is None for c in res.unproven))

    def test_the_unproven_list_is_ranked_and_capped(self):
        cands = [cand("a/u%02d" % i, stars=0, installs=i % 20) for i in range(30)]
        res = search(cands, limit=10)
        self.assertEqual(res.candidates, [])
        self.assertEqual(res.hidden_unproven, 30)
        self.assertEqual(len(res.unproven), MAX_UNPROVEN)
        self.assertEqual(MAX_UNPROVEN, 20)
        self.assertEqual([c.repo for c in res.unproven][:3], ["a/u19", "a/u18", "a/u17"])  # by score

    def test_unknown_ones_are_settled_by_the_quick_check(self):
        stars = {"a/up": 50, "a/down": 2, "a/none": None}
        seen = []

        def fn(c):
            seen.append(c.repo)
            return {"mark": "green", "reason": "ok", "repo": {"stars": stars[c.repo]}, "proven": False}
        res = search([cand("a/up"), cand("a/down"), cand("a/none"), cand("a/zlater")], quick_check=3,
                     quick_check_fn=fn)
        self.assertEqual(seen, ["a/down", "a/none", "a/up"])  # rank order (ties by name)
        self.assertEqual([c.repo for c in res.candidates], ["a/up"])
        self.assertEqual(res.candidates[0].stars, 50)
        self.assertEqual({c.repo for c in res.unproven}, {"a/down", "a/none", "a/zlater"})

    def test_quick_checks_go_to_proven_or_unknown_only_in_rank_order(self):
        seen = []

        def fn(c):
            seen.append(c.repo)
            return {"mark": "green", "reason": "ok", "repo": {"stars": 9}}
        cands = [cand("a/known-low", installs=19, stars=4),
                 cand("a/proven", installs=20), cand("a/unknown")]
        res = search(cands, quick_check=5, quick_check_fn=fn)
        self.assertNotIn("a/known-low", seen)
        self.assertEqual(sorted(seen), ["a/proven", "a/unknown"])
        self.assertEqual([c.repo for c in res.unproven], ["a/known-low"])

    def test_red_ones_stay_hidden_in_a_category_list(self):
        def fn(c):
            return {"mark": "red", "reason": "bad", "repo": {"stars": 50}}
        res = finish([cand("a/red", stars=50, installs=1), cand("a/ok", stars=50)], now=NOW, limit=10,
                     quick_check=1, quick_check_fn=fn, hide_red=True)
        self.assertEqual(res.hidden_red, 1)
        self.assertEqual([c.repo for c in res.candidates], ["a/ok"])

    # review F2: the quick checks must end up on the candidates that are shown
    def floor_case(self):
        """10 name matches whose own stars are unknown (they turn out unproven: 1 star) ranked before 10 proven
        keyword matches: the reviewer's scenario."""
        name = [{"query": "excel", "field": "name"}]
        keywords = [{"query": "excel", "field": "keywords"}]
        return ([cand("newbie%d/excel-%d" % (i, i), matched=name) for i in range(10)]
                + [cand("known%d/sheet-%d" % (i, i), installs=500 + i, matched=keywords) for i in range(10)])

    def checker(self, seen, mark="green", stars=1):
        def fn(c):
            seen.append(c.repo)
            return {"mark": mark(c) if callable(mark) else mark, "reason": "ok", "repo": {"stars": stars}}
        return fn

    def test_checks_go_on_until_the_shown_ones_carry_a_mark(self):
        seen = []
        res = finish(self.floor_case(), now=NOW, limit=10, quick_check=10, quick_check_fn=self.checker(seen),
                     hide_red=True, quick_check_budget=30)
        self.assertEqual(len(res.candidates), 10)
        self.assertTrue(all(c.repo.startswith("known") for c in res.candidates))
        self.assertTrue(all(c.quick_check is not None for c in res.candidates), [c.repo for c in res.candidates])
        self.assertEqual(len(seen), 20)  # the 10 unknown ones first (rank order), then the 10 shown
        self.assertEqual(res.hidden_unproven, 10)
        self.assertEqual([w["code"] for w in res.warnings], [])

    def test_the_budget_still_caps_them_and_a_warning_says_so(self):
        seen = []
        res = finish(self.floor_case(), now=NOW, limit=10, quick_check=10, quick_check_fn=self.checker(seen),
                     hide_red=True, quick_check_budget=12)
        self.assertEqual(len(seen), 12)
        self.assertEqual(sum(c.quick_check is not None for c in res.candidates), 2)
        (w,) = [w for w in res.warnings if w["code"] == "quick_check_unfinished"]
        self.assertIn("8 of the first 10", w["message"])

    def test_five_shown_need_no_more_than_their_own_checks_past_the_hidden(self):
        seen = []
        res = finish(self.floor_case(), now=NOW, limit=10, quick_check=5, quick_check_fn=self.checker(seen),
                     quick_check_budget=30)
        self.assertEqual(len(seen), 15)  # the 10 unknown ones ranked above, then the first 5 shown
        self.assertEqual([c.quick_check is not None for c in res.candidates], [True] * 5 + [False] * 5)
        self.assertEqual(res.warnings, [])

    def test_a_hidden_red_one_is_replaced_by_the_next(self):
        seen = []
        cands = [cand("a/p%d" % i, installs=100 - i) for i in range(4)]
        res = finish(cands, now=NOW, limit=10, quick_check=2, hide_red=True, quick_check_budget=12,
                     quick_check_fn=self.checker(seen, mark=lambda c: "red" if c.repo == "a/p0" else "green"))
        self.assertEqual(seen, ["a/p0", "a/p1", "a/p2"])
        self.assertEqual([(c.repo, c.quick_check is not None) for c in res.candidates],
                         [("a/p1", True), ("a/p2", True), ("a/p3", False)])
        self.assertEqual(res.hidden_red, 1)

    def test_without_a_budget_the_count_is_the_budget(self):
        seen = []
        res = finish(self.floor_case(), now=NOW, limit=10, quick_check=10, quick_check_fn=self.checker(seen))
        self.assertEqual(len(seen), 10)
        self.assertIn("quick_check_unfinished", [w["code"] for w in res.warnings])

    def test_without_the_floor_nothing_is_hidden(self):
        res = finish([cand("a/unknown")], now=NOW, limit=10, floor=False)
        self.assertEqual([c.repo for c in res.candidates], ["a/unknown"])
        self.assertEqual((res.hidden_unproven, res.unproven), (0, []))


class CategoryFloorTest(unittest.TestCase):
    def test_the_category_search_uses_the_same_floor(self):
        sub = categories.find_subcategory(categories.load_categories(), "office.excel")
        provs = [Fake([cand("a/popular", installs=100), cand("a/new", installs=1, stars=0), cand("a/unknown")],
                      pid="aitmpl")]
        res = categories.category_search(sub, provs, limit=10, quick_check=0, official_list=load_official(),
                                         curated={}, now=NOW)
        self.assertEqual([c.repo for c in res.candidates], ["a/popular"])
        self.assertEqual(res.hidden_unproven, 2)
        self.assertEqual({c.repo for c in res.unproven}, {"a/new", "a/unknown"})


class CliShapeTest(unittest.TestCase):
    def test_search_json_has_the_hidden_count_and_list(self):
        cli = load_cli()
        cands = [cand("a/popular", installs=100), cand("a/new", installs=1, stars=0)]
        with mock.patch.object(cli.finder, "build_providers",
                               side_effect=lambda specs, http, gh, tiers, for_apps=None: [Fake(cands)] if "main" in tiers else []), \
                mock.patch.object(cli, "curated_repos", return_value={}):
            code, out = run_cli_inproc(cli, ["search", "x"], gh=GitHub(FakeHttp({})))
        self.assertEqual(code, 0, out)
        self.assertEqual(set(out) - {"ok"}, {"candidates", "missing_sources", "warnings", "hidden_red",
                                             "hidden_unproven", "unproven", "hidden_other_app",
                                             "other_app", "for_apps", "closing", "closing_after",
                                             "how_to_show"})
        self.assertEqual([c["repo"] for c in out["candidates"]], ["a/popular"])
        self.assertEqual(out["hidden_unproven"], 1)
        self.assertEqual([c["repo"] for c in out["unproven"]], ["a/new"])
        self.assertEqual(out["unproven"][0]["stars"], 0)

    def test_quick_check_5_marks_the_5_shown_within_the_cap(self):
        # review F2, through the CLI: the cap without a token is 12 quick checks
        cli = load_cli()
        name, keywords = [{"query": "x", "field": "name"}], [{"query": "x", "field": "keywords"}]
        cands = ([cand("newbie%d/excel-%d" % (i, i), matched=name) for i in range(6)]
                 + [cand("known%d/sheet-%d" % (i, i), installs=500 + i, matched=keywords) for i in range(10)])
        calls = []

        def fake(target, gh, **kw):
            calls.append(target.repo.full)
            return {"mark": "green", "reason": "ok", "repo": {"stars": 1}}
        with mock.patch.object(cli.finder, "build_providers",
                               side_effect=lambda specs, http, gh, tiers, for_apps=None: [Fake(cands)] if "main" in tiers else []), \
                mock.patch.object(cli, "curated_repos", return_value={}), \
                mock.patch.object(cli.quick, "quick_check", fake), \
                mock.patch.object(cli, "_official_index", return_value={}):
            code, out = run_cli_inproc(cli, ["search", "x", "--app", "claude", "--quick-check", "5"], gh=GitHub(FakeHttp({})))
        self.assertEqual(code, 0, out)
        self.assertEqual(len(calls), 11)  # 6 hidden ones ranked above, then the 5 shown
        self.assertTrue(all(c["quick_check"] for c in out["candidates"][:5]))
        self.assertEqual(out["warnings"], [])


class MetaProvenTest(unittest.TestCase):
    def check(self, owner, repo, stars, installs=None):
        routes = github_routes(owner, repo, {"SKILL.md": "---\nname: xl\ndescription: d\n---\nPlain.\n"})
        routes["%s/repos/%s/%s" % (GH_API, owner, repo)]["stargazers_count"] = stars
        with temp_uas_home():
            if installs is not None:  # the skills.sh count the list read (issue #15)
                skills_sh_listed(owner, repo, repo, installs)
            return quick_check(parse_target("https://github.com/%s/%s" % (owner, repo)), GitHub(FakeHttp(routes)),
                               official_list=load_official(), popular=None, official_marketplace_index={}, now=NOW)

    def test_meta_says_whether_it_is_proven(self):
        self.assertIs(self.check("acme", "xl", 5)["proven"], True)
        self.assertIs(self.check("acme", "xl", 4)["proven"], False)
        self.assertIs(self.check("acme", "xl", 0, installs=25)["proven"], True)
        owner, repo = AGGREGATOR.split("/")
        self.assertIsNone(self.check(owner, repo, 90_000)["proven"])  # its installs are not known (review F6)
        official = quick_check(parse_target("https://github.com/anthropics/skills"),
                               GitHub(FakeHttp(github_routes("anthropics", "skills", {"SKILL.md": "x"}))),
                               official_list=load_official(), popular=None, official_marketplace_index={}, now=NOW)
        self.assertIs(official["proven"], True)
        # a direct link is never hidden: proven only informs what to say about it
        self.assertIn(self.check("acme", "xl", 0)["mark"], ("green", "yellow"))

    # review F6: a skill of a collection is proven only by its own skills.sh installs, so meta looks them up
    def collection_check(self, page, third_party=True, cached=None):
        from tests.helpers import SKILLS_SH
        owner, repo = AGGREGATOR.split("/")
        routes = github_routes(owner, repo, {"skills/xl/SKILL.md": "---\nname: xl\ndescription: d\n---\nPlain.\n"})
        routes["%s/repos/%s/%s" % (GH_API, owner, repo)]["stargazers_count"] = 90_000
        url = "%s/%s/%s/xl" % (SKILLS_SH, owner, repo)
        if page is not None:
            routes[url] = page
        http = FakeHttp(routes)
        with temp_uas_home():
            if cached is not None:
                skills_sh_listed(owner, repo, "xl", cached)
            res = quick_check(parse_target("https://github.com/%s/%s/tree/main/skills/xl" % (owner, repo)),
                              GitHub(http), official_list=load_official(), popular=None, official_marketplace_index={},
                              now=NOW, third_party_http=http if third_party else None)
        return res, [u for u in http.requests if u == url]

    def test_a_collection_skill_with_many_installs_is_proven(self):
        from tests.test_skills_sh_installs import page_html
        from tests.helpers import SKILLS_SH
        owner, repo = AGGREGATOR.split("/")
        res, asked = self.collection_check(page_html("%s/%s/%s/xl" % (SKILLS_SH, owner, repo), 25_000))
        self.assertEqual(len(asked), 1)  # before the fix nothing was asked: an old owner with many stars
        self.assertIs(res["proven"], True)
        self.assertEqual((res["author"]["installs"], res["author"]["state"], res["author"]["aggregator"]),
                         (25_000, "neither", True))  # the installs change no author state of a collection

    def test_a_collection_skill_with_few_installs_is_not_proven(self):
        from tests.test_skills_sh_installs import page_html
        from tests.helpers import SKILLS_SH
        owner, repo = AGGREGATOR.split("/")
        res, _asked = self.collection_check(page_html("%s/%s/%s/xl" % (SKILLS_SH, owner, repo), 3))
        self.assertIs(res["proven"], False)

    def test_a_collection_skill_whose_installs_are_not_known_is_null(self):
        from uaslib.http import HttpError
        for page, third_party in ((HttpError("HTTP 404", 404, "x"), True), (None, False)):
            with self.subTest(third_party=third_party):
                res, _asked = self.collection_check(page, third_party)
                self.assertIsNone(res["proven"])
        res, asked = self.collection_check(None, cached=40)  # what the list read that day
        self.assertEqual((res["proven"], asked), (True, []))

    def test_the_search_quick_check_does_not_ask_for_a_collection_skill(self):
        # in a list a collection's skill is checked only when its merged count already proves it
        from unittest import mock as _mock
        cli = load_cli()
        owner, repo = AGGREGATOR.split("/")
        cands = [cand(AGGREGATOR, subpath="skills/xl", installs=500)]
        seen = []

        def spy(*a, **kw):
            seen.append(kw.get("for_proven"))
            return {"login": owner, "age_days": 2000, "stars": 90_000, "installs": None, "state": "neither"}
        with _mock.patch.object(cli.finder, "build_providers",
                                side_effect=lambda specs, http, gh, tiers, for_apps=None: [Fake(cands)] if "main" in tiers else []), \
                _mock.patch.object(cli, "curated_repos", return_value={}), \
                _mock.patch.object(cli, "_official_index", return_value={}), \
                _mock.patch.object(cli.quick, "author_history", spy):
            routes = github_routes(owner, repo, {"skills/xl/SKILL.md": "---\nname: xl\ndescription: d\n---\nPlain.\n"})
            code, out = run_cli_inproc(cli, ["search", "x", "--quick-check", "1"], gh=GitHub(FakeHttp(routes)))
        self.assertEqual(code, 0, out)
        self.assertEqual(seen, [False])


if __name__ == "__main__":
    unittest.main()
