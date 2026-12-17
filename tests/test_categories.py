"""Task 21: the category catalog (categories.json), `categories`, and `search --category`."""
import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from tests.helpers import PLUGIN, SCRIPTS, SKILL_DIR, FakeHttp, load_cli, run_cli, run_cli_inproc

sys.path.insert(0, str(SCRIPTS))
from uaslib import categories as cats  # noqa: E402
from uaslib.categories import (  # noqa: E402
    CategoryDataError, category_search, find_group, find_subcategory, load_categories,
)
from uaslib.github import GitHub  # noqa: E402
from uaslib.http import RateLimited  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.scanner import scan  # noqa: E402
from uaslib.search import SearchResult  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
GROUP_IDS = ["lang", "apps", "quality", "devops", "data", "agent", "security", "office", "video", "design",
             "audio", "writing", "marketing", "business", "science", "automation", "ru", "personal"]
SUB_COUNTS = [9, 5, 5, 6, 4, 5, 3, 5, 6, 4, 3, 5, 6, 7, 4, 3, 6, 3]
DATA = SKILL_DIR / "data" / "categories.json"


def cand(repo, cats_=(), **kw):
    kw.setdefault("name", repo.split("/")[-1])
    kw.setdefault("kind", "skill")
    return Candidate(repo=repo, subpath=kw.pop("subpath", ""), categories=list(cats_),
                    sources=kw.pop("sources", ["x"]), **kw)


class Fake:
    def __init__(self, pid, result=(), error=None):
        self.id, self.result, self.error, self.hosts = pid, list(result), error, ()
        self.calls = []

    def search(self, query, limit):
        self.calls.append(query)
        if self.error:
            raise self.error
        return [replace(c, sources=list(c.sources), categories=list(c.categories)) for c in self.result]


class CatalogTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.groups = load_categories()

    def test_18_groups_in_spec_order(self):
        self.assertEqual([g.id for g in self.groups], GROUP_IDS)
        self.assertEqual([len(g.subcategories) for g in self.groups], SUB_COUNTS)
        self.assertEqual(sum(SUB_COUNTS), 89)

    def test_subcategory_ids_unique_and_prefixed(self):
        seen = set()
        for g in self.groups:
            for s in g.subcategories:
                self.assertTrue(s.id.startswith(g.id + "."), s.id)
                self.assertNotIn(s.id, seen)
                seen.add(s.id)
        self.assertEqual(len(seen), 89)

    def test_each_subcategory_has_queries(self):
        for g in self.groups:
            for s in g.subcategories:
                self.assertGreaterEqual(len(s.queries_en), 2, s.id)
                self.assertGreaterEqual(len(s.queries_ru), 1, s.id)
                for q in s.queries_en + s.queries_ru:
                    self.assertTrue(q.strip(), s.id)
                self.assertTrue(s.name_ru and s.name_en, s.id)
                self.assertEqual(set(s.match), {"marketplace_category", "aitmpl", "sickn33", "skills_sh_topic"}, s.id)
                for key, values in s.match.items():
                    self.assertTrue(values and all(isinstance(v, str) and v.strip() for v in values), (s.id, key))

    def test_group_names_and_hints_follow_the_spec(self):
        by = {g.id: g for g in self.groups}
        self.assertEqual(by["lang"].name_ru, "Языки программирования")
        self.assertEqual(by["lang"].hint_ru, "Python, JS/TS, Go, Rust, Java, C#, PHP, 1С")
        self.assertEqual(by["apps"].hint_ru, "фронтенд, бэкенд, мобильные, игры, боты")
        self.assertEqual(by["video"].name_ru, "Видео")
        self.assertEqual(by["video"].hint_ru, "TikTok/Reels/Shorts, монтаж, генерация, анимация")
        self.assertEqual(by["ru"].name_ru, "Для России и СНГ")
        self.assertEqual(by["ru"].hint_ru, "1С, Битрикс, Яндекс, Wildberries/Ozon, VK")
        self.assertEqual(by["personal"].hint_ru, "продуктивность, здоровье, хобби")
        self.assertEqual([s.name_ru for s in by["video"].subcategories], [
            "Короткие видео (TikTok, Reels, Shorts)", "Монтаж", "Генерация видео и аватары",
            "Анимация и моушн", "Субтитры и транскрибация", "Промо и демо продукта"])
        for g in self.groups:
            self.assertTrue(g.hint_ru and g.hint_en and g.name_en, g.id)

    def test_find_by_number_id_and_name(self):
        self.assertEqual(find_group(self.groups, "9").id, "video")
        self.assertEqual(find_group(self.groups, "video").id, "video")
        self.assertEqual(find_group(self.groups, "ВИДЕО").id, "video")
        self.assertEqual(find_group(self.groups, " Video ").id, "video")
        self.assertEqual(find_subcategory(self.groups, "video.shorts").id, "video.shorts")
        self.assertEqual(find_subcategory(self.groups, "короткие видео (tiktok, reels, shorts)").id, "video.shorts")
        self.assertEqual(find_subcategory(self.groups, "Монтаж").id, "video.editing")

    def test_find_normalizes_yo_and_case(self):
        groups = [cats.Group("g", "Всё о жизни", "All", "h", "h", [
            cats.Subcategory("g.a", "Ёлки", "Trees", ["a", "b"], ["а"], {})])]
        self.assertEqual(find_group(groups, "все о жизни").id, "g")
        self.assertEqual(find_group(groups, "ВСЁ О ЖИЗНИ").id, "g")
        self.assertEqual(find_subcategory(groups, "елки").id, "g.a")
        self.assertEqual(find_subcategory(groups, "ЁЛКИ").id, "g.a")

    def test_a_huge_numeric_key_is_just_unknown(self):
        self.assertIsNone(find_group(self.groups, "9" * 5000))
        self.assertIsNone(find_group(self.groups, "0009999"))

    def test_find_unknown_and_malformed_keys(self):
        for key in ("", "  ", "0", "19", "-1", "nope", "video.nope", None, 9):
            self.assertIsNone(find_group(self.groups, key), key)
        for key in ("", "9", "video", "lang.nope", None):
            self.assertIsNone(find_subcategory(self.groups, key), key)

    def test_shorts_queries_cover_platforms(self):
        s = find_subcategory(self.groups, "video.shorts")
        for q in ("tiktok", "reels", "youtube shorts"):
            self.assertIn(q, s.queries_en)

    def test_ru_1c_queries(self):
        s = find_subcategory(self.groups, "ru.1c")
        self.assertIn("1С", s.queries_ru)
        self.assertIn("BSL", s.queries_ru)
        self.assertIn("1c", s.queries_en)
        self.assertIn("bsl", s.queries_en)


class LoaderTest(unittest.TestCase):
    def good(self):
        return json.loads(DATA.read_text(encoding="utf-8"))

    def load(self, doc, raw=None):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "c.json"
            p.write_text(raw if raw is not None else json.dumps(doc, ensure_ascii=False), encoding="utf-8")
            return load_categories(p)

    def assertBad(self, doc, raw=None):
        with self.assertRaises(CategoryDataError):
            self.load(doc, raw)

    def test_the_shipped_file_loads(self):
        self.assertEqual(len(self.load(self.good())), 18)

    def test_broken_files_fail_loudly(self):
        self.assertBad(None, raw="{nope")
        self.assertBad(None, raw="[]")
        self.assertBad({"groups": 5})
        self.assertBad({"groups": []})
        self.assertBad({"groups": [5]})
        with self.assertRaises(CategoryDataError):
            load_categories(Path("does-not-exist.json"))

    def test_one_english_query_is_not_enough(self):
        d = self.good()
        d["groups"][0]["subcategories"][0]["queries_en"] = ["python"]
        self.assertBad(d)

    def test_a_bom_prefixed_file_loads(self):
        raw = "﻿" + json.dumps(self.good(), ensure_ascii=False)
        self.assertEqual(len(self.load(None, raw=raw)), 18)

    def test_missing_fields(self):
        for path in ("name_ru", "name_en", "hint_ru", "hint_en", "id", "subcategories"):
            d = self.good()
            del d["groups"][0][path]
            self.assertBad(d)
        for path in ("name_ru", "name_en", "queries_en", "queries_ru", "match", "id"):
            d = self.good()
            del d["groups"][0]["subcategories"][0][path]
            self.assertBad(d)

    def test_bad_values(self):
        d = self.good()
        d["groups"][0]["subcategories"][0]["queries_en"] = ["ok", ""]
        self.assertBad(d)
        d = self.good()
        d["groups"][0]["subcategories"][0]["queries_en"] = []
        self.assertBad(d)
        d = self.good()
        d["groups"][0]["subcategories"][0]["queries_en"] = "python"
        self.assertBad(d)
        d = self.good()
        d["groups"][0]["subcategories"][0]["match"]["aitmpl"] = "development"
        self.assertBad(d)
        d = self.good()
        d["groups"][0]["subcategories"][0]["match"]["unknown_key"] = ["x"]
        self.assertBad(d)
        d = self.good()
        d["groups"][0]["name_ru"] = ""
        self.assertBad(d)
        d = self.good()
        d["groups"][0]["subcategories"] = []
        self.assertBad(d)

    def test_duplicate_and_unprefixed_ids(self):
        d = self.good()
        d["groups"][1]["id"] = d["groups"][0]["id"]
        self.assertBad(d)
        d = self.good()
        d["groups"][0]["subcategories"][1]["id"] = d["groups"][0]["subcategories"][0]["id"]
        self.assertBad(d)
        d = self.good()
        d["groups"][0]["subcategories"][1]["id"] = d["groups"][1]["subcategories"][0]["id"]  # prefix of another group
        self.assertBad(d)
        d = self.good()
        d["groups"][0]["subcategories"][0]["id"] = "Bad Id!"
        self.assertBad(d)


class SelfScanTest(unittest.TestCase):
    def test_the_data_file_is_clean_for_our_own_scanner(self):
        # R13: categories.json holds names, hints and search words only.
        report = scan(PLUGIN, kind="plugin")
        ours = [f for f in report.findings if f.file and f.file.endswith("data/categories.json")]
        self.assertEqual([f for f in ours if f.severity.value in ("high", "critical")], [])
        self.assertEqual(ours, [])
        text = DATA.read_text(encoding="utf-8")
        self.assertNotIn("http", text.lower())


class CategorySearchTest(unittest.TestCase):
    def setUp(self):
        self.sub = find_subcategory(load_categories(), "video.shorts")

    def run_cat(self, main, github, mkt, **kw):
        kw.setdefault("now", NOW)
        kw.setdefault("floor", False)  # R49: the popularity floor has its own tests (test_popularity)
        return category_search(self.sub, main, github_providers=github, marketplace_providers=mkt, **kw)

    def test_category_search_uses_queries_and_hides_red(self):
        catalog = Fake("aitmpl", [cand("a/one"), cand("b/two")])
        gh = Fake("github", [cand("c/three")])
        checked = []

        def check(c):
            checked.append(c.repo)
            return {"mark": "red" if c.repo == "b/two" else "green", "reason": "r"}
        res = self.run_cat([catalog, gh], [gh], [], quick_check=10, quick_check_fn=check)
        self.assertEqual(catalog.calls, ["tiktok", "reels", "youtube shorts"])  # up to 3 English phrases
        # without a token GitHub gets 2 English phrases and 1 Russian one: 9 searches of its 10 a minute
        self.assertEqual(gh.calls, ["tiktok", "reels", "короткие видео"])
        self.assertEqual(sorted(c.repo for c in res.candidates), ["a/one", "c/three"])
        self.assertEqual(res.hidden_red, 1)
        self.assertEqual(sorted(checked), ["a/one", "b/two", "c/three"])

    def test_with_a_token_github_gets_three_english_and_two_russian_phrases(self):
        catalog = Fake("aitmpl", [cand("a/one")])
        gh = Fake("github", [cand("c/three")])
        gh.has_token = True
        self.run_cat([catalog, gh], [gh], [])
        self.assertEqual(gh.calls, ["tiktok", "reels", "youtube shorts", "короткие видео", "тикток"])

    def test_show_red_when_hide_red_is_off(self):
        catalog = Fake("aitmpl", [cand("a/one"), cand("b/two")])
        res = self.run_cat([catalog], [], [], quick_check=10, hide_red=False,
                           quick_check_fn=lambda c: {"mark": "red" if c.repo == "b/two" else "green", "reason": "r"})
        self.assertEqual(len(res.candidates), 2)
        self.assertEqual(res.hidden_red, 0)

    def test_marketplace_matches_are_merged(self):
        # R11: the marketplace pass asks the marketplace providers for the category values and keeps
        # the candidates whose category matches (case-insensitive); the rest of a word match is dropped.
        mk = Fake("mkt_x", [cand("m/shorts-kit", ["Shorts"], sources=["mkt_x"]), cand("m/other", ["devops"]),
                            cand("m/nocat")])
        catalog = Fake("aitmpl", [cand("m/shorts-kit", ["video"], sources=["aitmpl"], stars=5)])
        res = self.run_cat([catalog], [], [mk])
        by = {c.repo: c for c in res.candidates}
        self.assertEqual(set(by), {"m/shorts-kit"})
        merged = by["m/shorts-kit"]
        self.assertEqual(sorted(merged.sources), ["aitmpl", "mkt_x"])
        self.assertEqual(sorted(merged.categories), ["Shorts", "video"])
        self.assertEqual(mk.calls, self.sub.match["marketplace_category"])  # the values are the queries

    def test_a_true_category_match_below_the_cut_survives(self):
        # the filter runs before the per-run cut: 60 popular word hits must not push out a 1-star exact match
        pop = [cand("p/%d" % i, ["other"], stars=10000 + i) for i in range(60)]
        hit = cand("m/true-shorts", ["video"], stars=1)
        res = self.run_cat([], [], [Fake("mkt_a", pop + [hit])], quick_check=0, hide_red=False)
        self.assertEqual([c.repo for c in res.candidates], ["m/true-shorts"])

    def test_many_true_matches_rank_by_popularity(self):
        hits = [cand("m/%d" % i, ["Video"], stars=i) for i in range(70)]
        res = self.run_cat([], [], [Fake("mkt_a", hits)], limit=50, quick_check=0, hide_red=False)
        self.assertEqual(len(res.candidates), 50)
        self.assertEqual(res.candidates[0].repo, "m/69")

    def test_marketplace_pass_filters_other_categories_out(self):
        mk = Fake("mkt_x", [cand("m/hit", ["VIDEO"]), cand("m/miss", ["devops"]), cand("m/none")])
        res = self.run_cat([], [], [mk])
        self.assertEqual([c.repo for c in res.candidates], ["m/hit"])

    def test_github_rate_limited_gives_partial_results_and_a_warning(self):
        catalog = Fake("aitmpl", [cand("a/one")])
        gh = Fake("github", error=RateLimited("limit", 403, "u"))
        res = self.run_cat([catalog, gh], [gh], [])
        self.assertEqual([c.repo for c in res.candidates], ["a/one"])
        self.assertIn("github", res.missing_sources)
        codes = [w["code"] for w in res.warnings]
        self.assertEqual(codes.count("github_rate_limited"), 1)
        self.assertEqual(len(gh.calls), 1)  # the Russian pass is skipped: the limit is shared

    def test_a_failing_marketplace_pass_never_ends_the_search(self):
        catalog = Fake("aitmpl", [cand("a/one")])
        mk = Fake("mkt_x", error=RuntimeError("boom"))
        res = self.run_cat([catalog, mk], [], [mk])
        self.assertEqual([c.repo for c in res.candidates], ["a/one"])
        self.assertEqual([w["source"] for w in res.warnings if w["code"] == "source_failed"], ["mkt_x"])
        self.assertEqual(res.missing_sources, ["mkt_x"])  # once, not once per pass

    def test_limit_and_official_first(self):
        catalog = Fake("aitmpl", [cand("a/%d" % i, stars=i) for i in range(1, 6)] + [cand("anthropics/skills", stars=0)])
        from uaslib.official import OfficialList
        lst = OfficialList(repos={"anthropics/skills"}, marketplaces={}, marketplace_repos={})
        res = self.run_cat([catalog], [], [], limit=3, official_list=lst)
        self.assertEqual(len(res.candidates), 3)
        self.assertEqual(res.candidates[0].repo, "anthropics/skills")


class AnyGithub(FakeHttp):
    """Every GitHub search answers with an empty list; the others come from the routes."""

    def get_bytes(self, url, **kw):
        if url.startswith("https://api.github.com/search/repositories"):
            self.requests.append(url)
            return b'{"items": []}'
        return super().get_bytes(url, **kw)


class CliTest(unittest.TestCase):
    def test_cli_categories_and_group(self):
        code, out = run_cli("categories")
        self.assertEqual(code, 0, out)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["groups"]), 18)
        first, ninth = out["groups"][0], out["groups"][8]
        self.assertEqual(set(first), {"number", "id", "name", "name_en", "hint", "hint_en", "subcategories"})
        self.assertEqual((first["number"], first["id"]), (1, "lang"))
        self.assertEqual((ninth["number"], ninth["id"], ninth["name"]), (9, "video", "Видео"))
        self.assertEqual(ninth["hint"], "TikTok/Reels/Shorts, монтаж, генерация, анимация")
        self.assertEqual(ninth["subcategories"], 6)
        code, out = run_cli("categories", "video")
        self.assertEqual(code, 0, out)
        self.assertEqual(len(out["group"]["subcategories"]), 6)
        self.assertEqual(out["group"]["id"], "video")
        sub = out["group"]["subcategories"][0]
        self.assertEqual(set(sub), {"number", "id", "name", "name_en"})
        self.assertEqual((sub["number"], sub["id"]), (1, "video.shorts"))
        code, again = run_cli("categories", "9")
        self.assertEqual(again, out)
        code, by_name = run_cli("categories", "Видео")
        self.assertEqual(by_name, out)

    def test_unknown_group_is_not_found(self):
        code, out = run_cli("categories", "nope")
        self.assertEqual(code, 1)
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"]["code"], "not_found")
        code, out = run_cli("categories", "19")
        self.assertEqual((code, out["error"]["code"]), (1, "not_found"))

    def test_search_category_unknown_and_conflicting_arguments(self):
        code, out = run_cli("search", "--category", "video.nope")
        self.assertEqual((code, out["error"]["code"]), (1, "not_found"))
        code, out = run_cli("search", "--category", "video")  # a group is not a subcategory
        self.assertEqual((code, out["error"]["code"]), (1, "not_found"))
        code, out = run_cli("search", "excel", "--category", "video.shorts")
        self.assertEqual((code, out["error"]["code"]), (1, "usage"))
        code, out = run_cli("search")
        self.assertEqual((code, out["error"]["code"]), (1, "usage"))

    def test_a_group_id_gets_a_hint(self):
        code, out = run_cli("search", "--category", "lang")
        self.assertEqual((code, out["error"]["code"]), (1, "not_found"))
        self.assertIn("categories lang", out["error"]["message"])

    def test_show_red_needs_category(self):
        code, out = run_cli("search", "excel", "--show-red")
        self.assertEqual((code, out["error"]["code"]), (1, "usage"))

    def test_search_category_defaults_and_wiring(self):
        cli = load_cli()
        seen = {}

        def fake(sub, providers, **kw):
            seen.update(sub=sub.id, kw=kw, ids=[p.id for p in providers],
                        gh=[p.id for p in kw["github_providers"]], mkt=[p.id for p in kw["marketplace_providers"]])
            return SearchResult([cand("a/b")], [], [], 0)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"UAS_HOME": tmp}), \
                mock.patch.object(cli.categories, "category_search", fake), \
                mock.patch.object(cli, "curated_repos", return_value={}):
            code, out = run_cli_inproc(cli, ["search", "--category", "video.shorts"], gh=GitHub(AnyGithub({})))
        self.assertEqual(code, 0, out)
        self.assertEqual(seen["sub"], "video.shorts")
        self.assertTrue(seen["kw"]["hide_red"])
        self.assertEqual(seen["kw"]["quick_check"], 10)
        self.assertEqual(seen["kw"]["limit"], 10)
        self.assertEqual(seen["gh"], ["github"])
        self.assertIn("github", seen["ids"])
        self.assertIn("aitmpl", seen["ids"])
        self.assertTrue(seen["mkt"] and all(i.startswith("mkt_") for i in seen["mkt"]))
        self.assertEqual(set(out) - {"ok"}, {"candidates", "missing_sources", "warnings", "hidden_red",
                                             "hidden_unproven", "unproven", "hidden_other_app",
                                             "other_app", "for_apps", "closing", "how_to_show"})  # R49/R50

    def test_search_category_options(self):
        cli = load_cli()
        seen = {}

        def fake(sub, providers, **kw):
            seen.update(kw)
            return SearchResult([], [], [], 0)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"UAS_HOME": tmp}), \
                mock.patch.object(cli.categories, "category_search", fake), \
                mock.patch.object(cli, "curated_repos", return_value={}):
            run_cli_inproc(cli, ["search", "--category", "ru.1c", "--show-red", "--quick-check", "0", "--limit", "5"],
                           gh=GitHub(AnyGithub({})))
        self.assertFalse(seen["hide_red"])
        self.assertEqual(seen["quick_check"], 0)
        self.assertEqual(seen["limit"], 5)

    def test_search_category_end_to_end_and_request_count(self):
        from tests.test_search import marketplace_routes
        from uaslib.search.providers_main import AITMPL_API
        cli = load_cli()
        routes = {AITMPL_API: {"components": {"skills": []}}}
        routes.update(marketplace_routes())
        http = AnyGithub(routes)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"UAS_HOME": tmp, "GITHUB_TOKEN": ""}):
            code, out = run_cli_inproc(cli, ["search", "--category", "video.shorts"], gh=GitHub(http))
        self.assertEqual(code, 0, out)
        self.assertEqual(out["candidates"], [])
        searches = [u for u in http.requests if u.startswith("https://api.github.com/search/")]
        self.assertEqual(len(searches), 9)  # no token: (2 English + 1 Russian queries) x 3 topics
        self.assertEqual(len(set(searches)), 9)
        for u in searches:
            self.assertIn("in%3Aname%2Cdescription%2Ctopics%2Creadme", u)

    def test_search_category_with_a_token_asks_github_fifteen_times(self):
        from tests.test_search import marketplace_routes
        from uaslib.search.providers_main import AITMPL_API

        class TokenGithub(AnyGithub):
            github_token = "t"
        cli = load_cli()
        routes = {AITMPL_API: {"components": {"skills": []}}}
        routes.update(marketplace_routes())
        http = TokenGithub(routes)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"UAS_HOME": tmp}):
            code, out = run_cli_inproc(cli, ["search", "--category", "video.shorts", "--quick-check", "0"],
                                       gh=GitHub(http))
        self.assertEqual(code, 0, out)
        searches = [u for u in http.requests if u.startswith("https://api.github.com/search/")]
        self.assertEqual(len(set(searches)), 15)  # (3 English + 2 Russian queries) x 3 topics


if __name__ == "__main__":
    unittest.main()
