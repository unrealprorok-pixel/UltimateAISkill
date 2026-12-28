"""SkillsMP: a search of their catalog, allowed to this project by their letter of 2026-12-27 (user-initiated
keyword searches; 10 requests a minute and 50 a day without a key; Retry-After kept; stop on HTTP 403)."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests.helpers import SCRIPTS, FakeHttp

sys.path.insert(0, str(SCRIPTS))
from uaslib import cleanup  # noqa: E402
from uaslib.http import HttpError  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.search import run_search  # noqa: E402
from uaslib.search.providers_extra import (  # noqa: E402
    SKILLSMP_DAILY_BUDGET, SKILLSMP_PAUSE, SKILLSMP_PER_MINUTE, SkillsMP, parse_skillsmp, skillsmp_url,
)
from uaslib.search.registry import build_providers, load_sources  # noqa: E402

RESPONSES = Path(__file__).resolve().parent / "data" / "responses"
SPEC = {s.id: s for s in load_sources()}["skillsmp"]
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


def sample():
    return json.loads((RESPONSES / "skillsmp_excel.json").read_text(encoding="utf-8"))


def entry(name, description, folder, repo="acme/tools", branch="main", stars=100):
    return {"name": name, "description": description, "stars": stars, "updatedAt": 1790000000,
            "githubUrl": "https://github.com/%s/tree/%s/%s" % (repo, branch, folder),
            "skillUrl": "https://skillsmp.com/skills/" + name}


def answer(*entries):
    return {"success": True, "data": {"skills": list(entries), "pagination": {"page": 1}}}


class CachingHttp(FakeHttp):
    """FakeHttp that keeps the answers it gave, as Http does for a day."""

    def __init__(self, routes):
        super().__init__(routes)
        self.kept = {}

    def cached_text(self, url):
        return self.kept.get(url)

    def get_text(self, url, **kw):
        if url not in self.kept:
            self.kept[url] = super().get_text(url, **kw)
        return self.kept[url]


class SkillsMPTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.cache = Path(td.name) / "cache"
        self.now = NOW

    def provider(self, http):
        return SkillsMP(SPEC, http, None, budget_path=self.cache / "skillsmp_budget.json",
                        stop_path=self.cache / "skillsmp_stop.json", now=lambda: self.now)

    def used(self):
        path = self.cache / "skillsmp_budget.json"
        return json.loads(path.read_text("utf-8"))["count"] if path.exists() else 0

    def test_it_is_a_main_source_and_on(self):
        self.assertTrue(SPEC.enabled)
        self.assertEqual(SPEC.tier, "main")
        self.assertIn("skillsmp", {p.id for p in build_providers(load_sources(), FakeHttp({}), None, tiers={"main"})})

    def test_one_request_brings_as_many_as_their_api_gives(self):
        # their answer is ordered by stars, not by meaning: the finds are further down
        self.assertIn("limit=50", skillsmp_url("excel"))

    def test_only_finds_whose_own_text_holds_the_phrase_are_kept(self):
        # real answer of 2026-12-28: "excel" gave logistics-EXCeption-management and an EXCalidraw skill
        http = FakeHttp({skillsmp_url("excel"): sample()})
        got = self.provider(http).search("excel", 10)
        self.assertEqual([c.name for c in got], ["office", "excel-author", "microsoft-office"])
        self.assertEqual([[m["field"] for m in c.matched] for c in got], [["description"], ["name", "description"],
                                                                         ["description"]])
        self.assertTrue(all(c.url.startswith("https://skillsmp.com/") for c in got))

    def test_copies_of_one_skill_in_a_repository_are_one_find(self):
        # affaan-m/ECC keeps its skills again in docs/ja-JP and docs/zh-CN
        body = answer(entry("code-review", "Code review", "docs/ja-JP/skills/code-review"),
                      entry("code-review", "Code review", "docs/zh-CN/skills/code-review"),
                      entry("code-review", "Code review", "skills/code-review"),
                      entry("code-review", "Code review", "docs/skills/code-review", repo="other/tools"))
        got = self.provider(FakeHttp({skillsmp_url("code review"): body})).search("code review", 10)
        self.assertEqual([(c.repo, c.subpath) for c in got], [("acme/tools", "skills/code-review"),
                                                              ("other/tools", "docs/skills/code-review")])

    def test_the_folder_is_read_whatever_the_default_branch_is_called(self):
        # they index the default branch only: lobehub's is "canary", novu's is "next"
        got = parse_skillsmp(answer(entry("bot", "A bot", ".agents/skills/bot", "lobehub/lobehub", "canary"),
                                    entry("guide", "A guide", "skills/guide", "novuhq/novu", "next")), 10)
        self.assertEqual([(c.repo, c.subpath) for c in got], [("lobehub/lobehub", ".agents/skills/bot"),
                                                              ("novuhq/novu", "skills/guide")])
        for folder in ("../x", "%2e%2e/x", "a%5Cb", "%D0%B0/x"):
            self.assertEqual(parse_skillsmp(answer(entry("x", "x", folder, branch="next")), 10), [], folder)

    def test_a_search_asks_two_phrases_the_second_in_the_other_alphabet(self):
        for queries, asked in (
                (["excel report", "spreadsheet", "xlsx", "отчёт excel", "excel график"], ["excel report", "отчёт excel"]),
                (["презентация", "слайды", "slides"], ["slides", "презентац"]),
                (["презентация", "слайды"], ["презентац", "слайд"]),
                (["excel", "xlsx", "csv"], ["excel", "xlsx"]), (["excel"], ["excel"])):
            http = FakeHttp({skillsmp_url(q): answer() for q in asked})
            res = run_search(queries, [self.provider(http)], now=NOW)
            self.assertEqual(http.requests, [skillsmp_url(q) for q in asked])
            self.assertEqual((res.missing_sources, res.warnings), ([], []))
            self.now += timedelta(minutes=2)

    def test_of_a_russian_phrase_its_telling_word_is_asked_by_its_stem(self):
        # live runs of 2026-12-28: their search takes any one word and orders by stars, so "проверка договоров" gave 50
        # checkers of anything and 2 of contracts, and Kilo Code said that there is no skill for Russian law
        for queries, asked in (
                (["проверка договоров", "russian law", "contract review", "российское право"], ["russian law", "договор"]),
                (["contract review", "российское право", "анализ договора"], ["contract review", "договор"]),
                (["оформление диплома", "ГОСТ ВКР", "thesis formatting"], ["thesis formatting", "диплом"]),
                (["российское право", "гражданский кодекс"], ["российское право", "гражданский кодекс"]),
                (["проверка договора", "договор", "анализ договоров", "юрист"], ["договор", "юрист"]),
                (["создание и проверка"], ["создание и проверка"]), (["ГОСТ", "gost"], ["gost", "гост"])):
            http = FakeHttp({skillsmp_url(q): answer() for q in asked})
            run_search(queries, [self.provider(http)], now=NOW)
            self.assertEqual(http.requests, [skillsmp_url(q) for q in asked], queries)
            self.now += timedelta(minutes=2)

    def test_a_find_by_the_telling_word_is_kept_and_named_by_the_phrase(self):
        body = answer(entry("ru-gk", "Проверяет договор по ГК РФ", "skills/ru-gk"),
                      entry("release-check", "Проверка релиза", "skills/release-check"))
        got = self.provider(FakeHttp({skillsmp_url("договор"): body})).search("проверка договоров", 10)
        self.assertEqual([(c.name, c.matched) for c in got],
                         [("ru-gk", [{"query": "проверка договоров", "field": "description"}])])

    def test_a_kept_answer_costs_nothing_of_the_daily_budget(self):
        http = CachingHttp({skillsmp_url("excel"): sample()})
        for _ in range(3):
            self.assertTrue(self.provider(http).search("excel", 10))
        self.assertEqual((len(http.requests), self.used()), (1, 1))

    def test_no_more_than_their_requests_a_minute(self):
        self.assertLess(SKILLSMP_PER_MINUTE, 10)
        self.assertLess(SKILLSMP_DAILY_BUDGET, 50)
        phrases = ["excel %d" % i for i in range(SKILLSMP_PER_MINUTE + 1)]
        http = FakeHttp({skillsmp_url(q): answer() for q in phrases})
        for q in phrases[:-1]:
            p = self.provider(http)
            p.search(q, 10)
            self.assertEqual(p.warnings, [])
            self.now += timedelta(seconds=1)
        p = self.provider(http)
        self.assertEqual(p.search(phrases[-1], 10), [])
        self.assertEqual([w["code"] for w in p.warnings], ["source_partial"])
        self.assertEqual((len(http.requests), self.used()), (SKILLSMP_PER_MINUTE, SKILLSMP_PER_MINUTE))
        self.now = NOW + timedelta(seconds=61)  # the first request is more than a minute ago
        p.search(phrases[-1], 10)
        self.assertEqual((p.warnings, len(http.requests)), ([], SKILLSMP_PER_MINUTE + 1))

    def refused(self, status, retry_after=None):
        error = HttpError("HTTP %d" % status, status, "u")
        error.retry_after = retry_after
        with self.assertRaises(HttpError):
            self.provider(FakeHttp({skillsmp_url("excel"): error})).search("excel", 10)

    def asked_after(self, seconds):
        self.now = NOW + timedelta(seconds=seconds)
        http = FakeHttp({skillsmp_url("excel"): sample()})
        try:
            self.provider(http).search("excel", 10)
        except HttpError:
            self.assertEqual(http.requests, [])
        self.now = NOW
        return bool(http.requests)

    def test_a_403_stops_the_source_for_a_day_in_later_runs_too(self):
        self.assertGreaterEqual(SKILLSMP_PAUSE[403], 86400)
        self.refused(403)
        self.assertFalse(self.asked_after(86399))
        self.assertTrue(self.asked_after(86401))

    def test_a_403_with_a_short_retry_after_is_a_stop_all_the_same(self):
        self.refused(403, retry_after=30)
        self.assertFalse(self.asked_after(86399))

    def test_a_429_pauses_for_as_long_as_they_say(self):
        self.refused(429, retry_after=7200)
        self.assertFalse(self.asked_after(7199))
        self.assertTrue(self.asked_after(7201))

    def test_a_429_without_a_time_pauses_for_a_while(self):
        self.refused(429)
        self.assertFalse(self.asked_after(SKILLSMP_PAUSE[429] - 1))
        self.assertTrue(self.asked_after(SKILLSMP_PAUSE[429] + 1))

    def test_another_failure_sets_no_pause(self):
        self.refused(503)
        self.assertTrue(self.asked_after(1))

    def test_a_kept_answer_is_read_during_a_pause(self):
        http = CachingHttp({skillsmp_url("excel"): sample()})
        self.provider(http).search("excel", 10)
        self.refused(403)
        self.assertTrue(self.provider(http).search("excel", 10))

    def test_a_clean_keeps_the_pause(self):
        self.assertIn("skillsmp_stop.json", cleanup.KEEP_IN_CACHE)


class Fixed:
    """A provider with fixed candidates for each phrase."""

    def __init__(self, found):
        self.id, self.hosts, self.found = "p", (), found

    def search(self, query, _limit):
        return [Candidate(name=n, kind="skill", repo=r, subpath="", description=d, stars=s, sources=["p"])
                for n, r, d, s in self.found.get(query, [])]


class OwnLanguageTest(unittest.TestCase):
    """Live check of 1.5.0 on 2026-12-28: SkillsMP gave 39 skills with "договор" in their own text (contracts under
    Russian law), and none was among the first 20: each was found by one phrase of three and has fewer stars."""

    ENGLISH = [("contract-review-%d" % i, "big/contract-%d" % i, "Contract review by a lawyer", 90000 - i) for i in range(12)]
    RUSSIAN = [("ru-contract-%d" % i, "ru/contract-%d" % i, "Проверяет договор по ГК РФ", 60 - i) for i in range(5)]

    def names(self, found, queries, limit=10):
        return [c.name for c in run_search(queries, [Fixed(found)], now=NOW, limit=limit).candidates]

    def test_two_places_of_each_five_go_to_skills_in_the_language_of_a_russian_phrase(self):
        got = self.names({"contract review": self.ENGLISH, "lawyer": self.ENGLISH, "договор": self.RUSSIAN},
                         ["договор", "contract review", "lawyer"], 15)
        self.assertEqual(got[:5], ["contract-review-0", "contract-review-1", "ru-contract-0", "contract-review-2",
                                   "ru-contract-1"])
        self.assertEqual([i for i, n in enumerate(got, 1) if n.startswith("ru-")], [3, 5, 8, 10, 13])
        self.assertEqual([n for n in got if not n.startswith("ru-")], ["contract-review-%d" % i for i in range(10)])

    def test_those_already_high_keep_their_places(self):
        strong = [("dogovor", "top/dogovor", "Договор: contract review by a lawyer", 900000)]
        got = self.names({"contract review": strong + self.ENGLISH, "lawyer": strong + self.ENGLISH,
                          "договор": strong + self.RUSSIAN}, ["договор", "contract review", "lawyer"], 5)
        self.assertEqual(got, ["dogovor", "contract-review-0", "contract-review-1", "contract-review-2", "ru-contract-0"])

    def test_an_unproven_one_takes_no_place(self):
        few = [("ru-new", "ru/new", "Проверяет договор", 2)] + self.RUSSIAN[:1]
        got = self.names({"contract review": self.ENGLISH, "lawyer": self.ENGLISH, "договор": few},
                         ["договор", "contract review", "lawyer"], 5)
        self.assertEqual([n for n in got if n.startswith("ru-")], ["ru-contract-0"])

    def test_without_a_russian_phrase_or_russian_text_nothing_moves(self):
        english = {"contract review": self.ENGLISH, "lawyer": self.ENGLISH}
        want = self.names(english, ["contract review", "lawyer"])
        self.assertEqual(self.names(english | {"contract": self.RUSSIAN}, ["contract review", "lawyer", "contract"]), want)
        plain = [("dogovor-%d" % i, "x/dogovor-%d" % i, "Contracts", 50) for i in range(3)]  # found by its source elsewhere
        self.assertEqual(self.names(english | {"договор": plain}, ["договор", "contract review", "lawyer"]), want)


if __name__ == "__main__":
    unittest.main()
