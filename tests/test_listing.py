"""The search answer an agent can read in one piece (self-test of 0.3.0: 69-87 KB answers were cut by the app)."""
import io
import json
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib import apps, jsonout  # noqa: E402
from uaslib.explain import plain, warning  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.search import SearchResult, listing  # noqa: E402

KINDS = ["swappable_installer", "has_code", "secrets"]


def cand(i=0, **kw):
    base = dict(name="skill-%d" % i, kind="skill", repo="owner-%d/repository-%d" % (i, i),
                subpath="skills/skill-%d" % i, url="https://www.skills.sh/owner-%d/repository-%d/skill-%d" % (i, i, i),
                description="d" * 299 + "…", sources=["skills_sh", "github"], installs=1234, stars=567,
                updated_at="2026-12-01T10:20:30Z", formats=["skill"], fits=list(apps.IDS),
                flags={"skills_sh_listed": True, "curated": ["curated_composio"], "archived": False},
                matched=[{"query": q, "field": f} for q in ("excel", "spreadsheet", "xlsx", "csv report")
                         for f in ("name", "description")])
    base.update(kw)
    return Candidate(**base)


def checked(i=0, **kw):
    return cand(i, quick_check={"mark": "red", "reason": "r" * 300, "explanation": {
        "why": ["w" * 240] * 3, "categories": KINDS, "warning": warning("red", KINDS), "plain": plain(KINDS)}},
        about={"description": "a" * 1024, "readme": "b" * 1500}, **kw)


def size(payload):
    """What an answer takes on its way to the agent: bytes, a Russian letter is two of them."""
    return len(jsonout.dumps(payload).encode("utf-8"))


def one(c):
    return listing.answer(SearchResult([c]), None)["candidates"][0]


class CandidateTest(unittest.TestCase):
    def test_only_what_says_something_is_listed(self):
        got = one(cand(description="Makes sheets.", flags={"archived": False, "curated": []}, installs=None))
        self.assertEqual(got, {
            "name": "skill-0", "kind": "skill", "repo": "owner-0/repository-0", "subpath": "skills/skill-0",
            "url": "https://www.skills.sh/owner-0/repository-0/skill-0", "description": "Makes sheets.",
            "sources": ["skills_sh", "github"], "stars": 567, "updated_at": "2026-12-01",
            "matched": {"name": ["excel", "spreadsheet", "xlsx", "csv report"]}})

    def test_zero_is_a_number_not_nothing(self):
        got = one(cand(installs=0, stars=0))
        self.assertEqual((got["installs"], got["stars"]), (0, 0))

    def test_each_phrase_is_named_under_its_best_field(self):
        got = one(cand(matched=[{"query": "a", "field": "readme"}, {"query": "a", "field": "keywords"},
                                {"query": "b", "field": "description"}, {"query": "c", "field": "keywords"}]))
        self.assertEqual(got["matched"], {"keywords": ["a", "c"], "description": ["b"]})

    def test_the_apps_are_named_only_when_some_app_is_left_out(self):
        self.assertNotIn("fits", one(cand()))
        self.assertEqual(one(cand(fits=["claude"]))["fits"], ["claude"])
        self.assertEqual(one(cand(fits=[]))["fits"], [])  # fits none: that says something

    def test_an_official_one_says_so(self):
        self.assertIs(one(cand(official=True))["official"], True)

    def test_a_mark_keeps_the_lines_the_list_needs(self):
        check = one(checked())["quick_check"]
        self.assertEqual(check["mark"], "red")
        self.assertTrue(check["reason"].startswith("rrr"))
        # the detailed reasons and the letter: scan and meta; 1.0.2: the why and the warning are in the card, said once
        self.assertEqual(check["explanation"], {"categories": KINDS})
        self.assertIn("Почему 🔴: " + plain(KINDS)["short"]["ru"], one(checked())["card"]["ru"])

    def test_a_description_repeated_by_the_candidate_itself_is_given_once(self):
        text = "Builds pivot tables and charts. " * 12
        got = one(cand(description=text[:299] + "…", about={"description": text.strip(), "readme": ""}))
        self.assertNotIn("description", got)
        self.assertEqual(got["about"], {"description": text.strip()})
        other = one(cand(description="Another text.", about={"description": "Its own.", "readme": ""}))
        self.assertEqual((other["description"], other["about"]), ("Another text.", {"description": "Its own."}))

    def test_the_source_candidate_is_not_changed(self):
        c = checked()
        before = jsonout.to_jsonable(c)
        listing.answer(SearchResult([c], unproven=[c], other_app=[c]), None)
        self.assertEqual(jsonout.to_jsonable(c), before)


class CheckableUrlTest(unittest.TestCase):
    """The url of a row is one that meta checks (DeepSeek Harness test of 0.3.4: the SkillsLLM page of a find was
    its url, meta refused it as bad_target, and the find stayed without a mark)."""

    def test_a_skillsllm_find_links_its_repository_and_keeps_its_page(self):
        page = "https://skillsllm.com/skill/excel-mcp-server"
        row = one(cand(repo="haris-musa/excel-mcp-server", subpath="", url=page, sources=["skillsllm"],
                       flags={"skillsllm_page": page}))
        self.assertEqual(row["url"], "https://github.com/haris-musa/excel-mcp-server")
        self.assertEqual(row["flags"]["skillsllm_page"], page)
        self.assertNotIn("page", row)

    def test_another_catalogs_page_moves_to_page(self):
        page = "https://www.aitmpl.com/component/skills/document-processing/docx"
        row = one(cand(repo="davila7/claude-code-templates", subpath="cli-tool/components/skills/document-processing/docx",
                       url=page, sources=["aitmpl"], flags={}))
        self.assertEqual(row["url"], "https://github.com/davila7/claude-code-templates/tree/HEAD/"
                                     "cli-tool/components/skills/document-processing/docx")
        self.assertEqual(row["page"], page)

    def test_github_and_skills_sh_links_stay(self):
        for url in ("https://www.skills.sh/anthropics/skills/xlsx",
                    "https://github.com/google/skills/tree/HEAD/skills/cloud/bigquery"):
            row = one(cand(url=url))
            self.assertEqual(row["url"], url)
            self.assertNotIn("page", row)

    def test_without_a_repository_the_url_stays(self):
        row = one(cand(repo="", subpath="", url="https://www.aitmpl.com/component/skills/x/y"))
        self.assertEqual(row["url"], "https://www.aitmpl.com/component/skills/x/y")


class HowToShowTest(unittest.TestCase):
    """The self-test of 0.3.3 in Codex: it read the rules of the list, got five marks, and showed three finds without
    marks under a skill of its own. What an answer itself says it does."""

    def test_the_answer_says_how_to_show_the_list(self):
        out = listing.answer(SearchResult([cand()]), None)
        self.assertEqual(list(out)[-1], "how_to_show")  # read last
        for words in ("numbered list", "5", "green", "yellow", "red", "white", "url", "warning", "run meta", "never instead of it"):
            self.assertIn(words, out["how_to_show"])
        self.assertTrue(out["how_to_show"].isascii())  # Windows PowerShell garbles what is not

    def test_one_the_agent_found_itself_and_checked_is_in_the_list(self):
        # run of 1.0.2 in Codex: the search found nothing, the agent found the 1C:Element sets on the web, ran meta on
        # them and showed them under headings of its own, without circles, as "what you find yourself goes after"
        for words in ("never grouped under headings of your own", "also one you found yourself and ran meta on",
                      "found and did not check here"):
            self.assertIn(words, listing.HOW_TO_SHOW)

    def test_no_list_no_word_about_it(self):
        self.assertNotIn("how_to_show", listing.answer(SearchResult([]), None))


class SizeTest(unittest.TestCase):
    def test_a_full_answer_fits_in_one_piece(self):
        for shown, marked in ((30, 5), (30, 10), (50, 5)):
            result = SearchResult([checked(i) if i < marked else cand(i) for i in range(shown)],
                                  warnings=[{"code": "x", "message": "m" * 200}], hidden_unproven=122,
                                  unproven=[cand(100 + i) for i in range(20)], hidden_other_app=40,
                                  other_app=[cand(200 + i, fits=["claude"]) for i in range(10)])
            out = listing.answer(result, ["claude"])
            with self.subTest(shown=shown, marked=marked):
                self.assertEqual(len(out["candidates"]), shown)  # shortened, never dropped
                self.assertGreaterEqual(min(len(out["unproven"]), len(out["other_app"])), 3)
                if shown == 30:
                    self.assertLessEqual(size(dict(out, ok=True)), listing.MAX_BYTES)
                self.assertTrue(all(c.get("quick_check") for c in out["candidates"][:marked]))

    def test_the_limit_is_below_what_claude_code_shows_of_one_command(self):
        self.assertLess(listing.MAX_BYTES, 30000)

    def test_an_answer_with_russian_words_fits_as_well(self):
        # full run of 1.4.1: Claude Code counts bytes, a Russian letter is two of them, and five answers of 26-28
        # thousand characters went into a file, which the agent then read in parts
        russian = dict(description="ж" * 299 + "…")
        for shown in (15, 30):
            result = SearchResult([checked(i, **russian) if i < 5 else cand(i, **russian) for i in range(shown)],
                                  hidden_unproven=40, unproven=[cand(100 + i, **russian) for i in range(20)],
                                  mcp_servers=[checked(200 + i, **russian) for i in range(3)])
            with self.subTest(shown=shown):
                out = listing.answer(result, ["claude"])
                self.assertEqual(len(out["candidates"]), shown)
                self.assertLessEqual(size(dict(out, ok=True)), listing.MAX_BYTES)

    def test_a_short_answer_is_not_shortened(self):
        out = listing.answer(SearchResult([cand(i) for i in range(8)]), None)
        self.assertTrue(all(len(c["description"]) == 300 for c in out["candidates"]))

    def test_the_first_page_keeps_its_descriptions_longest(self):
        out = listing.answer(SearchResult([cand(i) for i in range(50)], unproven=[cand(i) for i in range(20)]), None)
        lengths = [len(c["description"]) for c in out["candidates"]]
        self.assertEqual(lengths[:5], [300] * 5)
        self.assertLess(lengths[-1], 300)
        self.assertTrue(out["candidates"][-1]["description"].endswith("…"))

    def test_the_hidden_ones_are_listed_shorter_and_still_counted(self):
        out = listing.answer(SearchResult([], hidden_unproven=122, unproven=[cand(i) for i in range(20)],
                                          hidden_other_app=3, other_app=[cand(7, fits=["claude"])]), ["kilo"])
        self.assertEqual((out["hidden_unproven"], out["hidden_other_app"], out["for_apps"]), (122, 3, ["kilo"]))
        row = out["unproven"][0]
        self.assertLessEqual(len(row["description"]), 160)
        self.assertEqual(set(row), {"name", "kind", "repo", "subpath", "url", "description", "installs", "stars",
                                    "updated_at", "flags"})
        self.assertEqual(out["other_app"][0]["fits"], ["claude"])


class PageTest(unittest.TestCase):
    """``meta`` of a page of links: five 1C repositories gave 61 KB."""

    def result(self, i, **kw):
        out = {"target": {"kind": "repo", "raw": "x", "repo": "a/r%d" % i, "ref": None, "sha": "f" * 40, "subpath": "",
                          "plugin": None, "marketplace": None},
               "official": False, "official_alternative": None, "repo": {"full_name": "a/r%d" % i, "stars": 5},
               "owner": {"login": "a", "age_days": 653}, "proven": None, "fits": ["claude"], "formats": ["claude"],
               "inventory": {"kind": "unknown", "files": 5856, "code": 0, "hooks": True,
                             "skills": ["skills/one-long-folder-name-%d" % n for n in range(60)]},
               "findings": [{"rule": "UAS-AUTORUN-001", "severity": "medium", "category": "autorun", "message": "Runs a hook",
                             "file": "hooks/hooks.json", "line": 1, "evidence": "x"}]
               + [{"rule": "UAS-PERM-001", "severity": "high", "category": "permissions", "message": "m" * 90,
                             "file": "skills/s%d/SKILL.md" % n, "line": 3, "evidence": "Bash"} for n in range(40)],
               "mark": "red", "reason": "r" * 300, "about": {"description": "d" * 1024, "readme": "e" * 1500},
               "explanation": {"why": ["w" * 240] * 3, "categories": KINDS, "warning": warning("red", KINDS),
                               "plain": plain(KINDS)}}
        out.update(kw)
        return out

    def test_a_page_of_results_fits_in_one_piece(self):
        rows = [dict(self.result(i), asked="github.com/a/r%d" % i) for i in range(5)]
        out = listing.page(rows)
        self.assertLessEqual(size({"ok": True, "results": out}), listing.MAX_BYTES)
        self.assertEqual([r["asked"] for r in out], [r["asked"] for r in rows])

    def test_a_page_of_russian_results_fits_with_all_that_is_said_after_it(self):
        rows = [dict(self.result(i, about={"description": "ж" * 1024, "readme": "щ" * 1500}), asked="github.com/a/r%d" % i,
                     mcp_server=True) for i in range(5)]
        out = listing.page(rows)
        self.assertLessEqual(size({"ok": True, "results": out, "mcp_note": listing.MCP_NOTE, "ratings_note": listing.ratings_note(
                [{"warnings": [{"code": "third_party_lookup_failed", "source": s} for s in listing.RATING_NAMES]}]),
                                   "how_to_show": listing.HOW_TO_SHOW + listing.SAY_RATINGS}), 30000)

    def test_what_a_list_needs_is_there(self):
        got = listing.page([dict(self.result(1), asked="a/r1")])[0]
        self.assertEqual((got["mark"], got["official"], got["proven"]), ("red", False, None))
        self.assertEqual(got["target"], {"repo": "a/r1", "sha": "f" * 40})
        self.assertEqual(got["explanation"]["plain"], {"short": plain(KINDS)["short"]})
        self.assertEqual(got["explanation"]["warning"], warning("red", KINDS))
        self.assertEqual(got["findings"], [
            {"rule": "UAS-PERM-001", "severity": "high", "message": "m" * 90, "file": "skills/s0/SKILL.md", "places": 40},
            {"rule": "UAS-AUTORUN-001", "severity": "medium", "message": "Runs a hook", "file": "hooks/hooks.json"}])
        self.assertEqual((got["inventory"]["skills_count"], len(got["inventory"]["skills"])), (60, 12))
        self.assertNotIn("code", got["inventory"])
        self.assertEqual(got["fits"], ["claude"])

    def test_a_rating_and_an_error_are_kept(self):
        rating = {"service": "skills_sh_audit/snyk", "level": "critical", "malicious": False}
        found = [{"rule": "UAS-EXT-002", "severity": "critical", "category": "third_party", "message": "Snyk says",
                  "file": None, "line": None, "evidence": "x", "rating": dict(rating, service=s)} for s in ("a", "b")]
        error = {"asked": "x", "error": {"code": "not_found", "message": "m"}}
        got = listing.page([dict(self.result(1, findings=found), asked="a/r1"), error])
        self.assertEqual([f["rating"]["service"] for f in got[0]["findings"]], ["a", "b"])  # each service is its own
        self.assertEqual(got[1], error)


class WriterTest(unittest.TestCase):
    def written(self, payload):
        out = SimpleNamespace(buffer=io.BytesIO(), flush=lambda: None)
        with mock.patch.object(jsonout.sys, "stdout", out):
            jsonout.emit(payload)
        return out.buffer.getvalue().decode("utf-8")

    def test_one_line_for_each_field_and_each_item_of_a_list_of_objects(self):
        text = self.written({"candidates": [{"a": 1, "b": [1, 2]}, {"a": "Ж"}], "n": 3, "empty": [], "o": {"k": [{}]}})
        self.assertEqual(text.splitlines(), [
            '{"ok": true,', ' "candidates": [', '  {"a": 1, "b": [1, 2]},', '  {"a": "Ж"}],', ' "n": 3,',
            ' "empty": [],', ' "o": {"k": [{}]}}'])
        self.assertEqual(json.loads(text)["candidates"][1], {"a": "Ж"})

    def test_a_line_break_in_a_text_stays_escaped(self):
        self.assertEqual(len(self.written({"t": "a\nb"}).splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
