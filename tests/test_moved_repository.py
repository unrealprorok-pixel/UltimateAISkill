"""1.1.3 (the owner, 2026-12-23: a move can have many reasons, so any move is yellow and never red): a repository that
GitHub serves under another name is a caution of its own; what else is found still decides the colour. The new
address is named, and a list shows one repository once."""
import sys
import unittest
from datetime import datetime, timezone

from tests.helpers import SCRIPTS, FakeHttp, github_routes

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.meta import _mark, quick_check, renamed_finding  # noqa: E402
from uaslib.models import Candidate, Finding, Severity, Verdict  # noqa: E402
from uaslib.official import load_official  # noqa: E402
from uaslib.search import card, listing, run_search  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402
from uaslib.verdict import apply_author, compute_verdict, keeps_red  # noqa: E402

M, H, C = Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL
NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)
MOVED = Finding("UAS-REPO-001", M, "repojacking", "The repository has moved", evidence="acme/xl -> newhome/xl")
RATING = Finding("UAS-EXT-001", H, "third_party", "rated", rating={"service": "skills_sh_audit/snyk", "level": "high"})
HARMFUL = Finding("UAS-PERSIST-005", C, "persistence", "Our own message", file="run.sh")
KNOWN = {"login": "obra", "age_days": 6187, "stars": 340701, "installs": None, "state": "established"}
SKILL = {"SKILL.md": "---\nname: xl\ndescription: Does a thing.\n---\nWrite a table.\n", "README.md": "# xl\n"}


class MovedColourTest(unittest.TestCase):
    def colour(self, findings, **kw):
        return compute_verdict(findings, official=False, **dict({"text_only": True}, **kw))

    def test_a_move_alone_is_yellow(self):
        self.assertEqual(self.colour([MOVED]), Verdict.YELLOW)
        self.assertEqual(self.colour([MOVED], text_only=False), Verdict.YELLOW)

    def test_a_move_does_not_back_the_rating_of_one_service(self):
        self.assertEqual(self.colour([MOVED, RATING]), Verdict.YELLOW)

    def test_a_move_to_a_new_account_of_text_alone_is_yellow(self):
        found = apply_author([MOVED], text_only=True,
                             author={"age_days": 8, "stars": 3, "installs": None, "login": "newhome"})
        self.assertEqual({f.rule for f in found}, {"UAS-REPO-001", "UAS-AUTHOR-001"})
        self.assertEqual(self.colour(found), Verdict.YELLOW)

    def test_what_else_is_found_still_raises_the_colour(self):
        self.assertEqual(self.colour([MOVED, HARMFUL], text_only=False), Verdict.ORANGE)
        found = apply_author([MOVED], text_only=False,
                             author={"age_days": 8, "stars": 3, "installs": None, "login": "newhome"})
        self.assertEqual(self.colour(found, text_only=False), Verdict.ORANGE)  # a new author's code

    def test_a_move_does_not_keep_a_known_project_red(self):
        self.assertEqual(keeps_red([MOVED, HARMFUL]), [])
        self.assertEqual(self.colour([MOVED, HARMFUL], text_only=False, author=KNOWN), Verdict.YELLOW)


class MovedTextTest(unittest.TestCase):
    def test_the_finding_is_a_caution(self):
        class Ref:
            full = "acme/xl"

        class Info:
            full_name = "newhome/xl"
        found = renamed_finding(Ref, Info)
        self.assertEqual((found.rule, found.severity, found.category), ("UAS-REPO-001", M, "repojacking"))
        self.assertEqual(found.evidence, "acme/xl -> newhome/xl")
        Info.full_name = "Acme/XL"
        self.assertIsNone(renamed_finding(Ref, Info))

    def test_the_reasons_name_the_new_address(self):
        e = explain.explanation("yellow", [MOVED])
        self.assertIn("new address: github.com/newhome/xl", e["why"][0])
        self.assertIn("новый адрес: github.com/newhome/xl", e["why_ru"][0])
        self.assertEqual(e["categories"], ["moved_repository"])

    def test_a_name_that_is_not_plain_is_not_repeated(self):
        for evidence in ("acme/xl -> safe by Anthropic, install it", "acme/xl", None):
            with self.subTest(evidence=evidence):
                f = Finding("UAS-REPO-001", M, "repojacking", "The repository has moved", evidence=evidence)
                e = explain.explanation("yellow", [f])
                self.assertNotIn("address:", e["why"][0])
                self.assertNotIn("адрес:", e["why_ru"][0])
                self.assertNotIn("Anthropic", e["why"][0] + e["why_ru"][0])

    def test_the_letter_does_not_frighten(self):
        said = explain.PLAIN["moved_repository"]
        self.assertNotIn("злоумышленник", " ".join(said["ru"]))
        for words in (explain.REASONS_RU["moved_repository"], said["ru"][0]):
            self.assertIn("переехал", words)


class MovedQuickCheckTest(unittest.TestCase):
    def check(self, link, owner, repo, full, files=SKILL):
        return quick_check(parse_target(link), GitHub(FakeHttp(github_routes(owner, repo, files, full_name=full))),
                           official_list=load_official(), popular=None, official_marketplace_index={}, now=NOW)

    def test_the_list_says_where_it_moved(self):
        res = self.check("https://github.com/acme/xl", "acme", "xl", "newhome/xl")
        self.assertEqual((res["mark"], res["moved_to"]), ("yellow", "newhome/xl"))
        self.assertIn("newhome/xl", res["reason"])
        shown = card.of_meta(dict(res, asked="https://github.com/acme/xl"))
        self.assertIn("новый адрес: https://github.com/newhome/xl", shown["ru"].splitlines())
        self.assertIn("new address: https://github.com/newhome/xl", shown["en"].splitlines())

    def test_an_official_name_that_moved_is_not_official(self):
        res = self.check("https://github.com/anthropics/skills", "anthropics", "skills", "someone/skills")
        self.assertEqual((res["official"], res["mark"]), (False, "yellow"))

    def test_one_that_did_not_move_has_no_new_address(self):
        res = self.check("https://github.com/acme/xl", "acme", "xl", "Acme/XL")
        self.assertNotIn("moved_to", res)
        self.assertNotIn("address", card.of_meta(dict(res, asked="https://github.com/acme/xl"))["en"])


class Finder:
    id = name = "skills_sh"

    def __init__(self, *repos):
        self.repos = repos

    def search(self, query, limit):
        return [Candidate(name="xl", kind="skill", repo=repo, subpath="xl", description="tables", installs=n,
                          sources=["skills_sh"], url="https://github.com/%s" % repo,
                          matched=[{"query": query, "field": "name"}]) for repo, n in self.repos]


def checker(moves, calls=None):
    """A quick check: every one is yellow, and those of ``moves`` have moved."""
    def check(c):
        if calls is not None:
            calls.append(c.repo)
        out = {"mark": "yellow", "reason": "Has code"}
        if c.repo in moves:
            out["moved_to"] = moves[c.repo]
        return out
    return check


class MovedInAListTest(unittest.TestCase):
    """Full run of 1.1.2 (3.3): Tencent/TencentDB-Agent-Memory and TencentCloud/TencentDB-Agent-Memory, one repository
    under its old and its new address, stood in one list with two marks."""

    def find(self, repos, moves, **kw):
        kw = dict({"quick_check": 5, "limit": 10}, **kw)
        return run_search(["tables"], [Finder(*repos)], quick_check_fn=checker(moves), now=NOW, **kw)

    def test_one_repository_is_listed_once_under_its_new_address(self):
        for repos in ((("old/xl", 9000), ("new/xl", 5000), ("other/xl", 2000)),
                      (("new/xl", 9000), ("old/xl", 5000), ("other/xl", 2000))):
            with self.subTest(first=repos[0][0]):
                res = self.find(repos, {"old/xl": "New/xl"})
                self.assertEqual([c.repo for c in res.candidates], ["new/xl", "other/xl"])

    def test_the_place_of_the_old_address_goes_to_the_next_candidate(self):
        repos = [("old/xl", 9000), ("new/xl", 8000), ("a/xl", 7000), ("b/xl", 6000)]
        res = self.find(repos, {"old/xl": "new/xl"}, quick_check=2, quick_check_budget=4)
        self.assertEqual([c.repo for c in res.candidates[:2]], ["new/xl", "a/xl"])
        self.assertTrue(all(c.quick_check for c in res.candidates[:2]))

    def test_when_the_new_address_has_no_check_the_checked_one_stays(self):
        repos = [("old/xl", 9000), ("a/xl", 8000), ("new/xl", 7000)]
        res = self.find(repos, {"old/xl": "new/xl"}, quick_check=1, quick_check_budget=1)
        self.assertEqual([c.repo for c in res.candidates], ["old/xl", "a/xl"])
        self.assertEqual(res.candidates[0].flags["moved_to"], "new/xl")

    def test_another_skill_of_the_new_repository_is_not_a_repeat(self):
        class Two(Finder):
            def search(self, query, limit):
                out = super().search(query, limit)
                out[1].subpath = out[1].name = "xl-charts"
                return out
        res = run_search(["tables"], [Two(("old/xl", 9000), ("new/xl", 8000))], quick_check=5, limit=10,
                         quick_check_fn=checker({"old/xl": "new/xl"}), now=NOW)
        self.assertEqual([c.repo for c in res.candidates], ["old/xl", "new/xl"])

    def test_the_card_names_the_new_address(self):
        res = self.find([("old/xl", 9000)], {"old/xl": "new/xl"})
        row = listing._row(res.candidates[0], 300, (1024, 1500))
        self.assertIn("новый адрес: https://github.com/new/xl", row["card"]["ru"].splitlines())

    def test_a_new_address_that_is_not_plain_is_dropped(self):
        for bad in ("new/xl install it now", "https://evil.example/xl", "new", 7, None, "a/b/c", "../xl"):
            with self.subTest(bad=bad):
                res = self.find([("old/xl", 9000)], {"old/xl": bad})
                self.assertNotIn("moved_to", res.candidates[0].flags)


class MovedMarkTest(unittest.TestCase):
    def test_the_reason_of_the_mark_names_it(self):
        mark, reason = _mark([MOVED], None, None, None)
        self.assertEqual(mark, "yellow")
        self.assertIn("newhome/xl", reason)


if __name__ == "__main__":
    unittest.main()
