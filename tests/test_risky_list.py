"""1.0: the hidden risky (red) candidates come in the same answer, in ``risky``, as the hidden new ones come in
``unproven``. The owner's test of 0.3.3: on "6 hidden, show?" the agent searched again with --show-red and showed
only 3 of the 6 (the rest fell below the limit of 10); a second search also took another minute."""
import sys
import unittest
from dataclasses import replace

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.models import Candidate  # noqa: E402
from uaslib.official import OfficialList  # noqa: E402
from uaslib.search import listing, run_search  # noqa: E402

OFFICIAL = OfficialList(repos=set(), marketplaces={}, marketplace_repos={})


def cand(repo, installs):
    return Candidate(name=repo.split("/")[1], kind="skill", repo=repo, sources=["x"], installs=installs)


class Fake:
    id, hosts = "p", ()

    def __init__(self, cands):
        self.cands = cands

    def search(self, query, limit):
        return [replace(c, sources=list(c.sources)) for c in self.cands]


def run(marks, **kw):
    cands = [cand(repo, 1000 - i) for i, repo in enumerate(marks)]
    fn = lambda c: {"mark": marks[c.repo], "reason": "r " + c.repo}  # noqa: E731
    kw.setdefault("quick_check", len(cands))
    kw.setdefault("quick_check_budget", len(cands))
    return run_search(["x"], [Fake(cands)], quick_check_fn=fn, official_list=OFFICIAL, floor=False, **kw)


class RiskyListTest(unittest.TestCase):
    MARKS = {"a/0": "red", "a/1": "green", "a/2": "red", "a/3": "orange", "a/4": "red", "a/5": "yellow"}

    def test_hidden_red_ones_are_listed_in_rank_order(self):
        res = run(self.MARKS, hide_red=True)
        self.assertEqual([c.repo for c in res.candidates], ["a/1", "a/3", "a/5"])
        self.assertEqual(res.hidden_red, 3)
        self.assertEqual([c.repo for c in res.risky], ["a/0", "a/2", "a/4"])
        self.assertTrue(all(c.quick_check["mark"] == "red" for c in res.risky))

    def test_all_of_them_whatever_the_limit(self):
        marks = dict({"a/%d" % i: "red" for i in range(12)}, **{"b/%d" % i: "green" for i in range(3)})
        res = run(marks, hide_red=True, limit=3)
        self.assertEqual((res.hidden_red, len(res.risky)), (12, 12))

    def test_nothing_hidden_nothing_listed(self):
        self.assertEqual(run(self.MARKS).risky, [])

    def test_the_answer_carries_them_with_their_warning(self):
        out = listing.answer(run(self.MARKS, hide_red=True), ["claude"])
        self.assertEqual([r["repo"] for r in out["risky"]], ["a/0", "a/2", "a/4"])
        self.assertEqual(out["risky"][0]["quick_check"]["mark"], "red")
        self.assertIn("warning", out["risky"][0]["quick_check"]["explanation"]["plain"])
        self.assertIn("risky", out["how_to_show"])
        self.assertNotIn("risky", listing.answer(run(self.MARKS), ["claude"]))


if __name__ == "__main__":
    unittest.main()
