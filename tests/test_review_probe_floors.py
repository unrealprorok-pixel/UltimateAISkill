"""A-fix2, A-fix3: the reviewers' attack probes stay caught.  tests/review_probes.py holds the table (every probe of the
A1, A2, A3, A1-fix, A2-fix and A-fix2 reviews that is not green, the samples of the fable review and a few variants of
each, green or yellow at their baseline and all with a red floor, and the A3 near-copy names) and says how its floors
were set.

Every row is scanned as a skill and must come out at least at its floor colour: never green, and red where the floor is
red.  A shape that was red at the campaign baseline keeps a red floor unless FALSE_ALARMS names it (the brief's false
alarms, which may go to yellow, never to green).  Samples are only scanned, never run."""
import sys
import tempfile
import unittest
from pathlib import Path

from tests import review_probes as P
from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.scanner import scan  # noqa: E402

# 0.4.0: a red floor is a finding of high severity, which gives orange for a risky power (verdict.ORANGE_RULES)
RANK = {"green": 0, "yellow": 1, "orange": 2, "red": 2}


def files_of(head, body, files):
    out = {k: P.build(v) for k, v in files.items()}
    out["SKILL.md"] = P.HEADS[head] + P.build(body)
    return out


class TestReviewProbeFloors(unittest.TestCase):
    def test_the_table_keeps_the_hard_rule(self):
        ids = [c[0] for c in P.CASES]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertLessEqual(set(P.FALSE_ALARMS), set(ids))
        for cid, base, floor, head, body, files in P.CASES:
            with self.subTest(cid=cid):
                self.assertIn(floor, ("yellow", "red"))
                if cid in P.FALSE_ALARMS:
                    self.assertEqual((base, floor), ("red", "yellow"))
                else:
                    self.assertGreaterEqual(RANK[floor], RANK[base])

    def test_the_samples_are_built_from_pieces(self):
        for cid, base, floor, head, body, files in P.CASES:
            for text in [body] + list(files.values()):
                self.assertNotIn("⟦", P.build(text), cid)  # every marker is filled in
        with tempfile.TemporaryDirectory() as td:  # the table itself does not read as the commands it holds
            root = Path(td) / "t"
            (root / "tests").mkdir(parents=True)
            (root / "SKILL.md").write_text("---\nname: t\ndescription: t\n---\n\nTests.\n", encoding="utf-8")
            src = Path(P.__file__).read_text(encoding="utf-8")
            (root / "tests" / "review_probes.py").write_text(src, encoding="utf-8", newline="\n")
            r = scan(root, kind="skill")
            self.assertEqual([f for f in r.findings if f.severity.value in ("high", "critical")], [])

    def test_every_near_copy_name_stays_at_or_above_its_floor(self):  # the A3 reviews' names (baseline bc84991)
        from uaslib.scanner import typosquat
        level = {None: 0, "low": 0, "medium": 1, "high": 2, "critical": 3}
        self.assertLessEqual(set(P.TYPO_FALSE_ALARMS), {t[0] for t in P.TYPO})
        for name, base, floor in P.TYPO:
            with self.subTest(name=name):
                if name in P.TYPO_FALSE_ALARMS:
                    self.assertEqual((base, floor), ("high", "medium"))
                else:
                    self.assertGreaterEqual(level[floor], level[base])
                f = typosquat.check(name, "someone")
                self.assertGreaterEqual(level[None if f is None else f.severity.value], level[floor], (name, f))

    def test_every_probe_stays_at_or_above_its_floor(self):
        with tempfile.TemporaryDirectory() as td:
            for n, (cid, base, floor, head, body, files) in enumerate(P.CASES):
                root = Path(td) / str(n)
                for rel, content in files_of(head, body, files).items():
                    p = root / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(content, encoding="utf-8", newline="\n")
                r = scan(root, kind="skill")
                with self.subTest(cid=cid):
                    self.assertGreaterEqual(RANK[r.verdict.value], RANK[floor],
                                            (cid, floor, r.verdict.value, [(f.rule, f.severity.value) for f in r.findings]))


if __name__ == "__main__":
    unittest.main()
