"""The time limits of the hostile-input tests: the same as ever on an ordinary computer, longer in proportion on
a slower one (GitHub's Macs with Intel do the same work two to five times slower)."""
import ast
import re
import unittest
from pathlib import Path
from unittest import mock

from tests import helpers
from tests.helpers import ROOT


class TimeLimitTest(unittest.TestCase):
    def limit(self, times_slower, seconds=15.0):
        factor = helpers.slower_by(times_slower * helpers.FIXED_WORK_SECONDS)
        with mock.patch.object(helpers, "slowness", lambda: factor):
            return helpers.time_limit(seconds)

    def test_an_ordinary_or_faster_computer_keeps_the_limit(self):
        for times in (0.1, 0.5, 1.0):
            self.assertEqual(self.limit(times), 15.0, times)

    def test_a_slower_computer_gets_time_in_proportion(self):
        self.assertAlmostEqual(self.limit(3.0), 45.0)
        self.assertAlmostEqual(self.limit(2.5, 8), 20.0)

    def test_the_limit_has_an_end(self):  # a scanner that hangs is still found
        self.assertEqual(self.limit(1000.0), 15.0 * helpers.MAX_SLOWNESS)
        self.assertLessEqual(helpers.MAX_SLOWNESS, 6)

    def test_the_speed_is_measured_once(self):
        first = helpers.slowness()
        with mock.patch.object(helpers, "best_time", side_effect=AssertionError("measured again")):
            self.assertEqual(helpers.slowness(), first)

    def test_a_short_baseline_does_not_make_a_short_run_slow(self):
        # 2026-12-28, macOS: 1.86 s against 8 x 0.229 s, for 300 times the work of the baseline
        def check(took, baseline):
            with mock.patch.object(helpers, "slowness", lambda: 4.0), \
                    mock.patch.object(helpers, "best_time", lambda fn, runs=3: took):
                helpers.check_fast(self, None, baseline)
        check(1.86, 0.229)
        for took, baseline in ((4.1, 0.229), (9.0, 1.0), (61.0, 20.0)):
            with self.assertRaises(AssertionError, msg=str((took, baseline))):
                check(took, baseline)

    def test_no_test_keeps_a_limit_for_a_fast_computer_only(self):
        # 2026-12-28, macOS: "3 * times['dino'] + 1.0" was such a limit too, in other words than those looked for
        clock = re.compile(r"\b(?:perf_counter|monotonic|best_time)\(")
        fixed = []

        def name(node):
            while isinstance(node, (ast.Subscript, ast.Attribute)):
                node = node.value
            return node.id if isinstance(node, ast.Name) else None
        for path in sorted((ROOT / "tests").glob("test_*.py")):
            text = path.read_text("utf-8")
            if path.name == Path(__file__).name or not clock.search(text):
                continue
            for fn in (n for n in ast.walk(ast.parse(text)) if isinstance(n, ast.FunctionDef)):
                def said(node):
                    return ast.unparse(node)
                measured = {name(target) for n in ast.walk(fn) if isinstance(n, ast.Assign) and clock.search(said(n.value))
                            for target in n.targets}
                calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
                measured |= {name(n.func) for n in calls if n.func.attr == "append" and clock.search(said(n))}
                fixed += ["%s:%d" % (path.name, n.lineno) for n in calls if n.func.attr in ("assertLess", "assertLessEqual")
                          and (clock.search(said(n.args[0])) or name(n.args[0]) in measured - {None})
                          and "time_limit(" not in said(n.args[1])]
        self.assertEqual(sorted(set(fixed)), [])


if __name__ == "__main__":
    unittest.main()
