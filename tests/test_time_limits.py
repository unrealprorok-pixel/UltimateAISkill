"""The time limits of the hostile-input tests: the same as ever on an ordinary computer, longer in proportion on
a slower one (GitHub's Macs with Intel do the same work three times slower, and not evenly)."""
import re
import unittest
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
        self.assertLessEqual(helpers.MAX_SLOWNESS, 4)

    def test_the_speed_is_measured_once(self):
        first = helpers.slowness()
        with mock.patch.object(helpers, "best_time", side_effect=AssertionError("measured again")):
            self.assertEqual(helpers.slowness(), first)

    def test_no_test_keeps_a_limit_for_a_fast_computer_only(self):
        fixed = []
        for path in sorted((ROOT / "tests").glob("test_*.py")):
            for n, line in enumerate(path.read_text("utf-8").splitlines(), 1):
                if re.search(r"assertLess\((?:elapsed|time\.perf_counter\(\) - \w+), *[\d.]+[,)]", line):
                    fixed.append("%s:%d" % (path.name, n))
        self.assertEqual(fixed, [])


if __name__ == "__main__":
    unittest.main()
