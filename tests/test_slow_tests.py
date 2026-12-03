"""Issue #26: the hostile-input timing tests that take many seconds are marked as slow.

They stay in the one-command suite (CI runs them, and so does a plain local run); a developer may skip
them for a quick local run with UAS_SKIP_SLOW_TESTS=1. Their inputs keep their full size (about 1 MB):
several scanner budgets switch to their fallback path only near that size, so smaller inputs would
stop checking those paths.
"""
import os
import unittest
from unittest import mock

from tests import helpers
from tests import test_scanner_evasion, test_scanner_manifests, test_scanner_network

SLOW = (
    test_scanner_evasion.TestPerformanceAndSelfScan.test_adversarial_inputs_are_fast,
    test_scanner_network.TestPerformance.test_adversarial_inputs_are_fast,
    test_scanner_manifests.TestPerformance.test_large_inputs_stay_linear,
)


class SlowMarkTest(unittest.TestCase):
    def test_the_slow_timing_tests_are_marked(self):
        for fn in SLOW:
            with self.subTest(test=fn.__qualname__):
                self.assertTrue(getattr(fn, "slow_test", False))

    def test_the_mark_runs_the_test_by_default_and_skips_it_on_request(self):
        def sample(self):
            return "ran"

        for value, skipped in ((None, False), ("", False), ("0", False), ("1", True)):
            env = {k: v for k, v in os.environ.items() if k != helpers.SKIP_SLOW_ENV}
            if value is not None:
                env[helpers.SKIP_SLOW_ENV] = value
            with self.subTest(value=value), mock.patch.dict(os.environ, env, clear=True):
                marked = helpers.slow_test(sample)
                self.assertTrue(marked.slow_test)
                self.assertEqual(bool(getattr(marked, "__unittest_skip__", False)), skipped)
                if not skipped:
                    self.assertEqual(marked(None), "ran")

    def test_the_skip_reason_names_the_switch(self):
        with mock.patch.dict(os.environ, {helpers.SKIP_SLOW_ENV: "1"}):
            marked = helpers.slow_test(lambda self: None)
        self.assertIn(helpers.SKIP_SLOW_ENV, marked.__unittest_skip_why__)


if __name__ == "__main__":
    unittest.main()
