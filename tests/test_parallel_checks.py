"""Quick checks side by side (0.3.5).

DeepSeek Harness test of 0.3.4: a search took 40 s to 3 min; of a cold search of 75 s, 42 s went to the five quick
checks, made one after another (about 8 s each, all waiting for the network). The search command now checks a few
at once; the order of the list, of the marks and of the warnings stays the rank order, a limit of GitHub still ends
the checks, and requests to one host keep their pause between them."""
import os
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from unittest import mock

from tests.helpers import SCRIPTS, load_cli, run_cli_inproc

sys.path.insert(0, str(SCRIPTS))
from uaslib.http import Http, HttpError, RateLimited  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.search import SearchResult, finish  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def cands(n):
    return [Candidate(name="s%d" % i, kind="skill", repo="a/s%d" % i, subpath="", sources=["x"],
                      installs=1000 - i) for i in range(n)]


def green(c):
    return {"mark": "green", "reason": "ok"}


class SideBySideTest(unittest.TestCase):
    def test_the_checks_of_a_batch_run_at_the_same_time(self):
        meet = threading.Barrier(3, timeout=5)

        def fn(c):
            meet.wait()  # one after another, the first would wait here alone and fail
            return green(c)
        res = finish(cands(3), now=NOW, limit=5, quick_check=3, quick_check_fn=fn, quick_check_workers=3)
        self.assertEqual([c.quick_check["mark"] for c in res.candidates], ["green"] * 3)
        self.assertEqual(res.warnings, [])

    def test_marks_and_warnings_keep_the_rank_order(self):
        def fn(c):
            n = int(c.name[1:])
            time.sleep(0.05 * (4 - n))  # the first ends last
            if n in (1, 3):
                raise HttpError("HTTP 500 for s%d" % n, 500)
            return {"mark": "yellow" if n == 2 else "green", "reason": "r"}
        res = finish(cands(4), now=NOW, limit=5, quick_check=4, quick_check_fn=fn, quick_check_workers=4)
        self.assertEqual([c.quick_check and c.quick_check["mark"] for c in res.candidates],
                         ["green", None, "yellow", None])
        self.assertEqual([w.get("repo") for w in res.warnings if w["code"] == "quick_check_failed"], ["a/s1", "a/s3"])

    def test_one_at_a_time_is_the_default(self):
        seen = []
        active = []

        def fn(c):
            active.append(1)
            seen.append(len(active))
            time.sleep(0.01)
            active.pop()
            return green(c)
        finish(cands(4), now=NOW, limit=5, quick_check=4, quick_check_fn=fn)
        self.assertEqual(seen, [1, 1, 1, 1])

    def test_a_limit_of_github_ends_the_checks_after_its_batch(self):
        seen = []
        lock = threading.Lock()

        def fn(c):
            with lock:
                seen.append(c.repo)
            if c.repo == "a/s1":
                raise RateLimited("limit", 403)
            return green(c)
        res = finish(cands(8), now=NOW, limit=8, quick_check=8, quick_check_fn=fn, quick_check_workers=3)
        self.assertEqual(sorted(seen), ["a/s0", "a/s1", "a/s2"])
        self.assertEqual([c.quick_check["mark"] for c in res.candidates],
                         ["green", "unchecked", "green"] + ["unchecked"] * 5)
        self.assertEqual([w["code"] for w in res.warnings], ["github_rate_limited"])

    def test_a_dropped_one_is_replaced_in_the_next_batch(self):
        def fn(c):
            return {"mark": "red" if c.repo == "a/s0" else "green", "reason": "r"}
        res = finish(cands(5), now=NOW, limit=5, quick_check=2, quick_check_fn=fn, quick_check_workers=4,
                     quick_check_budget=6, hide_red=True)
        self.assertEqual([(c.repo, c.quick_check is not None) for c in res.candidates],
                         [("a/s1", True), ("a/s2", True), ("a/s3", False), ("a/s4", False)])


class OneHostPauseTest(unittest.TestCase):
    def test_two_threads_asking_one_host_keep_its_pause(self):
        slept = []
        meet = threading.Barrier(2, timeout=5)

        def clock():  # lets the other thread run between reading the last time and writing it
            time.sleep(0.02)
            return 100.0
        http = Http(cache_dir=None, user_agent="t", github_token=None, min_interval={"slow.example": 1.0},
                    monotonic=clock, sleep=slept.append)

        def ask():
            meet.wait()
            http._throttle("slow.example")
        threads = [threading.Thread(target=ask) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(slept, [1.0])


class SearchCommandTest(unittest.TestCase):
    """The search command checks a few at once, and its check is safe to call from several threads."""

    def search(self, argv, **patches):
        from tests.test_categories import AnyGithub
        cli = load_cli()
        seen = {}

        def fake(*_args, **kw):
            seen.update(kw)
            return SearchResult([], [], [], 0)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"UAS_HOME": tmp}), \
                mock.patch.object(cli.finder, "run_search", fake), \
                mock.patch.object(cli.categories, "category_search", fake), \
                mock.patch.object(cli, "curated_repos", return_value={}), \
                mock.patch.multiple(cli, **patches) if patches else mock.patch.dict({}):
            code, out = run_cli_inproc(cli, argv, gh=GitHub(AnyGithub({})))
        self.assertEqual(code, 0, out)
        return cli, seen

    def test_both_searches_check_several_at_once(self):
        for argv in (["search", "excel", "--quick-check", "5"], ["search", "--category", "video.shorts"]):
            with self.subTest(argv=argv):
                cli, seen = self.search(argv)
                self.assertGreater(cli.QUICK_CHECK_WORKERS, 1)
                self.assertEqual(seen["quick_check_workers"], cli.QUICK_CHECK_WORKERS)

    def test_the_official_index_is_read_once_by_checks_at_the_same_time(self):
        reads = []

        def index(_gh):
            reads.append(1)
            time.sleep(0.05)  # the other checks start meanwhile
            return {}
        cli, seen = self.search(["search", "excel", "--quick-check", "5"], _official_index=index)
        check = seen["quick_check_fn"]
        rated = []

        def quick_check(target, gh, **kw):
            rated.append(kw["third_party_http"] is not None)
            return {"mark": "green", "reason": "ok"}
        meet = threading.Barrier(4, timeout=5)

        def run(i):
            meet.wait()
            check(Candidate(name="s%d" % i, kind="skill", repo="someone/s%d" % i, subpath="", sources=["x"]))
        with mock.patch.object(cli.quick, "quick_check", quick_check), mock.patch.object(cli, "_official_index", index):
            threads = [threading.Thread(target=run, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(len(reads), 1)
        self.assertEqual(rated, [True] * 4)


if __name__ == "__main__":
    unittest.main()
