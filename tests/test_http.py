import gzip
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS, FakeHttp

sys.path.insert(0, str(SCRIPTS))
from uaslib import http as uhttp, procrun  # noqa: E402
from uaslib.http import Http, HttpError, LimitReserved, RateLimited  # noqa: E402

GH_FOLDERS = procrun._gh_folders  # the real one: the tests of the GitHub CLI replace it


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        srv = self.server
        srv.hits[self.path] = srv.hits.get(self.path, 0) + 1
        srv.last_headers = dict(self.headers)
        status, headers, body = 200, {}, b"ok"
        if self.path == "/counter":
            body = str(srv.hits[self.path]).encode()
        elif self.path == "/json":
            body = json.dumps({"a": 1}).encode()
        elif self.path == "/ratelimited":
            status = 403
            headers = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1700000000"}
        elif self.path == "/missing":
            status = 404
        elif self.path == "/stop429":
            status, headers = 429, {"Retry-After": "30"}
        elif self.path == "/stop403":
            status = 403
        elif self.path == "/stophuge":
            status, headers = 429, {"Retry-After": "9" * 5000}
        elif self.path == "/stop403ra":
            status, headers = 403, {"Retry-After": "30"}
        elif self.path == "/big":
            body = b"x" * 1000
        elif self.path == "/remaining":
            headers = {"X-RateLimit-Remaining": "42"}
        elif self.path.startswith("/left/"):
            headers = {"X-RateLimit-Remaining": self.path.split("/")[2]}
        elif self.path.startswith("/search/"):
            headers = {"X-RateLimit-Remaining": "3"}
        elif self.path == "/redir":
            status, headers = 302, {"Location": "/counter"}
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        if self.path.startswith("/packed"):
            body = gzip.compress(b"x" * 1000 + os.urandom(500))
        # "/cut...": the line breaks off in the middle of the answer, the first time or always
        cut = self.path.startswith(("/cut", "/packed-cut")) and (srv.hits[self.path] == 1 or "always" in self.path)
        if self.path.startswith("/packed"):
            self.send_header("Content-Encoding", "gzip")
        if "nolength" not in self.path:
            self.send_header("Content-Length", str(len(body) + (0 if self.path.startswith("/packed") else 5 if cut else 0)))
        self.end_headers()
        self.wfile.write(body[:-200] if cut and self.path.startswith("/packed") else body)


class HttpTest(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.server.hits = {}
        self.server.last_headers = {}
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.tmp = tempfile.TemporaryDirectory()
        self.http = self.make()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
        self.tmp.cleanup()

    def make(self, **kw):
        args = dict(cache_dir=Path(self.tmp.name) / "cache", user_agent="UltimateAISkill/0.1.0 (+x)",
                    github_token=None, min_interval={}, plain_http_hosts=("127.0.0.1",))
        args.update(kw)
        return Http(**args)

    def url(self, path):
        return "http://127.0.0.1:%d%s" % (self.server.server_address[1], path)

    def test_sends_user_agent(self):
        self.http.get_text(self.url("/echo-headers"))
        self.assertTrue(self.server.last_headers["User-Agent"].startswith("UltimateAISkill/"))

    def test_an_answer_that_breaks_off_is_asked_again_and_never_kept(self):
        """Full run of 1.3.0 on a slow line (3.4, 8.7): half an answer of GitHub was taken for all of it and kept for a day,
        and every check of that repository failed on it."""
        slept = []
        h = self.make(sleep=slept.append)
        self.assertEqual((h.get_text(self.url("/cut")), self.server.hits["/cut"], len(slept)), ("ok", 2, 1))
        with self.assertRaises(HttpError):
            h.get_text(self.url("/cut-always"))
        self.assertEqual(self.server.hits["/cut-always"], 2)
        self.assertIsNone(h.cached_text(self.url("/cut-always")))
        self.assertEqual((h.get_text(self.url("/cut")), self.server.hits["/cut"]), ("ok", 2))  # the whole one is kept

    def test_a_packed_answer_that_breaks_off_is_asked_again(self):
        h = self.make(sleep=lambda s: None)
        for path in ("/packed-cut", "/packed-cut-nolength"):  # without a length only the packing tells
            with self.subTest(path=path):
                got = h.get_bytes(self.url(path), use_cache=False, accept="application/json")
                self.assertEqual((len(got), self.server.hits[path]), (1500, 2))
        # an answer that swells over the limit is too large, not broken off
        with self.assertRaises(uhttp.TooLarge):
            h.get_bytes(self.url("/packed"), use_cache=False, accept="application/json", max_bytes=1200)

    def test_token_only_to_api_github(self):
        h = self.make(github_token="SECRET")
        self.assertEqual(h._headers_for("https://api.github.com/repos/a/b")["Authorization"], "Bearer SECRET")
        for u in ("https://raw.githubusercontent.com/a/b/x", "https://codeload.github.com/a/b/tar.gz/x",
                  "https://skills.sh/api/search?q=x", "https://api.github.com.evil.com/x"):
            self.assertNotIn("Authorization", h._headers_for(u))

    def test_token_not_sent_to_local_server(self):
        h = self.make(github_token="SECRET")
        h.get_text(self.url("/x"))
        self.assertNotIn("Authorization", self.server.last_headers)

    def test_cache_hit_within_ttl(self):
        self.http.get_text(self.url("/counter"))
        self.http.get_text(self.url("/counter"))
        self.assertEqual(self.server.hits["/counter"], 1)

    def test_use_cache_false_bypasses(self):
        self.http.get_text(self.url("/counter"))
        self.http.get_text(self.url("/counter"), use_cache=False)
        self.assertEqual(self.server.hits["/counter"], 2)

    def test_expired_cache_refetched(self):
        h = self.make(ttl=0)
        h.get_text(self.url("/counter"))
        h.get_text(self.url("/counter"))
        self.assertEqual(self.server.hits["/counter"], 2)

    def test_get_json(self):
        self.assertEqual(self.http.get_json(self.url("/json")), {"a": 1})

    def test_redirects_can_be_refused(self):
        # Task 21b fix round 1 (M5): skills.sh requests never follow a redirect
        with self.assertRaises(HttpError) as cm:
            self.http.get_text(self.url("/redir"), use_cache=False, follow_redirects=False)
        self.assertEqual(cm.exception.status, 302)
        self.assertNotIn("/counter", self.server.hits)
        self.assertEqual(self.http.get_text(self.url("/redir"), use_cache=False), "1")  # the default follows

    def test_404_raises_http_error(self):
        with self.assertRaises(HttpError) as cm:
            self.http.get_text(self.url("/missing"))
        self.assertEqual(cm.exception.status, 404)

    def test_403_with_zero_remaining_raises_rate_limited(self):
        h = self.make(github_host="127.0.0.1")
        with self.assertRaises(RateLimited) as cm:
            h.get_json(self.url("/ratelimited"))
        self.assertEqual(cm.exception.reset_at, 1700000000)
        self.assertEqual(h.github_remaining, 0)

    def test_backs_off_after_429_and_403_without_asking_again(self):
        clock = {"t": 100.0}
        for path, status in (("/stop429", 429), ("/stop403ra", 403)):
            h = self.make(monotonic=lambda: clock["t"], sleep=lambda s: None)
            for _ in range(3):
                with self.assertRaises(HttpError) as cm:
                    h.get_text(self.url(path), use_cache=False)
                self.assertEqual(cm.exception.status, status)
            self.assertEqual(self.server.hits[path], 1)  # the other two never left
            clock["t"] += 3601  # after the pause the host is asked again
            with self.assertRaises(HttpError):
                h.get_text(self.url(path), use_cache=False)
            self.assertEqual(self.server.hits[path], 2)
            self.server.hits[path] = 0

    def test_a_plain_403_never_blocks_the_host(self):
        for kw in ({}, {"github_host": "127.0.0.1"}):
            h = self.make(**kw)
            for _ in range(3):
                with self.assertRaises(HttpError) as cm:
                    h.get_text(self.url("/stop403"), use_cache=False)
                self.assertEqual(cm.exception.status, 403)
                self.assertNotIn("backing off", str(cm.exception))
            h.get_text(self.url("/remaining"), use_cache=False)  # the next request still goes out
        self.assertEqual(self.server.hits["/stop403"], 6)

    def test_403_with_retry_after_blocks_even_the_github_host(self):
        h = self.make(github_host="127.0.0.1")
        with self.assertRaises(HttpError):
            h.get_text(self.url("/stop403ra"), use_cache=False)
        with self.assertRaises(HttpError) as cm:
            h.get_text(self.url("/remaining"), use_cache=False)
        self.assertIn("backing off", str(cm.exception))
        self.assertEqual(self.server.hits.get("/remaining", 0), 0)

    def test_a_refusal_carries_its_retry_after(self):
        # 1.5.0: a source keeps the pause it was given for its later runs, so up to a day and not only an hour
        h = self.make()
        for path, seconds in (("/stop429", 30), ("/stop403ra", 30), ("/stop403", None), ("/missing", None)):
            h._blocked.clear()
            with self.assertRaises(HttpError) as cm:
                h.get_text(self.url(path), use_cache=False)
            self.assertEqual(cm.exception.retry_after, seconds, path)
        self.assertEqual(uhttp._retry_after_seconds("7200", 0, 86400), 7200)
        self.assertEqual(uhttp._retry_after_seconds("9" * 11, 0, 86400), 86400)

    def test_429_blocks_a_plain_host_but_not_on_github_without_a_signal(self):
        h = self.make()
        with self.assertRaises(HttpError):
            h.get_text(self.url("/stop429"), use_cache=False)
        with self.assertRaises(HttpError) as cm:
            h.get_text(self.url("/remaining"), use_cache=False)
        self.assertIn("backing off", str(cm.exception))

    def test_retry_after_as_a_date_and_garbage(self):
        from email.utils import format_datetime
        from datetime import datetime, timezone
        now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        secs = uhttp._retry_after_seconds
        self.assertEqual(secs(format_datetime(datetime(2026, 12, 1, 12, 2, 0, tzinfo=timezone.utc), usegmt=True),
                              now.timestamp()), 120)
        self.assertEqual(secs(format_datetime(datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc), usegmt=True),
                              now.timestamp()), 1)  # in the past: at least 1
        self.assertEqual(secs(format_datetime(datetime(2027, 1, 1, tzinfo=timezone.utc), usegmt=True),
                              now.timestamp()), 3600)
        self.assertEqual(secs("45", 0), 45)
        self.assertEqual(secs("999999", 0), 3600)
        self.assertEqual(secs("0", 0), 1)
        for bad in ("soon", "", "-5", "12.5", "Mon, 99 Foo 2026", None, "٣"):
            self.assertEqual(secs(bad, 0), uhttp.BACKOFF_SECONDS, bad)

    def test_hostile_retry_after_values_never_raise(self):
        secs = uhttp._retry_after_seconds
        self.assertEqual(secs("9" * 5000, 0), uhttp.BACKOFF_SECONDS)  # longer than the header cap
        self.assertEqual(secs("9" * 150, 0), 3600)
        self.assertEqual(secs("9999999999", 0), 3600)  # 10 digits
        self.assertEqual(secs("1" * 11, 0), 3600)
        for bad in (b"30", bytearray(b"30"), "١٢", "30é", "ÿ" * 50, "Mon, 01 Jan 99999 00:00:00 GMT",
                    "Mon, 01 Jan 0000 00:00:00 GMT", 30, ["30"]):
            self.assertIsInstance(secs(bad, 0), (int, float), repr(bad))
        self.assertEqual(secs(b"30", 0), uhttp.BACKOFF_SECONDS)

    def test_get_bytes_raises_http_error_for_a_huge_retry_after(self):
        h = self.make()
        with self.assertRaises(HttpError) as cm:
            h.get_text(self.url("/stophuge"), use_cache=False)
        self.assertEqual(cm.exception.status, 429)
        with self.assertRaises(HttpError) as cm:
            h.get_text(self.url("/remaining"), use_cache=False)
        self.assertIn("backing off", str(cm.exception))

    def test_github_remaining_tracked(self):
        h = self.make(github_host="127.0.0.1")
        h.get_text(self.url("/remaining"))
        self.assertEqual(h.github_remaining, 42)

    def test_the_search_limit_is_another_one(self):
        # GitHub counts searches apart (10 a minute): what is left of them says nothing about the other requests
        h = self.make(github_host="127.0.0.1")
        h.get_text(self.url("/left/42"))
        h.get_text(self.url("/search/repositories?q=x"))
        self.assertEqual(h.github_remaining, 42)

    def test_the_last_requests_are_kept_when_a_reserve_is_asked(self):
        # the DeepSeek Harness test: the lists used the hour's limit up, and the chosen skill could not be checked
        h = self.make(github_host="127.0.0.1")
        h.github_floor = 10
        h.get_text(self.url("/left/11"))
        h.get_text(self.url("/left/10"))
        with self.assertRaises(LimitReserved) as cm:
            h.get_text(self.url("/counter"))
        self.assertIsInstance(cm.exception, RateLimited)  # whoever stops at the limit stops here too
        self.assertNotIn("/counter", self.server.hits)
        self.assertEqual(h.get_text(self.url("/left/11")), "ok")  # what is in the cache costs nothing
        h.get_text(self.url("/search/repositories?q=x"))  # and the searches have their own limit
        h.github_floor = 0
        self.assertEqual(h.get_text(self.url("/counter")), "1")  # the chosen one: no reserve

    def test_no_reserve_by_default_and_none_for_other_hosts(self):
        h = self.make(github_host="127.0.0.1")
        h.get_text(self.url("/left/1"))
        self.assertEqual(h.get_text(self.url("/counter")), "1")
        other = self.make()
        other.github_floor = 10
        other.github_remaining = 0
        self.assertEqual(other.get_text(self.url("/json")), '{"a": 1}')

    def test_non_github_host_does_not_affect_rate_limit_state(self):
        with self.assertRaises(HttpError) as cm:
            self.http.get_json(self.url("/ratelimited"))
        self.assertNotIsInstance(cm.exception, RateLimited)
        self.assertIsNone(self.http.github_remaining)
        self.http._blocked.clear()  # the 403 above made this host back off; not what is tested here
        self.http.get_text(self.url("/remaining"))
        self.assertIsNone(self.http.github_remaining)

    def _redirect(self, handler, newurl):
        req = urllib.request.Request("https://api.github.com/repos/a/b/tarball",
                                     headers={"User-Agent": "x"})
        req.add_header("Authorization", "Bearer SECRET")
        req.add_unredirected_header("Authorization", "Bearer SECRET")
        return handler.redirect_request(req, None, 302, "Found", {}, newurl)

    def test_redirect_to_other_host_strips_authorization(self):
        new = self._redirect(uhttp._SafeRedirect(), "https://codeload.github.com/a/b/tar.gz/x")
        self.assertIsNotNone(new)
        self.assertNotIn("authorization", [k.lower() for k in new.headers])
        self.assertNotIn("authorization", [k.lower() for k in new.unredirected_hdrs])
        self.assertIn("user-agent", [k.lower() for k in new.headers])

    def test_redirect_to_an_address_with_userinfo_is_refused(self):
        # issue #22 (review): a redirect target with a name, a password or an escaped "@" is never followed
        for newurl in ("https://user:pw@evil.example/", "https://user@evil.example/x", "https://@evil.example/",
                       "https://user%40evil.example/x", "https://evil.example%2Fx/", "https://a%2540b.example/"):
            with self.subTest(newurl=newurl):
                with self.assertRaises(HttpError) as cm:
                    self._redirect(uhttp._SafeRedirect(), newurl)
                self.assertEqual(cm.exception.status, 302)
        self.assertIsNotNone(self._redirect(uhttp._SafeRedirect(), "https://codeload.github.com/a/b?x=a@b%40"))

    def test_redirect_to_api_github_keeps_authorization(self):
        new = self._redirect(uhttp._SafeRedirect(), "https://api.github.com/other")
        keys = [k.lower() for k in list(new.headers) + list(new.unredirected_hdrs)]
        self.assertIn("authorization", keys)

    def test_max_bytes_enforced(self):
        with self.assertRaises(HttpError):
            self.http.get_bytes(self.url("/big"), max_bytes=10)

    def test_connection_failure_is_http_error(self):
        with self.assertRaises(HttpError):
            self.http.get_text("http://127.0.0.1:1/x", use_cache=False)

    @staticmethod
    def clocks():
        """A clock that the fake sleep moves on: (now, slept, the keywords of Http)."""
        now, slept = [100.0], []

        def fake_sleep(s):
            slept.append(s)
            now[0] += s
        return now, slept, dict(monotonic=lambda: now[0], now=lambda: now[0], sleep=fake_sleep)

    def two_requests(self, first, second, now, use_cache=True):
        first.get_text(self.url("/a"), use_cache=use_cache)
        now[0] += 3
        second.get_text(self.url("/b"), use_cache=use_cache)

    def test_min_interval_per_host(self):
        now, slept, clock = self.clocks()
        h = self.make(min_interval={"127.0.0.1": 10.0}, **clock)
        self.two_requests(h, h, now)
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 7.0, places=3)

    def test_the_pause_holds_across_processes(self):
        """Self-test of 0.3.5: agents ran reviews of three candidates in three processes at once, each with a pause
        of its own, so Habr got three requests at once (its robots.txt asks for one in 10 seconds)."""
        now, slept, clock = self.clocks()
        first = self.make(min_interval={"127.0.0.1": 10.0}, **clock)
        second = self.make(min_interval={"127.0.0.1": 10.0}, **clock)  # another process: the same cache folder
        self.two_requests(first, second, now)
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 7.0, places=3)

    def test_with_no_cache_folder_the_pause_is_kept_in_the_process(self):
        now, slept, clock = self.clocks()
        h = self.make(cache_dir=None, min_interval={"127.0.0.1": 10.0}, **clock)
        self.two_requests(h, h, now, use_cache=False)
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 7.0, places=3)

    def test_a_pace_folder_that_cannot_be_made_keeps_the_pause_in_the_process(self):
        cache = Path(self.tmp.name) / "cache"
        cache.mkdir()
        (cache / "pace").write_bytes(b"")  # a file where the folder should be, as a read-only sandbox refuses it
        now, slept, clock = self.clocks()
        h = self.make(min_interval={"127.0.0.1": 10.0}, **clock)
        self.two_requests(h, h, now)
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 7.0, places=3)

    def test_a_lock_left_by_a_stopped_process_is_taken_over(self):
        pace = Path(self.tmp.name) / "cache" / "pace"
        pace.mkdir(parents=True)
        lock = pace / "127.0.0.1.lock"
        lock.write_bytes(b"")
        old = time.time() - 120
        os.utime(lock, (old, old))
        now, slept, clock = self.clocks()
        self.make(min_interval={"127.0.0.1": 10.0}, **clock).get_text(self.url("/a"))
        self.assertEqual((slept, lock.exists()), ([], False))
        self.assertTrue((pace / "127.0.0.1").exists())

    def test_a_lock_held_too_long_is_left_alone_and_the_pause_kept_in_the_process(self):
        pace = Path(self.tmp.name) / "cache" / "pace"
        pace.mkdir(parents=True)
        lock = pace / "127.0.0.1.lock"
        lock.write_bytes(b"")  # a live process holds it
        now, slept, clock = self.clocks()
        h = self.make(min_interval={"127.0.0.1": 10.0}, **clock)
        h.get_text(self.url("/a"))
        self.assertAlmostEqual(sum(slept), uhttp.PACE_LOCK_WAIT, delta=0.2)
        self.assertTrue(lock.exists())

    def test_waiting_processes_queue_up(self):
        now, slept, clock = self.clocks()
        hosts = [self.make(min_interval={"127.0.0.1": 10.0}, **clock) for _ in range(3)]
        waits = [h._shared_wait("127.0.0.1", 10.0) for h in hosts]  # three processes at the same moment
        self.assertEqual(waits, [0.0, 10.0, 20.0])

    def test_a_stamp_from_the_future_waits_one_pause_at_most(self):
        pace = Path(self.tmp.name) / "cache" / "pace"
        pace.mkdir(parents=True)
        (pace / "127.0.0.1").write_bytes(b"99999999999")  # a clock set back, or a planted file
        now, slept, clock = self.clocks()
        self.make(min_interval={"127.0.0.1": 10.0}, **clock).get_text(self.url("/a"))
        self.assertLessEqual(sum(slept), 10.0)

    def test_only_hosts_with_a_pause_leave_a_stamp(self):
        self.http.get_text(self.url("/a"))
        self.assertFalse((Path(self.tmp.name) / "cache" / "pace").exists())


class HttpCacheTest(unittest.TestCase):
    """Issue #20: the day cache is written atomically, a cached body is checked (size first) before it is
    used, and a stamp from the future, or one that is not a finite number, is stale."""

    URL = "https://example.com/x"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = Path(self.tmp.name) / "cache"
        self.clock = [1_000_000.0]
        self.http = Http(cache_dir=self.cache, user_agent="UltimateAISkill/0.1.0 (+x)", github_token=None,
                         min_interval={}, now=lambda: self.clock[0])

    def paths(self):
        return self.http._cache_paths(self.URL)

    def meta(self):
        return json.loads(self.paths()[1].read_text(encoding="utf-8"))

    def set_meta(self, **kw):
        self.paths()[1].write_text(json.dumps(dict(self.meta(), **kw)), encoding="utf-8")

    def test_a_fresh_entry_is_served(self):
        self.http._cache_write(self.URL, b"body")
        self.assertEqual(self.http._cache_read(self.URL, 100), b"body")
        self.clock[0] += 86399
        self.assertEqual(self.http._cache_read(self.URL, 100), b"body")
        self.clock[0] += 1
        self.assertIsNone(self.http._cache_read(self.URL, 100))

    def test_a_stamp_from_the_future_is_stale(self):
        self.http._cache_write(self.URL, b"body")
        for ahead in (1, 3600, 10 ** 9):
            with self.subTest(ahead=ahead):
                self.set_meta(fetched_at=self.clock[0] + ahead)
                self.assertIsNone(self.http._cache_read(self.URL, 100))

    def test_a_stamp_that_is_not_a_finite_number_is_stale(self):
        # the meta of a real write (size and digest right), with only its stamp replaced as raw JSON
        self.http._cache_write(self.URL, b"body")
        _body, meta = self.paths()
        good = json.loads(meta.read_text(encoding="utf-8"))
        self.assertEqual(set(good), {"url", "fetched_at", "size", "sha256"})

        def stamp(raw):
            meta.write_text(json.dumps(dict(good, fetched_at="@STAMP@")).replace('"@STAMP@"', raw), encoding="utf-8")

        stamp(repr(self.clock[0] - 10))  # positive control: a finite stamp of ten seconds ago is served
        self.assertEqual(self.http._cache_read(self.URL, 100), b"body")
        stamp(str(int(self.clock[0])))  # an integer stamp is a number too
        self.assertEqual(self.http._cache_read(self.URL, 100), b"body")
        for raw in ("NaN", "Infinity", "-Infinity", "true", "false", '"1000000"', "null", "[]", "1" + "0" * 400):
            with self.subTest(raw=raw):
                stamp(raw)
                self.assertIsNone(self.http._cache_read(self.URL, 100))

    def test_a_torn_or_swapped_body_is_not_served(self):
        self.http._cache_write(self.URL, b"0123456789")
        body, _meta = self.paths()
        body.write_bytes(b"01234")  # cut short, as by a crash in the middle of an old-style write
        self.assertIsNone(self.http._cache_read(self.URL, 100))
        body.write_bytes(b"0123456789" + b"tail")  # longer than recorded
        self.assertIsNone(self.http._cache_read(self.URL, 100))
        body.write_bytes(b"9876543210")  # same length, other bytes: another answer's body
        self.assertIsNone(self.http._cache_read(self.URL, 100))

    def test_an_entry_without_its_size_is_stale(self):
        body, meta = self.paths()
        self.cache.mkdir(parents=True)
        body.write_bytes(b"old style")
        meta.write_text(json.dumps({"url": self.URL, "fetched_at": self.clock[0]}), encoding="utf-8")
        self.assertIsNone(self.http._cache_read(self.URL, 100))

    def test_the_size_is_checked_before_the_body_is_read(self):
        self.http._cache_write(self.URL, b"x" * 1000)
        body, _meta = self.paths()
        opened = []
        real_open = open

        def spy(file, *a, **k):
            opened.append(Path(file).name)
            return real_open(file, *a, **k)

        with mock.patch.object(uhttp, "open", spy, create=True):
            self.assertIsNone(self.http._cache_read(self.URL, 999))  # over the caller's limit: not opened
            self.assertNotIn(body.name, opened)
            body.write_bytes(b"x" * 5000)  # larger than the meta says: not opened either
            self.assertIsNone(self.http._cache_read(self.URL, 10 ** 6))
            self.assertNotIn(body.name, opened)

    def test_a_huge_meta_file_is_not_read_whole(self):
        _body, meta = self.paths()
        self.http._cache_write(self.URL, b"body")
        meta.write_text('{"url": "%s", "fetched_at": %r, "size": 4, "pad": "%s"}'
                        % (self.URL, self.clock[0], "p" * (uhttp.CACHE_META_MAX_BYTES + 10)), encoding="utf-8")
        self.assertIsNone(self.http._cache_read(self.URL, 100))

    def test_writes_go_through_a_temporary_file_and_replace(self):
        self.http._cache_write(self.URL, b"first")
        replaced = []
        real = os.replace

        def spy(src, dst):
            replaced.append((Path(src).parent, Path(dst).name))
            return real(src, dst)

        with mock.patch.object(uhttp.os, "replace", spy):
            self.http._cache_write(self.URL, b"second")
        body, meta = self.paths()
        self.assertEqual(sorted(name for _d, name in replaced), sorted([body.name, meta.name]))
        self.assertTrue(all(d == self.cache for d, _n in replaced))  # the same folder: a rename, not a copy
        self.assertEqual(self.http._cache_read(self.URL, 100), b"second")
        self.assertEqual(sorted(p.name for p in self.cache.iterdir()), sorted([body.name, meta.name]))

    def test_a_failed_write_leaves_no_temporary_file_and_no_wrong_answer(self):
        self.http._cache_write(self.URL, b"first")
        with mock.patch.object(uhttp.os, "replace", side_effect=OSError("disk full")):
            self.http._cache_write(self.URL, b"second!")  # a cache: the failure is swallowed
        body, meta = self.paths()
        self.assertEqual(sorted(p.name for p in self.cache.iterdir()), sorted([body.name, meta.name]))
        self.assertEqual(self.http._cache_read(self.URL, 100), b"first")

    def test_a_failure_between_body_and_meta_never_serves_the_wrong_body(self):
        self.http._cache_write(self.URL, b"first")
        real, calls = os.replace, []

        def body_only(src, dst):  # the body is replaced, then the meta write fails
            calls.append(dst)
            if len(calls) > 1:
                raise OSError("disk full")
            return real(src, dst)

        with mock.patch.object(uhttp.os, "replace", body_only):
            self.http._cache_write(self.URL, b"second")
        self.assertIn(self.http._cache_read(self.URL, 100), (None, b"second"))
        self.assertEqual(len(list(self.cache.iterdir())), 2)


class DefaultHttpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.dict(os.environ, {"UAS_HOME": self.tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        for k in ("GITHUB_TOKEN", "GH_TOKEN"):
            os.environ.pop(k, None)
        self.addCleanup(self.tmp.cleanup)

    def test_builtin_intervals_and_cache_dir(self):
        with mock.patch.object(uhttp, "find_program", return_value=None):
            h = uhttp.default_http()
        self.assertEqual(h.min_interval["habr.com"], 10.0)
        self.assertEqual(Path(h.cache_dir), Path(self.tmp.name) / "cache")
        self.assertIsNone(h.github_token)
        self.assertTrue(h.user_agent.startswith("UltimateAISkill/"))

    def test_token_env_order(self):
        os.environ["GH_TOKEN"] = "b"
        with mock.patch.object(uhttp, "find_program", return_value=None):
            self.assertEqual(uhttp.default_http().github_token, "b")
            os.environ["GITHUB_TOKEN"] = "a"
            self.assertEqual(uhttp.default_http().github_token, "a")

    def test_sources_json_merge(self):
        data = Path(self.tmp.name) / "data"
        data.mkdir()
        (data / "sources.json").write_text(json.dumps({"sources": [
            {"url": "https://example.org/x", "min_interval": 2.5}, {"url": "https://n.org/"}]}))
        with mock.patch.object(uhttp, "data_dir", return_value=data), \
                mock.patch.object(uhttp, "find_program", return_value=None):
            h = uhttp.default_http()
        self.assertEqual(h.min_interval["example.org"], 2.5)
        self.assertNotIn("n.org", h.min_interval)
        self.assertEqual(h.min_interval["habr.com"], 10.0)

    def test_broken_sources_json_ok(self):
        data = Path(self.tmp.name) / "data"
        data.mkdir()
        (data / "sources.json").write_text("{not json")
        with mock.patch.object(uhttp, "data_dir", return_value=data), \
                mock.patch.object(uhttp, "find_program", return_value=None):
            self.assertEqual(uhttp.default_http().min_interval["habr.com"], 10.0)


class HttpsOnlyTest(unittest.TestCase):
    """Final review: get_bytes asks https addresses only."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.secret = Path(self.tmp.name) / "secret.txt"
        self.secret.write_text("local file")
        self.http = Http(cache_dir=Path(self.tmp.name) / "cache", user_agent="UltimateAISkill/0.1.0 (+x)",
                         github_token=None, min_interval={})

    def test_other_schemes_are_refused_before_any_request(self):
        opened = []
        urls = ("http://example.com/x", self.secret.as_uri(), "file:///etc/hosts", "ftp://example.com/x",
                "HTTP://example.com/x", "data:text/plain,hi", "//example.com/x", "example.com/x", "", "https://",
                "gopher://example.com/", "jar:https://example.com/x!/y", "https:example.com/x")
        with mock.patch.object(self.http._opener, "open", side_effect=lambda *a, **k: opened.append(a)), \
                mock.patch.object(self.http._opener_no_redirect, "open", side_effect=lambda *a, **k: opened.append(a)):
            for url in urls:
                for kw in ({}, {"use_cache": False}, {"follow_redirects": False}):
                    with self.subTest(url=url, kw=kw), self.assertRaises(HttpError):
                        self.http.get_bytes(url, **kw)
        self.assertEqual(opened, [])

    def test_an_address_with_userinfo_is_refused_before_any_request(self):
        # issue #22: a name or password before the host is never sent anywhere, on https or plain http
        opened = []
        local = Http(cache_dir=Path(self.tmp.name) / "cache", user_agent="UltimateAISkill/0.1.0 (+x)",
                     github_token=None, min_interval={}, plain_http_hosts=("127.0.0.1",))
        urls = ("https://user@example.com/x", "https://user:pw@example.com/x", "https://:@example.com/x",
                "https://@example.com/x", "https://user@api.github.com/repos/a/b", "HTTPS://u@Example.com/x",
                "https://a@b@example.com/x", "https://user%40x@example.com/x")
        for h in (self.http, local):
            with mock.patch.object(h._opener, "open", side_effect=lambda *a, **k: opened.append(a)), \
                    mock.patch.object(h._opener_no_redirect, "open", side_effect=lambda *a, **k: opened.append(a)):
                for url in urls + ("http://u@127.0.0.1:8080/x", "http://u:p@127.0.0.1/x"):
                    for kw in ({}, {"use_cache": False}, {"follow_redirects": False}):
                        with self.subTest(url=url, kw=kw), self.assertRaises(HttpError):
                            h.get_bytes(url, **kw)
        self.assertEqual(opened, [])

    def test_a_cached_answer_for_an_address_with_userinfo_is_not_served(self):
        url = "https://user@example.com/x"
        self.http._cache_write(url, b"poisoned")
        with self.assertRaises(HttpError):
            self.http.get_bytes(url)

    def test_a_percent_sign_in_the_host_part_is_refused(self):
        # issue #22 (review): "%40" is an escaped "@"; no address of ours has "%" before the path
        for url in ("https://user%40evil.com/x", "https://evil.com%2F@x/", "https://example.com%3A443/x",
                    "https://%65xample.com/x"):
            with self.subTest(url=url), self.assertRaises(HttpError):
                self.http._require_https(url)
        self.http._require_https("https://example.com/a%40b?c=%41")  # in the path or query: allowed

    def test_an_address_that_is_not_text_is_an_http_error(self):
        # review: the base raised HttpError for these, never TypeError
        for url in (None, b"https://example.com/x", b"https://u@example.com/x", 5, ["https://example.com/"],
                    bytearray(b"https://example.com/x")):
            for kw in ({}, {"use_cache": False}):
                with self.subTest(url=url, kw=kw), self.assertRaises(HttpError):
                    self.http.get_bytes(url, **kw)

    def test_a_plain_address_and_a_port_still_pass(self):
        for url in ("https://example.com/x", "https://example.com:8443/x?a=b@c", "https://example.com/a@b"):
            with self.subTest(url=url):
                self.http._require_https(url)  # no exception: "@" in the path or query is not userinfo

    def test_a_cached_answer_of_another_scheme_is_not_served(self):
        url = "http://example.com/x"
        self.http._cache_write(url, b"poisoned")
        with self.assertRaises(HttpError):
            self.http.get_bytes(url)

    def test_the_default_client_allows_no_plain_http_host(self):
        with mock.patch.dict(os.environ, {"UAS_HOME": self.tmp.name}), \
                mock.patch.object(uhttp, "find_program", return_value=None):
            self.assertEqual(uhttp.default_http().plain_http_hosts, frozenset())

    def test_https_is_asked(self):
        class Resp:
            status, headers = 200, {}

            def read(self, n=-1):
                return b"ok"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.object(self.http._opener, "open", return_value=Resp()):
            self.assertEqual(self.http.get_bytes("https://example.com/x", use_cache=False), b"ok")


class GhProgramTest(unittest.TestCase):
    """C1: the GitHub CLI is looked up only in the absolute folders of PATH and never as a batch file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = Path(self.tmp.name) / "project"
        self.cwd.mkdir()
        self.marker = Path(self.tmp.name) / "ran.txt"
        old = os.getcwd()
        os.chdir(self.cwd)
        self.addCleanup(os.chdir, old)
        env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN")}
        env["UAS_HOME"] = str(Path(self.tmp.name) / "home")
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        # a GitHub CLI really installed on this computer (the CI machines have one) is not what is tested here
        own = mock.patch.object(procrun, "_gh_folders", lambda: [])
        own.start()
        self.addCleanup(own.stop)

    def test_a_gh_installed_a_moment_ago_is_found_without_a_restart(self):
        # a running app keeps the PATH it started with: the folders winget and Homebrew install into come after it
        folder = Path(self.tmp.name) / "GitHub CLI"
        folder.mkdir()
        exe = folder / ("gh.exe" if os.name == "nt" else "gh")
        with mock.patch.dict(os.environ, {"PATH": ""}), mock.patch.object(procrun, "_gh_folders", lambda: [folder]):
            self.assertIsNone(uhttp._gh_program())
            exe.write_bytes(b"MZ")
            exe.chmod(0o755)
            self.assertEqual(uhttp._gh_program(), str(exe))
            self.assertIsNone(procrun.find_program("codex"))  # only gh is looked for there

    def plant(self, folder, name="gh.bat"):
        if os.name == "nt":
            (folder / name).write_text('@echo off\r\necho planted> "%s"\r\necho tok\r\n' % self.marker)
        else:
            f = folder / "gh"
            f.write_text('#!/bin/sh\necho planted > "%s"\necho tok\n' % self.marker)
            f.chmod(0o755)

    def test_a_gh_planted_in_the_current_folder_is_not_found_and_not_run(self):
        self.plant(self.cwd)
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        # PATH with the current folder written as relative entries: they are skipped
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join([".", "", str(empty)])}):
            self.assertIsNone(uhttp._gh_program())
            self.assertIsNone(uhttp._github_token())
        self.assertFalse(self.marker.exists())

    @unittest.skipUnless(os.name == "nt", "batch launchers are a Windows matter")
    def test_a_batch_gh_on_path_is_refused(self):
        bindir = Path(self.tmp.name) / "bin"
        bindir.mkdir()
        for name in ("gh.bat", "gh.cmd"):
            self.plant(bindir, name)
        with mock.patch.dict(os.environ, {"PATH": str(bindir), "PATHEXT": ".BAT;.CMD"}):
            self.assertIsNone(uhttp._gh_program())
            self.assertIsNone(uhttp._github_token())
        self.assertFalse(self.marker.exists())

    @unittest.skipUnless(os.name == "nt", "batch launchers are a Windows matter")
    def test_a_batch_gh_on_path_does_not_hide_the_real_program(self):
        # DeepSeek Harness test 2026-12-14: an agent put a gh.cmd launcher on PATH, and the plugin lost the GitHub CLI
        bindir, later, own = (Path(self.tmp.name) / d for d in ("bin", "later", "GitHub CLI"))
        for d in (bindir, later, own):
            d.mkdir()
        self.plant(bindir, "gh.cmd")
        (own / "gh.exe").write_bytes(b"MZ")
        with mock.patch.dict(os.environ, {"PATH": str(bindir), "PATHEXT": ".COM;.EXE;.BAT;.CMD"}), \
                mock.patch.object(procrun, "_gh_folders", lambda: [own]):
            self.assertEqual(uhttp._gh_program(), str(own / "gh.exe"))  # winget's own folder, after PATH
        (later / "gh.exe").write_bytes(b"MZ")
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join([str(bindir), str(later)]),
                                          "PATHEXT": ".COM;.EXE;.BAT;.CMD"}):
            self.assertEqual(uhttp._gh_program(), str(later / "gh.exe"))  # the next folder of PATH
            self.assertEqual(procrun.find_program("gh"), str(bindir / "gh.cmd"))  # elsewhere: as Windows finds it
        self.assertFalse(self.marker.exists())

    @unittest.skipUnless(os.name == "nt", "the folders of winget")
    def test_the_folders_of_winget_are_absolute_and_come_from_windows(self):
        own = {"ProgramFiles": r"C:\Program Files", "ProgramW6432": r"C:\Program Files",
               "LOCALAPPDATA": r"C:\Users\u\AppData\Local"}
        ours = r"C:\Users\u\.ultimateaiskill"  # where `sign-in` puts GitHub's program: after the computer's own
        with mock.patch.dict(os.environ, dict(own, UAS_HOME=ours)):
            self.assertEqual([str(f) for f in GH_FOLDERS()], [
                r"C:\Program Files\GitHub CLI",
                r"C:\Users\u\AppData\Local\Microsoft\WinGet\Links",
                r"C:\Users\u\AppData\Local\Microsoft\WinGet\Packages"
                r"\GitHub.cli_Microsoft.Winget.Source_8wekyb3d8bbwe\bin",
                ours + r"\tools\gh"])
        # a relative or empty value would mean the current folder
        with mock.patch.dict(os.environ, {"ProgramFiles": "x", "ProgramW6432": "", "LOCALAPPDATA": ".",
                                          "UAS_HOME": "y"}):
            self.assertEqual(GH_FOLDERS(), [])

    def test_gh_runs_by_absolute_path_without_a_shell(self):
        calls = []

        class P:
            returncode, stdout = 0, b" tok \n"

        def run(argv, **kw):
            calls.append((argv, kw))
            return P()

        exe = str(Path(self.tmp.name) / "bin" / ("gh.exe" if os.name == "nt" else "gh"))
        with mock.patch.object(uhttp, "find_program", return_value=exe), \
                mock.patch.object(uhttp.subprocess, "run", run):
            self.assertEqual(uhttp._github_token(), "tok")
        argv, kw = calls[0]
        self.assertEqual(argv, [exe, "auth", "token"])
        self.assertIs(kw["shell"], False)
        self.assertEqual(kw["stdin"], uhttp.subprocess.DEVNULL)

    def test_the_module_does_not_use_shutil_which(self):
        for f in sorted(SCRIPTS.rglob("*.py")):
            text = f.read_text("utf-8")
            if f.name == "procrun.py":
                continue
            self.assertFalse("shutil" + ".which(" in text, f.name)


class JsonDepthTest(unittest.TestCase):
    def test_deeply_nested_json_is_http_error(self):
        # untrusted JSON (a marketplace.json, an API body) must not escape as RecursionError
        h = Http(cache_dir=None, user_agent="UltimateAISkill/0.1.0 (+x)", github_token=None, min_interval={})
        for deep in ("[" * 200000 + "]" * 200000, '{"a":' * 200000 + "1" + "}" * 200000):
            with mock.patch.object(h, "get_text", return_value=deep):
                with self.assertRaises(HttpError):
                    h.get_json("https://example.invalid/x")


class FakeHttpTest(unittest.TestCase):
    def test_routes(self):
        f = FakeHttp({"u1": b"raw", "u2": "txt", "u3": {"k": 1}, "u4": HttpError("boom", url="u4")})
        self.assertEqual(f.get_bytes("u1"), b"raw")
        self.assertEqual(f.get_text("u2"), "txt")
        self.assertEqual(f.get_json("u3"), {"k": 1})
        with self.assertRaises(HttpError):
            f.get_text("u4")


if __name__ == "__main__":
    unittest.main()


class SystemCertificatesTest(unittest.TestCase):
    """macOS test (2026-12-08): Python from python.org has no certificates of its own until "Install
    Certificates.command" runs, so every source failed with CERTIFICATE_VERIFY_FAILED. The system's own bundle
    is used then; a Python that has certificates keeps them."""

    @staticmethod
    def paths(cafile=None, capath=None):
        return mock.Mock(cafile=cafile, capath=capath)

    def test_a_mac_python_without_certificates_uses_the_system_bundle(self):
        got = uhttp.system_ca_file("darwin", self.paths(), lambda p: p == "/etc/ssl/cert.pem", lambda p: [])
        self.assertEqual(got, "/etc/ssl/cert.pem")

    def test_a_python_with_its_own_certificate_file_keeps_it(self):
        got = uhttp.system_ca_file("darwin", self.paths(cafile="/opt/homebrew/etc/openssl@3/cert.pem"),
                                   lambda p: True, lambda p: [])
        self.assertIsNone(got)

    def test_a_certificate_folder_with_files_is_enough(self):
        got = uhttp.system_ca_file("linux", self.paths(capath="/usr/lib/ssl/certs"), lambda p: True,
                                   lambda p: ["ca.pem"])
        self.assertIsNone(got)

    def test_linux_without_certificates_uses_the_first_bundle_there_is(self):
        bundle = "/etc/ssl/certs/ca-certificates.crt"
        got = uhttp.system_ca_file("linux", self.paths(capath="/usr/lib/ssl/certs"), lambda p: p == bundle,
                                   lambda p: [])
        self.assertEqual(got, bundle)

    def test_windows_uses_its_own_certificate_store(self):
        self.assertIsNone(uhttp.system_ca_file("win32", self.paths(), lambda p: True, lambda p: []))

    def test_no_bundle_on_the_system_changes_nothing(self):
        self.assertIsNone(uhttp.system_ca_file("darwin", self.paths(), lambda p: False, lambda p: []))

    def test_the_openers_check_certificates_with_that_context(self):
        with mock.patch.object(uhttp, "system_ca_file", return_value=None):
            h = Http(cache_dir=None, user_agent="t", github_token=None, min_interval={})
        for opener in (h._opener, h._opener_no_redirect):
            handlers = [x for x in opener.handlers if isinstance(x, urllib.request.HTTPSHandler)]
            self.assertEqual(len(handlers), 1)
            ctx = handlers[0]._context
            self.assertIsNotNone(ctx)
            self.assertTrue(ctx.check_hostname)


class _OkResp:
    status, headers = 200, {}

    def read(self, n=-1):
        return b"ok"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TransientRetryTest(unittest.TestCase):
    """The 3-PC test: one "Connection reset by peer" from api.github.com ended a fetch that a second try
    finished. A dropped connection is asked once more, after a pause; nothing else is."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.slept = []
        self.http = Http(cache_dir=None, user_agent="UltimateAISkill/0.1.0 (+x)", github_token=None,
                         min_interval={}, sleep=self.slept.append)

    def get(self, *failures):
        answers = list(failures) + [_OkResp()]
        calls = []

        def open_(*a, **k):
            calls.append(a)
            answer = answers.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        with mock.patch.object(self.http._opener, "open", side_effect=open_):
            try:
                return self.http.get_bytes("https://api.github.com/x", use_cache=False), len(calls)
            except HttpError as e:
                return e, len(calls)

    def test_a_dropped_connection_is_asked_once_more(self):
        for failure in (ConnectionResetError(54, "Connection reset by peer"),
                        urllib.error.URLError(ConnectionResetError(104, "Connection reset by peer")),
                        http.client.RemoteDisconnected("Remote end closed connection without response"),
                        ConnectionAbortedError(10053, "aborted")):
            with self.subTest(failure=type(failure).__name__):
                self.slept.clear()
                self.assertEqual(self.get(failure), (b"ok", 2))
                self.assertEqual(len(self.slept), 1)
                self.assertGreater(self.slept[0], 0)

    def test_only_once(self):
        reset = ConnectionResetError(54, "Connection reset by peer")
        got, calls = self.get(reset, reset)
        self.assertIsInstance(got, HttpError)
        self.assertEqual(calls, 2)

    def test_other_failures_are_not_asked_again(self):
        import ssl
        for failure in (urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed")),
                        urllib.error.URLError(OSError(11001, "getaddrinfo failed")), TimeoutError("timed out"),
                        urllib.error.URLError(PermissionError(10013, "forbidden by its access permissions"))):
            with self.subTest(failure=repr(failure)[:40]):
                got, calls = self.get(failure)
                self.assertIsInstance(got, HttpError)
                self.assertEqual(calls, 1)
