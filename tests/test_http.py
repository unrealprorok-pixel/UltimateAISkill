import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS, FakeHttp

sys.path.insert(0, str(SCRIPTS))
from uaslib import http as uhttp  # noqa: E402
from uaslib.http import Http, HttpError, RateLimited  # noqa: E402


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
        elif self.path == "/redir":
            status, headers = 302, {"Location": "/counter"}
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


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

    def test_min_interval_per_host(self):
        now = [100.0]
        slept = []

        def fake_sleep(s):
            slept.append(s)
            now[0] += s

        h = self.make(min_interval={"127.0.0.1": 10.0}, monotonic=lambda: now[0], sleep=fake_sleep)
        h.get_text(self.url("/a"))
        now[0] += 3
        h.get_text(self.url("/b"))
        self.assertEqual(len(slept), 1)
        self.assertAlmostEqual(slept[0], 7.0, places=3)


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
