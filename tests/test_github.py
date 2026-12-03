import json
import sys
import unittest
import urllib.request

from tests.helpers import SCRIPTS, FakeHttp

sys.path.insert(0, str(SCRIPTS))
from uaslib import http as uhttp  # noqa: E402
from uaslib.github import GitHub, RepoInfo, TreeEntry, TreeTruncated  # noqa: E402
from uaslib.http import Http, HttpError, RateLimited  # noqa: E402

API = "https://api.github.com"
SHA = "a" * 40
REPO_JSON = {
    "full_name": "Octo/Hello", "owner": {"login": "Octo", "type": "Organization"},
    "stargazers_count": 12, "forks_count": 3, "created_at": "2020-01-01T00:00:00Z",
    "pushed_at": "2026-01-01T00:00:00Z", "archived": False, "fork": False,
    "default_branch": "main", "description": None,
}


def gh(routes):
    fake = FakeHttp(routes)
    return GitHub(fake), fake


class RepoTest(unittest.TestCase):
    def test_parses_fields(self):
        g, _ = gh({API + "/repos/octo/hello": REPO_JSON})
        info = g.repo("octo", "hello")
        self.assertEqual(info, RepoInfo("Octo/Hello", "Octo", "Organization", 12, 3,
                                        "2020-01-01T00:00:00Z", "2026-01-01T00:00:00Z",
                                        False, False, "main", ""))

    def test_rename_returns_new_name(self):
        g, _ = gh({API + "/repos/old/name": dict(REPO_JSON, full_name="new/name")})
        self.assertEqual(g.repo("old", "name").full_name, "new/name")

    def test_404_is_http_error(self):
        g, _ = gh({API + "/repos/a/b": HttpError("HTTP 404", 404)})
        with self.assertRaises(HttpError):
            g.repo("a", "b")

    def test_rate_limited_propagates(self):
        g, _ = gh({API + "/repos/a/b": RateLimited("rl", 403)})
        with self.assertRaises(RateLimited):
            g.repo("a", "b")

    def test_malformed_json_is_http_error(self):
        for bad in ([], {"full_name": "a/b"}, dict(REPO_JSON, stargazers_count="x"),
                    dict(REPO_JSON, owner="x"), dict(REPO_JSON, archived=1)):
            g, _ = gh({API + "/repos/a/b": bad})
            with self.assertRaises(HttpError, msg=bad):
                g.repo("a", "b")

    def test_invalid_names_rejected_without_request(self):
        g, fake = gh({})
        for o, r in (("a/b", "c"), ("a", ".."), ("a", "b?x"), ("", "b"), ("a", "b#c"),
                     ("a", "b/c"), ("-a", "b"), ("a", "b c"), ("a", "b%2e")):
            with self.assertRaises(ValueError, msg=(o, r)):
                g.repo(o, r)
        self.assertEqual(fake.requests, [])


class NewlineTest(unittest.TestCase):
    def test_trailing_newline_rejected_without_request(self):
        g, fake = gh({})
        calls = (lambda: g.repo("o\n", "r"), lambda: g.repo("o", "r\n"),
                 lambda: g.user_created_at("o\n"), lambda: g.tree("o", "r", SHA + "\n"),
                 lambda: g.raw("o", "r\n", SHA, "a"), lambda: g.raw("o", "r", SHA + "\n", "a"),
                 lambda: g.tarball("o", "r", SHA + "\n"), lambda: g.resolve_ref("o", "r", SHA + "\n"),
                 lambda: g.resolve_ref("o", "r", "main\n"),
                 lambda: g.on_default_branch("o", "r", SHA + "\n"))
        for call in calls:
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(fake.requests, [])

    def test_api_sha_with_newline_is_http_error(self):
        g, _ = gh({API + "/repos/o/r/commits/main": {"sha": SHA + "\n"}})
        with self.assertRaises(HttpError):
            g.resolve_ref("o", "r", "main")


class ApiBranchTest(unittest.TestCase):
    def test_api_default_branch_with_valid_special_chars(self):
        for name, quoted in (("dev+1", "dev%2B1"), ("main@x", "main%40x"), ("иx", "%D0%B8x"),
                             ("rel/1.0", "rel/1.0")):
            g, fake = gh({API + "/repos/o/r": dict(REPO_JSON, default_branch=name),
                          API + "/repos/o/r/commits/" + quoted: {"sha": SHA},
                          API + "/repos/o/r/compare/%s...%s" % (quoted, SHA): {"status": "identical"}})
            self.assertEqual(g.resolve_ref("o", "r", None), SHA)
            self.assertTrue(g.on_default_branch("o", "r", SHA))

    def test_api_default_branch_dangerous_rejected(self):
        for name in ("a\nb", "a/../b", "-x", "a\x00", "a//b", "a\\b"):
            g, _ = gh({API + "/repos/o/r": dict(REPO_JSON, default_branch=name)})
            with self.assertRaises(ValueError, msg=repr(name)):
                g.resolve_ref("o", "r", None)

    def test_user_ref_stays_strict(self):
        g, fake = gh({})
        for ref in ("dev+1", "main@x", "иx"):
            with self.assertRaises(ValueError):
                g.resolve_ref("o", "r", ref)
        self.assertEqual(fake.requests, [])


class UserTest(unittest.TestCase):
    def test_created_at(self):
        g, _ = gh({API + "/users/octo": {"created_at": "2011-01-25T18:44:36Z"}})
        self.assertEqual(g.user_created_at("octo"), "2011-01-25T18:44:36Z")

    def test_404_none(self):
        g, _ = gh({API + "/users/ghost": HttpError("HTTP 404", 404)})
        self.assertIsNone(g.user_created_at("ghost"))

    def test_other_errors_propagate(self):
        g, _ = gh({API + "/users/x": HttpError("HTTP 500", 500)})
        with self.assertRaises(HttpError):
            g.user_created_at("x")
        g, _ = gh({API + "/users/x": RateLimited("rl", 403)})
        with self.assertRaises(RateLimited):
            g.user_created_at("x")

    def test_bad_login(self):
        g, _ = gh({})
        with self.assertRaises(ValueError):
            g.user_created_at("a/../b")


class ResolveRefTest(unittest.TestCase):
    def test_none_uses_default_branch(self):
        g, fake = gh({API + "/repos/octo/hello": REPO_JSON,
                      API + "/repos/octo/hello/commits/main": {"sha": SHA}})
        self.assertEqual(g.resolve_ref("octo", "hello", None), SHA)

    def test_named_ref_with_slash(self):
        g, _ = gh({API + "/repos/o/r/commits/feat/x": {"sha": SHA}})
        self.assertEqual(g.resolve_ref("o", "r", "feat/x"), SHA)

    def test_full_sha_not_requested(self):
        g, fake = gh({})
        self.assertEqual(g.resolve_ref("o", "r", SHA.upper()), SHA)
        self.assertEqual(fake.requests, [])

    def test_bad_refs(self):
        g, fake = gh({})
        for ref in ("a/../b", "..", "a?b", "a#b", "a b", "a\\b", "/abs", "a//b", "-x",
                    "a%2e%2eb", "a..b", ""):
            with self.assertRaises(ValueError, msg=ref):
                g.resolve_ref("o", "r", ref)
        self.assertEqual(fake.requests, [])

    def test_bad_response_sha(self):
        g, _ = gh({API + "/repos/o/r/commits/main": {"sha": "zz"}})
        with self.assertRaises(HttpError):
            g.resolve_ref("o", "r", "main")


class TreeTest(unittest.TestCase):
    URL = API + "/repos/o/r/git/trees/" + SHA + "?recursive=1"

    def test_entries(self):
        g, _ = gh({self.URL: {"truncated": False, "tree": [
            {"path": "a.md", "type": "blob", "size": 5, "sha": "x"},
            {"path": "d", "type": "tree"}]}})
        self.assertEqual(g.tree("o", "r", SHA), [TreeEntry("a.md", "blob", 5), TreeEntry("d", "tree", None)])

    def test_entry_mode_kept(self):
        g, _ = gh({self.URL: {"truncated": False, "tree": [
            {"path": "ln", "type": "blob", "mode": "120000", "size": 4},
            {"path": "sub", "type": "commit", "mode": "160000"}]}})
        self.assertEqual(g.tree("o", "r", SHA), [TreeEntry("ln", "blob", 4, "120000"),
                                                 TreeEntry("sub", "commit", None, "160000")])
        g, _ = gh({self.URL: {"tree": [{"path": "a", "type": "blob", "mode": 100644}]}})
        with self.assertRaises(HttpError):
            g.tree("o", "r", SHA)

    def test_truncated_raises(self):
        g, _ = gh({self.URL: {"truncated": True, "tree": []}})
        with self.assertRaises(TreeTruncated):
            g.tree("o", "r", SHA)

    def test_malformed(self):
        for bad in ({"tree": "x"}, {"tree": [1]}, {"tree": [{"path": 1, "type": "blob"}]}, []):
            g, _ = gh({self.URL: bad})
            with self.assertRaises(HttpError, msg=bad):
                g.tree("o", "r", SHA)

    def test_bad_sha(self):
        g, _ = gh({})
        for s in ("main", "abc", SHA + "0", "../x", SHA[:-1] + "g"):
            with self.assertRaises(ValueError):
                g.tree("o", "r", s)


class OnDefaultBranchTest(unittest.TestCase):
    def check(self, status):
        g, _ = gh({API + "/repos/o/r": dict(REPO_JSON, default_branch="main"),
                   API + "/repos/o/r/compare/main..." + SHA: {"status": status}})
        return g.on_default_branch("o", "r", SHA)

    def test_statuses(self):
        self.assertTrue(self.check("identical"))
        self.assertTrue(self.check("behind"))
        self.assertFalse(self.check("diverged"))
        self.assertFalse(self.check("ahead"))
        self.assertFalse(self.check("weird"))

    def test_404_compare_is_false(self):
        g, _ = gh({API + "/repos/o/r": REPO_JSON,
                   API + "/repos/o/r/compare/main..." + SHA: HttpError("HTTP 404", 404)})
        self.assertFalse(g.on_default_branch("o", "r", SHA))

    def test_rate_limit_propagates(self):
        g, _ = gh({API + "/repos/o/r": REPO_JSON,
                   API + "/repos/o/r/compare/main..." + SHA: RateLimited("rl", 403)})
        with self.assertRaises(RateLimited):
            g.on_default_branch("o", "r", SHA)

    def test_422_compare_is_false(self):
        g, _ = gh({API + "/repos/o/r": REPO_JSON,
                   API + "/repos/o/r/compare/main..." + SHA: HttpError("HTTP 422", 422)})
        self.assertFalse(g.on_default_branch("o", "r", SHA))

    def test_missing_status(self):
        g, _ = gh({API + "/repos/o/r": REPO_JSON, API + "/repos/o/r/compare/main..." + SHA: {}})
        with self.assertRaises(HttpError):
            g.on_default_branch("o", "r", SHA)


class RawTarballTest(unittest.TestCase):
    RAW = "https://raw.githubusercontent.com/o/r/" + SHA + "/"

    def test_raw(self):
        g, fake = gh({self.RAW + "skills/x/SKILL.md": b"hi"})
        self.assertEqual(g.raw("o", "r", SHA, "skills/x/SKILL.md"), b"hi")

    def test_raw_quotes_segments(self):
        g, fake = gh({self.RAW + "a%20b/c%3Fd%23e/%252e%252e": b"x",
                      self.RAW + "%D0%B8.md": b"y"})
        self.assertEqual(g.raw("o", "r", SHA, "a b/c?d#e/%2e%2e"), b"x")
        self.assertEqual(g.raw("o", "r", SHA, "\u0438.md"), b"y")

    def test_raw_rejects_bad_paths(self):
        g, fake = gh({})
        for p in ("", "..", "a/../b", "../a", "/abs", "a//b", "a/", "./a", "a/./b", "a\\b",
                  "a\x00b", "a\nb", "a\x7fb", "C:\\x"):
            with self.assertRaises(ValueError, msg=repr(p)):
                g.raw("o", "r", SHA, p)
        self.assertEqual(fake.requests, [])

    def test_tarball(self):
        g, fake = gh({"https://codeload.github.com/o/r/tar.gz/" + SHA: b"tgz"})
        self.assertEqual(g.tarball("o", "r", SHA), b"tgz")

    def test_a_ref_is_resolved_past_the_cache(self):
        # final review: commits/<branch> answers were cached for a day, so a re-check saw the old commit
        seen = []

        class Spy(FakeHttp):
            def get_bytes(self, url, **kw):
                seen.append((url, kw.get("use_cache", True)))
                return FakeHttp.get_bytes(self, url, **kw)

        api = "https://api.github.com/repos/o/r"
        http = Spy({api: {"full_name": "o/r", "owner": {"login": "o", "type": "User"}, "stargazers_count": 1,
                          "forks_count": 0, "created_at": "2020-01-01T00:00:00Z", "pushed_at": "2020-01-01T00:00:00Z",
                          "archived": False, "fork": False, "default_branch": "main"},
                    api + "/commits/main": {"sha": SHA}, api + "/commits/v1.0": {"sha": SHA}})
        g = GitHub(http)
        self.assertEqual(g.resolve_ref("o", "r", "main"), SHA)
        self.assertEqual(g.resolve_ref("o", "r", "v1.0"), SHA)
        self.assertEqual(g.resolve_ref("o", "r", None), SHA)
        self.assertEqual(g.resolve_ref("o", "r", None, default_branch="main"), SHA)
        commits = [(u, cached) for u, cached in seen if "/commits/" in u]
        self.assertEqual(len(commits), 4)
        self.assertTrue(all(cached is False for _u, cached in commits), commits)

    def test_a_moved_branch_is_seen_by_a_real_client_with_a_cache(self):
        import tempfile
        new = "b" * 40
        with tempfile.TemporaryDirectory() as tmp:
            h = Http(cache_dir=tmp, user_agent="UA", github_token=None, min_interval={})
            answers = iter([SHA, new])

            class Resp:
                status, headers = 200, {}

                def read(self, n=-1):
                    return json.dumps({"sha": next(answers)}).encode()

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            from unittest import mock
            with mock.patch.object(h._opener, "open", side_effect=lambda *a, **k: Resp()):
                g = GitHub(h)
                self.assertEqual(g.resolve_ref("o", "r", "main"), SHA)
                self.assertEqual(g.resolve_ref("o", "r", "main"), new)

    def test_tarball_passes_max_bytes(self):
        seen = {}

        class Spy(FakeHttp):
            def get_bytes(self, url, **kw):
                seen.update(kw)
                return b"x"

        GitHub(Spy({})).tarball("o", "r", SHA, max_bytes=123)
        self.assertEqual(seen["max_bytes"], 123)
        self.assertIs(seen["use_cache"], False)


class SearchTest(unittest.TestCase):
    def test_search_repos(self):
        g, fake = gh({API + "/search/repositories?q=a+b%26c%3Dd+%23x&per_page=20":
                      {"items": [{"full_name": "a/b"}]}})
        self.assertEqual(g.search_repos("a b&c=d #x"), [{"full_name": "a/b"}])

    def test_search_repos_per_page_clamped(self):
        g, fake = gh({API + "/search/repositories?q=x&per_page=100": {"items": []},
                      API + "/search/repositories?q=x&per_page=1": {"items": []}})
        g.search_repos("x", per_page=500)
        g.search_repos("x", per_page=0)
        self.assertEqual([u.rsplit("=", 1)[1] for u in fake.requests], ["100", "1"])

    def test_search_repos_malformed(self):
        g, _ = gh({API + "/search/repositories?q=x&per_page=20": {"items": "no"}})
        with self.assertRaises(HttpError):
            g.search_repos("x")

    def test_search_issues(self):
        g, _ = gh({API + "/search/issues?q=repo%3Ao%2Fr+is%3Aissue&per_page=10": {
            "total_count": 2, "items": [{"title": "Bug", "html_url": "https://github.com/o/r/issues/1"},
                                        {"title": "Q", "html_url": "https://github.com/o/r/issues/2"}]}})
        total, items = g.search_issues("repo:o/r is:issue")
        self.assertEqual(total, 2)
        self.assertEqual(items[0], "Bug - https://github.com/o/r/issues/1")

    def test_search_issues_malformed(self):
        g, _ = gh({API + "/search/issues?q=x&per_page=10": {"total_count": "n", "items": []}})
        with self.assertRaises(HttpError):
            g.search_issues("x")


class TokenScopeTest(unittest.TestCase):
    def headers(self, url, **kw):
        h = Http(cache_dir=None, user_agent="UA", github_token="SECRET", min_interval={}, **kw)
        return h._headers_for(url)

    def test_token_cases(self):
        yes = ("https://api.github.com/repos/a/b", "https://API.GitHub.com/repos/a/b",
               "https://api.github.com:443/x")
        no = ("http://api.github.com/x", "https://api.github.com:8443/", "https://x@api.github.com/",
              "https://x:y@api.github.com/", "https://api.github.com.evil.com/",
              "https://evil.com/api.github.com", "https://evil.com/?h=api.github.com",
              "https://raw.githubusercontent.com/a/b/c", "https://api.github.com:bad/")
        for u in yes:
            self.assertEqual(self.headers(u).get("Authorization"), "Bearer SECRET", u)
        for u in no:
            self.assertNotIn("Authorization", self.headers(u), u)

    def test_accept_header_for_api_only(self):
        self.assertEqual(self.headers("https://api.github.com/x")["Accept"], "application/vnd.github+json")
        self.assertEqual(self.headers("https://skills.sh/x")["Accept"], "*/*")


class RedirectTest(unittest.TestCase):
    def redirect(self, newurl, start="https://api.github.com/repos/a/b/tarball"):
        req = urllib.request.Request(start, headers={"User-Agent": "x"})
        req.add_header("Authorization", "Bearer SECRET")
        req.add_unredirected_header("Authorization", "Bearer SECRET")
        return uhttp._SafeRedirect().redirect_request(req, None, 302, "Found", {}, newurl)

    def auth(self, req):
        return [k for k in list(req.headers) + list(req.unredirected_hdrs) if k.lower() == "authorization"]

    def test_downgrade_refused(self):
        for u in ("http://api.github.com/x", "http://evil.com/x"):
            with self.assertRaises(HttpError):
                self.redirect(u)

    def test_refused_downgrade_closes_response(self):
        from unittest import mock
        fp = mock.Mock()
        req = urllib.request.Request("https://api.github.com/x")
        with self.assertRaises(HttpError):
            uhttp._SafeRedirect().redirect_request(req, fp, 302, "Found", {}, "http://evil.com/x")
        fp.close.assert_called_once()

    def test_http_client_exceptions_become_http_error(self):
        import http.client
        from unittest import mock
        h = Http(cache_dir=None, user_agent="UA", github_token=None, min_interval={})
        for exc in (http.client.IncompleteRead(b"abc"), http.client.InvalidURL("bad")):
            with mock.patch.object(h._opener, "open", side_effect=exc):
                with self.assertRaises(HttpError):
                    h.get_bytes("https://example.com/x", use_cache=False)

    def test_cross_host_drops_auth(self):
        self.assertEqual(self.auth(self.redirect("https://codeload.github.com/a/b/tar.gz/x")), [])

    def test_same_host_keeps_auth(self):
        self.assertTrue(self.auth(self.redirect("https://api.github.com/repositories/1")))

    def test_same_host_other_port_drops_auth_and_userinfo_is_refused(self):
        self.assertEqual(self.auth(self.redirect("https://api.github.com:8443/x")), [])
        # issue #22 (review): a redirect target with userinfo is not followed at all (it used to lose the token)
        from unittest import mock
        fp = mock.Mock()
        with self.assertRaises(HttpError):
            uhttp._SafeRedirect().redirect_request(urllib.request.Request("https://api.github.com/x"), fp, 302,
                                                   "Found", {}, "https://u@api.github.com/x")
        fp.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
