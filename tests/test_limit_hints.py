"""GitHub's limit when the user is already signed in: "sign in" is no help then (DeepSeek Harness test of 0.3.4: the
answer said "Sign in to GitHub" although the GitHub CLI was signed in, and the agent offered the sign-in again)."""
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from tests.helpers import GH_API, SCRIPTS, FakeHttp, load_cli, run_cli_inproc

sys.path.insert(0, str(SCRIPTS))
from uaslib import http as uhttp, jsonout  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.search import RATE_LIMIT_HINT, RESERVE_HINT  # noqa: E402


def _printed(fn, *args, **kwargs) -> dict:
    out = io.BytesIO()
    fake = mock.Mock()
    fake.buffer = out
    with mock.patch.object(sys, "stdout", fake):
        try:
            fn(*args, **kwargs)
        except SystemExit:
            pass
    return json.loads(out.getvalue().decode("utf-8"))


class LimitHintsTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, uhttp, "_TOKEN_SEEN", uhttp._TOKEN_SEEN)

    def _search_answer(self):
        return {"candidates": [], "warnings": [
            {"code": "github_rate_limited", "message": RATE_LIMIT_HINT, "source": "github"},
            {"code": "github_limit_reserved", "message": RESERVE_HINT},
            {"code": "source_failed", "message": "skillsmp did not answer"},
            {"code": "quick_check_capped", "message": "The quick check was limited to 5 candidates; sign in to GitHub"}]}

    def test_signed_in_the_answer_says_wait_not_sign_in(self):
        uhttp._TOKEN_SEEN = True
        got = _printed(jsonout.emit, self._search_answer())
        limited, reserved, other, capped = got["warnings"]
        self.assertNotIn("sign in to GitHub", capped["message"])
        self.assertIn("already signed in", capped["message"])
        for w in (limited, reserved):
            self.assertNotIn("Sign in to GitHub", w["message"])
            self.assertIn("already signed in", w["message"])
            self.assertIn("wait", w["message"])
        self.assertEqual(limited["source"], "github")
        self.assertEqual(other["message"], "skillsmp did not answer")

    def test_not_signed_in_the_answer_still_offers_the_sign_in(self):
        for seen in (False, None):
            uhttp._TOKEN_SEEN = seen
            got = _printed(jsonout.emit, self._search_answer())
            self.assertEqual(got["warnings"][0]["message"], RATE_LIMIT_HINT)
            self.assertEqual(got["warnings"][1]["message"], RESERVE_HINT)

    def test_an_error_is_rewritten_too(self):
        uhttp._TOKEN_SEEN = True
        got = _printed(jsonout.fail, "github_rate_limited", RATE_LIMIT_HINT)
        self.assertIn("already signed in", got["error"]["message"])

    def test_nested_results_of_meta_are_rewritten(self):
        uhttp._TOKEN_SEEN = True
        got = _printed(jsonout.emit, {"results": [{"asked": "a/b", "error": {
            "code": "github_limit_reserved", "message": RESERVE_HINT}}]})
        self.assertIn("already signed in", got["results"][0]["error"]["message"])

    def test_default_http_remembers_whether_it_found_a_token(self):
        for token, seen in (("t0k", True), (None, False)):
            with mock.patch.object(uhttp, "_github_token", return_value=token):
                uhttp.default_http()
            self.assertIs(uhttp._TOKEN_SEEN, seen)

    def test_each_command_finds_out_anew(self):
        # the tests run many commands in one process: a token that an earlier one found is not this one's
        uhttp._TOKEN_SEEN = True
        routes = {GH_API + "/repos/acme/one": uhttp.LimitReserved("kept")}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"UAS_HOME": tmp}):
            _code, out = run_cli_inproc(load_cli(), ["meta", "acme/one", "acme/two"], GitHub(FakeHttp(routes)))
        self.assertIn("sign-in", out["results"][0]["error"]["message"])
        self.assertNotIn("already signed in", out["results"][0]["error"]["message"])


if __name__ == "__main__":
    unittest.main()
