"""What a search offers depends on the app it is asked from: a skill fits every app, a plugin only some."""
import json
import os
import sys
import unittest
from unittest import mock

from tests.helpers import SCRIPTS, FakeHttp, load_cli, run_cli_inproc
from tests.test_search import Fake, cand, run

sys.path.insert(0, str(SCRIPTS))
from uaslib import apps  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.search import merge, sanitize_candidate  # noqa: E402

ALL = list(apps.IDS)


def repos(found):
    return [c.repo for c in found]


class FormatsTest(unittest.TestCase):
    def test_only_known_formats_pass(self):
        c = sanitize_candidate(cand(kind="plugin", formats=["codex", "evil", 5, "codex"], fits=["everything"]))
        self.assertEqual((c.formats, c.fits), (["codex"], []))  # what fits is worked out here, never taken over
        self.assertEqual(sanitize_candidate(cand(kind="plugin", formats="codex")).formats, [])

    def test_merge_unites_the_formats(self):
        a, b = cand(kind="plugin", formats=["codex"]), cand(kind="plugin", sources=["y"])
        self.assertEqual(merge([a, b])[0].formats, ["codex", "claude"])

    def test_a_skill_to_one_source_is_a_skill(self):
        a, b = cand(kind="plugin"), cand(kind="skill", sources=["y"])
        self.assertEqual(apps.fits("plugin", merge([a, b])[0].formats), ALL)


class FitTest(unittest.TestCase):
    def setUp(self):
        self.p = Fake("p", [cand("o/skill"), cand("o/plug", kind="plugin"),
                            cand("o/cx", kind="plugin", formats=["codex"]),
                            cand("o/agy", kind="plugin", formats=["antigravity"])])

    def test_every_candidate_says_what_it_fits(self):
        res = run(["q"], [self.p])
        self.assertEqual({c.repo: c.fits for c in res.candidates}, {
            "o/skill": ALL, "o/plug": ["claude", "codex", "antigravity"], "o/cx": ["codex"],
            "o/agy": ["antigravity"]})
        self.assertEqual((res.hidden_other_app, res.other_app), (0, []))

    def test_only_what_fits_the_app(self):
        cases = {"claude": ({"o/skill", "o/plug"}, {"o/cx", "o/agy"}),
                 "codex": ({"o/skill", "o/plug", "o/cx"}, {"o/agy"}),
                 "kilo": ({"o/skill"}, {"o/plug", "o/cx", "o/agy"}),
                 "dsh": ({"o/skill"}, {"o/plug", "o/cx", "o/agy"}),
                 "antigravity": ({"o/skill", "o/plug", "o/agy"}, {"o/cx"})}
        for app, (shown, other) in cases.items():
            res = run(["q"], [self.p], for_apps=[app])
            self.assertEqual((set(repos(res.candidates)), set(repos(res.other_app))), (shown, other), app)
            self.assertEqual(res.hidden_other_app, len(other), app)

    def test_for_two_apps_it_must_fit_both(self):
        res = run(["q"], [self.p], for_apps=["codex", "kilo"])
        self.assertEqual(repos(res.candidates), ["o/skill"])

    def test_no_quick_check_is_spent_on_the_others(self):
        asked = []
        run(["q"], [self.p], for_apps=["kilo"], quick_check=4, quick_check_budget=9,
            quick_check_fn=lambda c: asked.append(c.repo) or {"mark": "green", "reason": "r"})
        self.assertEqual(asked, ["o/skill"])

    def test_what_the_files_say_beats_what_the_source_said(self):
        def check(c):
            formats = {"o/plug": ["codex"], "o/skill": ["claude", "skill"]}.get(c.repo)
            return {"mark": "green", "reason": "r", "formats": formats}
        res = run(["q"], [self.p], for_apps=["claude"], quick_check=4, quick_check_budget=9, quick_check_fn=check)
        self.assertEqual(repos(res.candidates), ["o/skill"])
        self.assertIn("o/plug", repos(res.other_app))
        self.assertEqual(res.hidden_other_app, 3)
        self.assertEqual(res.candidates[0].formats, ["claude", "skill"])

    def test_a_check_without_formats_changes_nothing(self):
        for formats in (None, [], "codex", ["evil"]):
            res = run(["q"], [self.p], for_apps=["claude"], quick_check=4, quick_check_budget=9,
                      quick_check_fn=lambda c, f=formats: {"mark": "green", "reason": "r", "formats": f})
            self.assertEqual(set(repos(res.candidates)), {"o/skill", "o/plug"}, formats)

    def test_the_popularity_floor_applies_to_the_others_too(self):
        p = Fake("p", [cand("o/skill", stars=900), cand("o/new", kind="plugin", stars=0),
                       cand("o/known", kind="plugin", stars=900)])
        res = run(["q"], [p], for_apps=["kilo"], floor=True)
        self.assertEqual((repos(res.other_app), res.hidden_other_app), (["o/known"], 1))
        self.assertEqual((res.hidden_unproven, repos(res.candidates)), (0, ["o/skill"]))

    def test_the_list_of_the_others_is_short_but_the_count_is_full(self):
        p = Fake("p", [cand("o/p%d" % i, kind="plugin") for i in range(30)])
        res = run(["q"], [p], for_apps=["dsh"])
        self.assertEqual((len(res.other_app), res.hidden_other_app), (10, 30))

    def test_extra_sources_are_asked_when_little_of_it_fits(self):
        main = Fake("main", [cand("o/p%d" % i, kind="plugin") for i in range(9)])
        extra = Fake("extra", [cand("e/skill")])
        self.assertEqual(repos(run(["q"], [main], extra_providers=[extra], for_apps=["kilo"]).candidates), ["e/skill"])
        self.assertEqual(len(run(["q"], [main], extra_providers=[extra]).candidates), 9)
        self.assertEqual(len(extra.calls), 1)


class CliTest(unittest.TestCase):
    """Which app a search is for: ``--app``, else the app that runs it."""

    def setUp(self):
        self.cli = load_cli()
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in {m for a in apps.IDS for m in apps.get(a).marks}:
            os.environ.pop(name, None)

    def search(self, *argv):
        seen = {}

        def fake(queries, providers, **kw):
            seen.update(kw)
            return self.cli.finder.SearchResult([cand("o/r")])
        with mock.patch.object(self.cli.finder, "run_search", fake), \
                mock.patch.object(self.cli, "curated_repos", lambda *a: {}), \
                mock.patch.object(self.cli.finder, "build_providers", lambda *a, **k: []):
            code, out = run_cli_inproc(self.cli, ["search", "excel"] + list(argv), gh=GitHub(FakeHttp({})))
        return code, out, seen.get("for_apps")

    def test_by_default_the_app_that_runs_it(self):
        os.environ["KILO_PID"] = "7"
        code, out, for_apps = self.search()
        self.assertEqual((code, for_apps, out["for_apps"]), (0, ["kilo"], ["kilo"]))

    def test_named_apps(self):
        os.environ["KILO_PID"] = "7"
        self.assertEqual(self.search("--app", "chatgpt")[2], ["codex"])
        self.assertEqual(self.search("--app", "claude,dsh")[2], ["claude", "dsh"])

    def test_any_app(self):
        os.environ["KILO_PID"] = "7"
        code, out, for_apps = self.search("--app", "any")
        self.assertEqual((code, for_apps, out["for_apps"]), (0, None, None))

    def test_an_unknown_caller_gets_everything_and_is_told(self):
        code, out, for_apps = self.search()
        self.assertEqual((code, for_apps, out["for_apps"]), (0, None, None))
        self.assertEqual([w["code"] for w in out["warnings"]], ["app_unknown"])
        self.assertIn("--app", out["warnings"][0]["message"])

    def test_an_app_not_tried_live_is_called_experimental(self):  # owner decision 2026-12-11
        for argv, want in ((["--app", "antigravity"], ["app_experimental"]), (["--app", "claude,gemini"], ["app_experimental"]),
                           (["--app", "kilo,dsh"], []), (["--app", "any"], [])):
            _code, out, _ = self.search(*argv)
            self.assertEqual([w["code"] for w in out["warnings"]], want, argv)
        _code, out, _ = self.search("--app", "antigravity")
        self.assertIn("experimental", out["warnings"][0]["message"])
        self.assertIn("Antigravity", out["warnings"][0]["message"])

    def test_an_unknown_name_is_a_usage_error(self):
        code, out, _ = self.search("--app", "cursor")
        self.assertEqual((code, out["error"]["code"]), (1, "usage"))

    def test_the_answer_holds_the_others(self):
        _code, out, _ = self.search("--app", "kilo")
        self.assertEqual((out["hidden_other_app"], out["other_app"]), (0, []))
        self.assertNotIn("fits", out["candidates"][0])  # a skill: every app takes it (test_listing)


if __name__ == "__main__":
    unittest.main()
