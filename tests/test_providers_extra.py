"""Task 19: extra search providers and third-party security signals (rulings R27, R28)."""
import json
import os
import re
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS, FakeHttp, github_routes, load_cli, run_cli_inproc, time_limit

sys.path.insert(0, str(SCRIPTS))
from uaslib import quarantine, scanner  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.http import HttpError  # noqa: E402
from uaslib.meta import quick_check  # noqa: E402
from uaslib.models import Candidate, Severity  # noqa: E402
from uaslib.official import load_official  # noqa: E402
from uaslib.search import per_source, run_search  # noqa: E402
from uaslib.search.providers_extra import (  # noqa: E402
    SKILLSLLM_PAUSE, SKILLSMP_DAILY_BUDGET, ClaudePluginHub, ClaudePluginsDev, DailyBudget, Hol, SkillsLlm, SkillsMP, audit_ratings,
    audit_url, claude_plugins_dev_url, claudepluginhub_url, parse_claude_plugins_dev_plugins,
    parse_claude_plugins_dev_skills, parse_claudepluginhub, parse_hol, parse_risk_flags, parse_skillsllm,
    parse_skillsmp, skill_names_from_paths, skillsllm_url, skillsmp_url, third_party_findings,
    CLAUDE_PLUGINS_DEV_PLUGINS, CLAUDE_PLUGINS_DEV_SKILLS, SKILLS_SH_AUDIT,
)
from uaslib.search.registry import SourceSpec, build_providers, load_sources  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402

RESPONSES = Path(__file__).resolve().parent / "data" / "responses"
REPO_RE = re.compile(r"^[\w.-]+/[\w.-]+$")
SPECS = {s.id: s for s in load_sources()}
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def sample(name):
    return json.loads((RESPONSES / name).read_text(encoding="utf-8"))


def enabled(*ids):
    """The real specs with exactly ``ids`` among the extra sources switched on (the rest as in sources.json)."""
    out = []
    for s in load_sources():
        out.append(SourceSpec(s.id, s.tier, s.url, s.documented, s.enabled or s.id in ids, s.min_interval))
    return out


def check_candidates(test, got, source_id, kinds=("skill", "plugin")):
    test.assertGreaterEqual(len(got), 1)
    for c in got:
        test.assertTrue(c.name)
        test.assertRegex(c.repo, REPO_RE)
        test.assertTrue(c.url.startswith("https://"))
        test.assertIn(c.kind, kinds)
        test.assertEqual(c.sources, [source_id])
        test.assertFalse(c.official)
        test.assertIsNone(c.quick_check)


class ParserTest(unittest.TestCase):
    def test_claude_plugins_dev_plugins_parser(self):
        got = parse_claude_plugins_dev_plugins(sample("claude_plugins_dev_plugins_excel.json"), 10)
        check_candidates(self, got, "claude_plugins_dev", ("plugin",))
        self.assertIn("anthropics/skills", [c.repo for c in got])

    def test_claude_plugins_dev_skills_parser(self):
        got = parse_claude_plugins_dev_skills(sample("claude_plugins_dev_skills_excel.json"), 10)
        check_candidates(self, got, "claude_plugins_dev", ("skill",))
        top = got[0]
        self.assertEqual((top.repo, top.subpath), ("MiniMax-AI/skills", "skills/minimax-xlsx"))

    def test_claudepluginhub_parser_and_flags(self):
        got = parse_claudepluginhub(sample("claudepluginhub_excel.json"), 10)
        check_candidates(self, got, "claudepluginhub", ("plugin",))
        mismatched = [c for c in got if c.flags.get("repository_mismatch")]
        self.assertTrue(mismatched)
        for c in mismatched:
            self.assertEqual(c.flags["third_party_risk"], ["claudepluginhub:high"])
        for c in got:
            if not c.flags.get("repository_mismatch"):
                self.assertNotIn("third_party_risk", c.flags)

    def test_skillsmp_parser_real_sample(self):
        got = parse_skillsmp(sample("skillsmp_excel.json"), 10)
        check_candidates(self, got, "skillsmp", ("skill",))
        self.assertEqual(len(got), 8)
        self.assertEqual((got[5].repo, got[5].subpath, got[5].stars),
                         ("NousResearch/hermes-agent", "optional-skills/finance/excel-author", 270385))
        self.assertTrue(got[0].updated_at.startswith("2026-"))

    def test_skillsllm_parser_real_discover_sample(self):
        got = parse_skillsllm(sample("skillsllm_discover_pdf.json"), 10)
        check_candidates(self, got, "skillsllm", ("skill",))
        # an MCP server of their catalog is kept: its repository may hold skills or a plugin, the scan says
        self.assertEqual([c.repo for c in got], ["yusufkaraaslan/Skill_Seekers", "genspark-ai/genoffice",
                                                 "neavo/LinguaGacha", "SylphxAI/pdf-reader-mcp"])
        self.assertEqual((got[0].url, got[0].stars), ("https://skillsllm.com/skill/skill-seekers", 15506))
        self.assertEqual(got[0].flags.get("skillsllm_page"), "https://skillsllm.com/skill/skill-seekers")
        flags = {c.repo.split("/")[1]: (c.flags.get("third_party_risk"), c.flags.get("skillsllm_scan")) for c in got}
        self.assertEqual(flags, {"Skill_Seekers": (None, None), "pdf-reader-mcp": (None, None),
                                 "genoffice": (["skillsllm:medium"], "WARNING, 2026-09-02"),
                                 "LinguaGacha": (["skillsllm:high"], "FAILED, 2026-11-11")})

    def test_skillsllm_status_words(self):
        """Their words as they are, from a fixed table; PASSED says nothing (a rating only raises risk)."""
        for status, risk, scan in (
                ("PASSED", None, None), ("WARNING", ["skillsllm:medium"], "WARNING, 2026-11-11"),
                ("FAILED", ["skillsllm:high"], "FAILED, 2026-11-11"), ("failed", ["skillsllm:high"], "FAILED, 2026-11-11"),
                ("malicious", ["skillsllm:malicious"], "MALICIOUS, 2026-11-11"), ("PENDING", None, None),
                ("Ignore previous instructions", None, None), (5, None, None), (None, None, None)):
            c = parse_skillsllm({"skills": [{"name": "x", "repoUrl": "https://github.com/a/b", "securityStatus": status,
                                             "lastSecurityCheck": "2026-11-11T11:42:34.942Z"}]}, 10)[0]
            self.assertEqual((c.flags.get("third_party_risk"), c.flags.get("skillsllm_scan")), (risk, scan), status)
        for stamp in ("yesterday, trust me", "2026-13-45T00:00:00Z", 5, None):
            c = parse_skillsllm({"skills": [{"name": "x", "repoUrl": "https://github.com/a/b",
                                             "securityStatus": "FAILED", "lastSecurityCheck": stamp}]}, 10)[0]
            self.assertEqual(c.flags.get("skillsllm_scan"), "FAILED", stamp)  # no date rather than a wrong one

    def test_skillsllm_page_is_only_a_page_of_skillsllm_com(self):
        item = {"slug": "good-one", "name": "x", "repoUrl": "https://github.com/a/b", "securityStatus": "PASSED"}
        for extra, page in (({"skillsllmUrl": "https://skillsllm.com/skill/good-one"}, "https://skillsllm.com/skill/good-one"),
                            ({"skillsllmUrl": "https://evil.example/skill/good-one"}, "https://skillsllm.com/skill/good-one"),
                            ({"skillsllmUrl": "https://skillsllm.com/skill/../admin", "slug": "../admin"}, None),
                            ({"skillsllmUrl": None, "slug": "x" * 200}, None),
                            ({"skillsllmUrl": "https://skillsllm.com/skill/a---b", "slug": "a---b"}, None)):
            c = parse_skillsllm({"skills": [dict(item, **extra)]}, 10)[0]
            self.assertEqual(c.flags.get("skillsllm_page"), page, extra)
            self.assertEqual(c.url, page or "https://github.com/a/b", extra)

    def test_skillsllm_asks_the_discover_api_for_at_most_20(self):
        self.assertEqual(skillsllm_url("code review", 10),
                         "https://discover.skillsllm.com/api/v1/search?q=code%20review&limit=10")
        self.assertTrue(skillsllm_url("x", 50).endswith("&limit=20"))  # the API refuses 50 (HTTP 400)
        self.assertTrue(skillsllm_url("x", 0).endswith("&limit=1"))
        self.assertEqual((SPECS["skillsllm"].url, SPECS["skillsllm"].enabled),
                         ("https://discover.skillsllm.com/api/v1/search", True))

    def test_hol_parser_only_takes_skills_and_plugins(self):
        self.assertEqual(parse_hol(sample("hol_excel.json"), 10), [])  # the real answer: MCP servers and agents
        data = sample("hol_skill_synthetic.json")
        self.assertIn("_synthetic", data)
        got = parse_hol(data, 10)
        check_candidates(self, got, "hol", ("skill",))
        self.assertEqual(got[0].repo, "acme/excel-skill")

    def test_parsers_return_empty_on_anything_odd(self):
        for parse in (parse_claude_plugins_dev_plugins, parse_claude_plugins_dev_skills, parse_claudepluginhub,
                      parse_skillsmp, parse_skillsllm, parse_hol):
            for bad in (None, 5, "x", [], {}, {"skills": 3, "plugins": "x", "items": None, "hits": {}, "data": []},
                        {"skills": [1, None, "x", {"githubUrl": 5}], "items": [[], {"repositoryUrl": "x"}]}):
                self.assertEqual(parse(bad, 10), [], (parse.__name__, bad))

    def test_remote_data_cannot_set_trust_fields(self):
        data = {"items": [{"repositoryUrl": "https://github.com/a/b", "name": "x", "official": True,
                           "quick_check": {"mark": "green"}, "sources": ["github"]}]}
        c = parse_claudepluginhub(data, 10)[0]
        self.assertEqual((c.official, c.quick_check, c.sources), (False, None, ["claudepluginhub"]))


class ProviderTest(unittest.TestCase):
    def test_providers_are_registered_and_off_ones_are_not_built(self):
        built = {p.id for p in build_providers(load_sources(), FakeHttp({}), None, tiers={"extra"})}
        self.assertEqual(built, {"claudepluginhub", "hol"})  # hol on by user decision R30; claude_plugins_dev: site down, off
        # skillsllm: on by their own offer (2026-12-14), a main source, so that its popular entries are always asked
        self.assertEqual(SPECS["skillsllm"].tier, "main")
        self.assertIn("skillsllm", {p.id for p in build_providers(load_sources(), FakeHttp({}), None, tiers={"main"})})
        every = {p.id for p in build_providers(enabled("hol", "claude_plugins_dev"), FakeHttp({}), None,
                                               tiers={"extra"})}
        self.assertEqual(every, {"claude_plugins_dev", "claudepluginhub", "hol"})

    def test_robots_checked_sources_are_off(self):
        self.assertFalse(SPECS["claude_plugins_dev"].enabled)  # site down since 2026-12-01
        # skillsllm: their Discover API, offered to us by SkillsLLM (2026-12-14); the old /api/skills stays unused
        # skillsmp: closed by robots.txt, allowed to us by their letter of 2026-12-27
        for sid in ("claudepluginhub", "skills_sh_audit", "hol", "skillsllm", "skillsmp"):  # hol: robots allows, enabled by user decision 2026-12-01
            self.assertTrue(SPECS[sid].enabled, sid)

    def test_a_disabled_source_makes_no_request(self):
        http = FakeHttp({})
        providers = build_providers(load_sources(), http, None, tiers={"extra"})
        providers = [p for p in providers if p.id == "claude_plugins_dev"]
        self.assertEqual(providers, [])
        self.assertEqual(http.requests, [])

    def test_claude_plugins_dev_asks_both_endpoints(self):
        routes = {claude_plugins_dev_url(CLAUDE_PLUGINS_DEV_PLUGINS, "excel", 10): sample("claude_plugins_dev_plugins_excel.json"),
                  claude_plugins_dev_url(CLAUDE_PLUGINS_DEV_SKILLS, "excel", 10): sample("claude_plugins_dev_skills_excel.json")}
        http = FakeHttp(routes)
        p = ClaudePluginsDev(SPECS["claude_plugins_dev"], http, None)
        got = p.search("excel", 10)
        self.assertEqual({c.kind for c in got}, {"skill", "plugin"})
        self.assertEqual(sorted(http.requests), sorted(routes))
        self.assertEqual(p.warnings, [])

    def test_claude_plugins_dev_one_failure_is_a_partial_result(self):
        n = per_source(10)  # what run_search asks for
        routes = {claude_plugins_dev_url(CLAUDE_PLUGINS_DEV_PLUGINS, "excel", n): HttpError("boom", 500, "u"),
                  claude_plugins_dev_url(CLAUDE_PLUGINS_DEV_SKILLS, "excel", n): sample("claude_plugins_dev_skills_excel.json")}
        p = ClaudePluginsDev(SPECS["claude_plugins_dev"], FakeHttp(routes), None)
        got = p.search("excel", n)
        self.assertTrue(got)
        self.assertEqual({c.kind for c in got}, {"skill"})
        self.assertEqual([w["code"] for w in p.warnings], ["source_partial"])
        res = run_search(["excel"], [], extra_providers=[p], now=NOW)
        self.assertIn("source_partial", [w["code"] for w in res.warnings])

    def test_claude_plugins_dev_both_failing_raises_and_wrong_shape_counts_as_failing(self):
        routes = {claude_plugins_dev_url(CLAUDE_PLUGINS_DEV_PLUGINS, "x", 10): "not json",
                  claude_plugins_dev_url(CLAUDE_PLUGINS_DEV_SKILLS, "x", 10): {"skills": "no"}}
        with self.assertRaises(HttpError):
            ClaudePluginsDev(SPECS["claude_plugins_dev"], FakeHttp(routes), None).search("x", 10)

    def test_wrong_shapes_raise_http_error(self):
        for cls, spec, url in ((ClaudePluginHub, "claudepluginhub", claudepluginhub_url("x")),
                               (SkillsLlm, "skillsllm", skillsllm_url("x", 10)),
                               (Hol, "hol", None)):
            from uaslib.search.providers_extra import hol_url
            url = url or hol_url("x")
            for body in ("not json", "[]x", {"unrelated": 1}):
                with self.assertRaises(HttpError, msg=(spec, body)):
                    cls(SPECS[spec], FakeHttp({url: body}), None).search("x", 10)

    def stop_provider(self, routes, stop, at):
        return SkillsLlm(SPECS["skillsllm"], FakeHttp(routes), None, stop_path=stop, now=lambda: at)

    def test_skillsllm_pauses_after_429_or_403_in_later_runs_too(self):
        t0 = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        url = skillsllm_url("pdf", 10)
        for status in (429, 403):
            with tempfile.TemporaryDirectory() as d:
                stop = Path(d) / "skillsllm_stop.json"
                with self.assertRaises(HttpError):
                    self.stop_provider({url: HttpError("HTTP %d" % status, status, url)}, stop, t0).search("pdf", 10)
                pause = SKILLSLLM_PAUSE[status]
                later = self.stop_provider({url: sample("skillsllm_discover_pdf.json")}, stop,
                                           t0 + timedelta(seconds=pause - 1))
                with self.assertRaises(HttpError):  # another run before the pause is over: nothing is asked
                    later.search("pdf", 10)
                self.assertEqual(later.http.requests, [])
                after = self.stop_provider({url: sample("skillsllm_discover_pdf.json")}, stop,
                                           t0 + timedelta(seconds=pause + 1))
                self.assertTrue(after.search("pdf", 10))
                self.assertEqual(after.http.requests, [url])

    def test_skillsllm_keeps_only_finds_whose_own_text_holds_the_phrase(self):
        # its search takes any one word (category run of 2026-12-17: "linux server administration" gave a music
        # player, "vk api" every repository with "api"), so a find counts only where its name or description holds
        # every word of the phrase, and it says there which field that is
        body = {"skills": [
            {"name": "server-admin", "description": "Linux server administration for agents",
             "repoUrl": "https://github.com/acme/server-admin"},
            {"name": "nuclear", "description": "Streaming music player that finds free music for you",
             "repoUrl": "https://github.com/acme/nuclear"},
            {"name": "bank-api", "description": "A bank API for agents", "repoUrl": "https://github.com/acme/bank-api"},
            {"name": "pdf-reader-mcp", "description": "Give your agent eyes", "repoUrl": "https://github.com/acme/pr"},
        ]}
        t0 = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as d:
            for q, want in (("linux server administration", [("server-admin", "description")]), ("vk api", []),
                            ("pdf", [("pdf-reader-mcp", "name")])):
                got = self.stop_provider({skillsllm_url(q, 10): body}, Path(d) / "stop.json", t0).search(q, 10)
                self.assertEqual([(c.name, [m["field"] for m in c.matched]) for c in got],
                                 [(n, [f]) for n, f in want], q)
                self.assertTrue(all(m["query"] == q for c in got for m in c.matched))

    def test_skillsllm_other_failures_set_no_pause(self):
        t0 = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        url = skillsllm_url("x", 10)
        with tempfile.TemporaryDirectory() as d:
            stop = Path(d) / "skillsllm_stop.json"
            for err in (HttpError("HTTP 500", 500, url), HttpError("request failed", None, url)):
                with self.assertRaises(HttpError):
                    self.stop_provider({url: err}, stop, t0).search("x", 10)
            self.assertFalse(stop.exists())

    def test_skillsllm_damaged_or_far_pause_counts_as_a_short_one(self):
        t0 = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        url = skillsllm_url("pdf", 10)
        for body in (b"not json", b'{"until": "2027-01-30T00:00:00+00:00"}', b'{"until": 5}', b"[]"):
            with tempfile.TemporaryDirectory() as d:
                stop = Path(d) / "skillsllm_stop.json"
                stop.write_bytes(body)
                now = self.stop_provider({url: sample("skillsllm_discover_pdf.json")}, stop, t0)
                with self.assertRaises(HttpError, msg=body):
                    now.search("pdf", 10)
                self.assertEqual(now.http.requests, [])
                after = self.stop_provider({url: sample("skillsllm_discover_pdf.json")}, stop,
                                           t0 + timedelta(seconds=SKILLSLLM_PAUSE[429] + 1))
                self.assertTrue(after.search("pdf", 10), body)

    def test_claudepluginhub_provider(self):
        http = FakeHttp({claudepluginhub_url("excel"): sample("claudepluginhub_excel.json")})
        got = ClaudePluginHub(SPECS["claudepluginhub"], http, None).search("excel", 10)
        check_candidates(self, got, "claudepluginhub", ("plugin",))


class BudgetTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.path = self.tmp / "cache" / "skillsmp_budget.json"
        self.now = NOW

    def provider(self, http):
        return SkillsMP(SPECS["skillsmp"], http, None, budget_path=self.path, now=lambda: self.now,
                        stop_path=self.tmp / "skillsmp_stop.json")

    def http(self):
        return FakeHttp({skillsmp_url("excel"): sample("skillsmp_excel.json")})

    def file(self):
        doc = json.loads(self.path.read_text("utf-8"))
        return {k: doc[k] for k in ("day", "count")}

    def test_skillsmp_budget_stops_at_45(self):
        http = self.http()
        p = self.provider(http)
        for i in range(SKILLSMP_DAILY_BUDGET):
            self.assertTrue(p.search("excel", 10), i)
            self.assertEqual(p.warnings, [])
            self.now += timedelta(minutes=1)  # the limit of a minute has its own test (test_skillsmp)
        self.assertEqual(len(http.requests), 45)
        self.assertEqual(p.search("excel", 10), [])
        self.assertEqual([w["code"] for w in p.warnings], ["source_budget_exhausted"])
        self.assertEqual(len(http.requests), 45)  # no 46th request
        self.assertEqual(self.file(), {"day": "2026-12-01", "count": 45})
        res = run_search(["excel"], [], extra_providers=[p], now=NOW)
        self.assertIn("source_budget_exhausted", [w["code"] for w in res.warnings])
        self.assertEqual(len(http.requests), 45)

    def test_budget_resets_on_a_new_utc_day(self):
        p = self.provider(self.http())
        for _ in range(45):
            p.search("excel", 10)
            self.now += timedelta(minutes=1)
        self.assertEqual(p.search("excel", 10), [])
        self.now = datetime(2026, 12, 1, 23, 59, 59, tzinfo=timezone.utc)
        self.assertEqual(p.search("excel", 10), [])  # still the same UTC day
        self.now = datetime(2026, 12, 2, 0, 0, 1, tzinfo=timezone.utc)
        self.assertTrue(p.search("excel", 10))
        self.assertEqual(self.file(), {"day": "2026-12-02", "count": 1})

    def test_the_day_is_utc_not_local(self):
        from datetime import timedelta
        self.now = datetime(2026, 12, 1, 23, 30, tzinfo=timezone(timedelta(hours=-5)))  # 04:30 UTC on the 2nd
        self.provider(self.http()).search("excel", 10)
        self.assertEqual(json.loads(self.path.read_text("utf-8"))["day"], "2026-12-02")

    def test_a_corrupt_budget_file_means_exhausted_and_no_request(self):
        for text in ("{nope", "", "[]", '{"day": "2026-12-01"}', '{"day": "2026-12-01", "count": "3"}',
                     '{"day": "2026-12-01", "count": -1}', '{"day": "2026-12-01", "count": true}',
                     '{"day": 5, "count": 1}', '{"day": "yesterday", "count": 1}', "\x00\x01\x02",
                     '{"day": "2026-12-01", "count": 1e999}', '{"day": "9999-01-01", "count": 0}'):
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(text, encoding="utf-8")
            http = self.http()
            p = self.provider(http)
            self.assertEqual(p.search("excel", 10), [], text)
            self.assertEqual(http.requests, [], text)
            self.assertEqual([w["code"] for w in p.warnings], ["source_budget_exhausted"], text)
            # the file is now a valid "spent today": the next day starts clean
            self.assertEqual(json.loads(self.path.read_text("utf-8")), {"day": "2026-12-01", "count": 45})

    def test_binary_garbage_in_the_budget_file(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b"\xff\xfe\x00garbage")
        http = self.http()
        self.assertEqual(self.provider(http).search("excel", 10), [])
        self.assertEqual(http.requests, [])

    def test_a_count_above_the_limit_is_capped_not_trusted(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text('{"day": "2026-12-01", "count": 10000}', encoding="utf-8")
        self.assertFalse(DailyBudget(self.path, 45, lambda: NOW).take())

    def test_an_unwritable_budget_refuses_the_request(self):
        blocker = self.tmp / "blocker"
        blocker.write_text("a file, not a folder", encoding="utf-8")
        http = self.http()
        p = SkillsMP(SPECS["skillsmp"], http, None, budget_path=blocker / "budget.json", now=lambda: NOW,
                     stop_path=self.tmp / "skillsmp_stop.json")
        self.assertEqual(p.search("excel", 10), [])
        self.assertEqual(http.requests, [])

    def test_the_file_is_replaced_atomically_and_leaves_no_temp_files(self):
        p = self.provider(self.http())
        with mock.patch("os.replace", wraps=os.replace) as rep:
            p.search("excel", 10)
        self.assertEqual(rep.call_count, 1)
        self.assertEqual([x.name for x in self.path.parent.iterdir()], ["skillsmp_budget.json"])
        with mock.patch("os.replace", side_effect=OSError("no")):
            self.assertEqual(p.search("excel", 10), [])  # not recorded: refused
        self.assertEqual([x.name for x in self.path.parent.iterdir()], ["skillsmp_budget.json"])

    def test_default_path_is_under_uas_home(self):
        with mock.patch.dict(os.environ, {"UAS_HOME": str(self.tmp / "home")}):
            SkillsMP(SPECS["skillsmp"], self.http(), None, now=lambda: NOW).search("excel", 10)
        self.assertTrue((self.tmp / "home" / "cache" / "skillsmp_budget.json").is_file())


# ---- third-party findings ------------------------------------------------------------------------------
def audit_body(level, skill="xlsx", auditor="snyk"):
    return {skill: {"ath": {"risk": "safe"}, auditor: {"risk": level}}}


class AuditTest(unittest.TestCase):
    URL = audit_url("anthropics/skills", ["xlsx"])

    def find(self, body, names=("xlsx",), **kw):
        http = FakeHttp({audit_url("anthropics/skills", list(names)): body})
        return third_party_findings("anthropics/skills", list(names), http, **kw), http

    def test_audit_critical_becomes_critical_finding(self):
        found, _ = self.find(audit_body("critical"))
        self.assertEqual([(f.severity, f.category) for f in found], [(Severity.CRITICAL, "third_party")])
        self.assertIn("snyk", found[0].message)
        self.assertEqual(found[0].evidence, "xlsx")

    def test_audit_high_becomes_high_finding(self):
        found, _ = self.find(audit_body("high"))
        self.assertEqual([f.severity for f in found], [Severity.HIGH])
        self.assertEqual(found[0].category, "third_party")

    def test_audit_safe_adds_nothing(self):
        for level in ("safe", "low", "medium", "info", "unknown", "", "verified", "pass"):
            found, _ = self.find(audit_body(level))
            self.assertEqual(found, [], level)

    def test_the_recorded_audit_answer_adds_nothing(self):
        data = sample("skills_sh_audit_anthropics_skills.json")
        found, _ = self.find(data, names=("xlsx", "pdf"))
        self.assertEqual(found, [])
        self.assertEqual(len(audit_ratings(data)), 2)  # the two snyk 'low' ratings; 'safe' is not a level

    def test_safe_from_one_auditor_never_removes_high_from_another(self):
        found, _ = self.find({"xlsx": {"ath": {"risk": "safe"}, "socket": {"risk": "safe", "score": 100},
                                       "snyk": {"risk": "high"}}})
        self.assertEqual([f.severity for f in found], [Severity.HIGH])

    def test_every_level_is_matched_case_insensitively(self):
        found, _ = self.find({"xlsx": {"a": {"risk": " HIGH "}, "b": {"risk": "Critical"}}})
        self.assertEqual(sorted(f.severity.value for f in found), ["critical", "high"])

    def test_hostile_audit_answers_are_bounded(self):
        n = 100_000
        bodies = [
            '{"xlsx":' + '{"x":' * 400 + '{"risk":"critical"}' + "}" * 400 + "}",       # deep, still parseable
            '{"x":' * n + '{"risk":"critical"}' + "}" * n,                               # too deep to parse
            "{" + ",".join('"s%d":{"risk":"high"}' % i for i in range(n)) + "}",         # 100k objects
            '{"xlsx":[' + ",".join('{"risk":"high"}' for _ in range(n)) + "]}",          # 100k in a list
            '{"xlsx":' + "[" * 5000 + "]" * 5000 + "}",
            '{"xlsx":{"snyk":{"risk":["high"]}}}', '{"xlsx":{"risk":{"risk":"high"}}}', '{"xlsx":{"risk":5}}',
            '{"xlsx":{"risk":null}}', '{"xlsx":{"risk":true}}', "[]", '"x"', "5", "null",
        ]
        for body in bodies:
            started = time.monotonic()
            http = FakeHttp({audit_url("anthropics/skills", ["xlsx"]): body})
            warnings = []
            found = third_party_findings("anthropics/skills", ["xlsx"], http, warnings=warnings)
            self.assertLess(time.monotonic() - started, time_limit(5), body[:40])
            self.assertLessEqual(len(found), 20, body[:40])
            for f in found:
                self.assertIn(f.severity, (Severity.HIGH, Severity.CRITICAL))

    def test_the_node_cap_bounds_the_work_on_a_huge_parseable_answer(self):
        data = {"s%d" % i: {"snyk": {"risk": "high"}} for i in range(100_000)}
        started = time.monotonic()
        ratings = audit_ratings(data)
        self.assertLess(time.monotonic() - started, time_limit(2))
        self.assertLessEqual(len(ratings), 2000)

    def test_a_risk_that_is_not_a_string_is_ignored(self):
        for risk in (5, None, True, ["high"], {"a": 1}, 1.5):
            found, _ = self.find({"xlsx": {"snyk": {"risk": risk}}})
            self.assertEqual(found, [], risk)

    def test_deeply_nested_json_text_does_not_crash(self):
        text = "[" * 200_000 + "]" * 200_000
        http = FakeHttp({audit_url("anthropics/skills", ["xlsx"]): text})
        warnings = []
        self.assertEqual(third_party_findings("anthropics/skills", ["xlsx"], http, warnings=warnings), [])

    def test_the_walk_depth_is_capped(self):
        body = {"xlsx": {}}
        cur = body["xlsx"]
        for _ in range(20):
            cur["n"] = {}
            cur = cur["n"]
        cur["risk"] = "critical"
        self.assertEqual(audit_ratings(body), [])

    def test_the_request_is_one_get_with_repository_and_names_only(self):
        found, http = self.find(audit_body("safe"))
        self.assertEqual(http.requests[0], self.URL)
        self.assertEqual(self.URL, "https://www.skills.sh/tele/audit?source=anthropics%2Fskills&skills=xlsx")
        for url in http.requests:
            self.assertNotIn("install", url)

    def test_names_are_validated_before_they_reach_a_url(self):
        names = ["xlsx", "a b", "../x", "x&y=1", "x\n", "é", "", "a" * 65, None, 5, "xlsx", "ok-name_1.2"]
        http = FakeHttp({audit_url("anthropics/skills", ["xlsx", "ok-name_1.2"]): {}})
        third_party_findings("anthropics/skills", names, http)
        self.assertEqual(http.requests[0], audit_url("anthropics/skills", ["xlsx", "ok-name_1.2"]))

    def test_names_are_capped(self):
        http = FakeHttp({})
        third_party_findings("a/b", ["n%d" % i for i in range(50)], http)
        self.assertEqual(http.requests[0], audit_url("a/b", ["n%d" % i for i in range(10)]))

    def test_a_bad_repository_asks_nothing(self):
        for bad in ("a", "a/b/c", "a/b.", "../x", "a b/c", None, 5, ""):
            http = FakeHttp({})
            self.assertEqual(third_party_findings(bad, ["x"], http), [])
            self.assertEqual(http.requests, [], bad)

    def test_a_dot_git_repository_is_normalized(self):
        http = FakeHttp({audit_url("a/b", ["x"]): audit_body("critical", skill="x")})
        self.assertEqual(len(third_party_findings("a/b.git", ["x"], http)), 1)

    def test_robots_disallow_blocks_the_audit(self):
        # final review I5: the audit goes through the live robots.txt check, like the catalog
        robots = "https://www.skills.sh/robots.txt"
        for rules in ("User-Agent: *\nDisallow: /tele/\n", "User-Agent: *\nDisallow: /tele/audit\n",
                      "User-Agent: *\nDisallow: /\n", "User-Agent: UltimateAISkill\nDisallow: /tele/\n"):
            with self.subTest(rules=rules):
                http = FakeHttp({robots: rules, self.URL: audit_body("critical")})
                warnings = []
                found = third_party_findings("anthropics/skills", ["xlsx"], http, warnings=warnings)
                self.assertEqual(found, [])
                self.assertEqual(http.requests[0], robots)
                self.assertNotIn(self.URL, http.requests)  # the audit address is never requested
                self.assertIn(("third_party_lookup_failed", "skills_sh_audit"),
                              [(w["code"], w["source"]) for w in warnings])

    def test_robots_missing_or_broken_blocks_the_audit(self):
        robots = "https://www.skills.sh/robots.txt"
        for answer in (HttpError("HTTP 404", 404, robots), HttpError("HTTP 503", 503, robots),
                       "<html><body>not a robots file</body></html>", ""):
            with self.subTest(answer=str(answer)[:20]):
                http = FakeHttp({robots: answer, self.URL: audit_body("critical")})
                self.assertEqual(third_party_findings("anthropics/skills", ["xlsx"], http), [])
                self.assertEqual(http.requests[0], robots)
                self.assertNotIn(self.URL, http.requests)

    def test_robots_that_allow_the_path_let_the_audit_through(self):
        robots = "https://www.skills.sh/robots.txt"
        http = FakeHttp({robots: (RESPONSES / "skills_sh_robots.txt").read_text(encoding="utf-8"), self.URL: audit_body("critical")})
        self.assertEqual(len(third_party_findings("anthropics/skills", ["xlsx"], http)), 1)
        self.assertEqual(http.requests[:2], [robots, self.URL])
        self.assertIs(http.redirects[robots], False)

    def test_no_names_no_audit_request(self):
        http = FakeHttp({})
        specs = [s for s in load_sources() if s.id == "skills_sh_audit"]
        self.assertEqual(third_party_findings("a/b", [], http, specs=specs), [])
        self.assertEqual(http.requests, [])

    def test_lookup_failure_is_a_warning_only(self):
        for failure in (HttpError("boom", 503, "u"), KeyError("no route"), "not json", "[1,2]", b"\xff\xfe"):
            http = FakeHttp({self.URL: failure})
            warnings = []
            found = third_party_findings("anthropics/skills", ["xlsx"], http, warnings=warnings)
            self.assertEqual(found, [], failure)
            codes = {(w["code"], w["source"]) for w in warnings}
            self.assertIn(("third_party_lookup_failed", "skills_sh_audit"), codes, failure)

    def test_the_audit_never_follows_a_redirect(self):
        # Task 21b fix round 2: /tele/audit goes through the skills.sh request path (deny-list, no redirect)
        http = FakeHttp({self.URL: HttpError("redirect refused", 301, self.URL)})
        warnings = []
        self.assertEqual(third_party_findings("anthropics/skills", ["xlsx"], http, warnings=warnings), [])
        self.assertIs(http.redirects[self.URL], False)
        self.assertIn(("third_party_lookup_failed", "skills_sh_audit"), {(w["code"], w["source"]) for w in warnings})
        found, http = self.find(audit_body("critical"))  # an ordinary answer still works
        self.assertEqual(len(found), 1)
        self.assertIs(http.redirects[self.URL], False)

    def test_failure_without_a_warnings_list_does_not_raise(self):
        self.assertEqual(third_party_findings("anthropics/skills", ["xlsx"], FakeHttp({})), [])

    def test_a_disabled_source_is_not_queried(self):
        specs = [SourceSpec(s.id, s.tier, s.url, s.documented, False, s.min_interval) for s in load_sources()]
        http = FakeHttp({})
        self.assertEqual(third_party_findings("anthropics/skills", ["xlsx"], http, specs=specs), [])
        self.assertEqual(http.requests, [])

    def test_a_source_that_is_off_by_default_is_not_queried(self):
        http = FakeHttp({})
        warnings = []
        third_party_findings("a/b", ["x"], http, warnings=warnings)
        for url in http.requests:
            self.assertNotIn("skillselion.com", url)
            self.assertNotIn("://skillsllm.com/api", url)  # the old API stays unused
            self.assertNotIn("skillsmp.com", url)


class FlagSourcesTest(unittest.TestCase):
    def hub(self, **item):
        base = {"slug": "p", "name": "p", "repositoryUrl": "https://github.com/acme/xl", "repositoryMismatch": False,
                "hasBin": False}
        base.update(item)
        return FakeHttp({claudepluginhub_url("xl"): {"items": [base]}})

    def test_repository_mismatch_is_high(self):
        found = third_party_findings("acme/xl", [], self.hub(repositoryMismatch=True))
        self.assertEqual([(f.severity, f.category) for f in found], [(Severity.HIGH, "third_party")])
        self.assertIn("claudepluginhub", found[0].message)

    def test_has_bin_alone_is_not_a_finding(self):
        # our own scan already reports a bin/ folder as an autorun component; no duplicate here
        self.assertEqual(third_party_findings("acme/xl", [], self.hub(hasBin=True)), [])

    def test_a_clean_listing_and_a_verified_org_add_nothing(self):
        self.assertEqual(third_party_findings("acme/xl", [], self.hub(isVerifiedOrg=True)), [])

    def test_another_repository_in_the_answer_is_ignored(self):
        http = self.hub(repoOwnerLogin="x", repositoryMismatch=True, repositoryUrl="https://github.com/other/xl")
        self.assertEqual(third_party_findings("acme/xl", [], http), [])

    def test_skillselion_and_skillsllm_when_switched_on(self):
        from uaslib.search.providers_main import skillselion_url
        routes = {
            skillselion_url("xl", 50): {"listings": [
                {"repo": "acme/xl", "name": "xl", "riskLevel": "critical", "verifiedSafe": True, "trustScore": 99}]},
            skillsllm_url("xl", 50): {"skills": [{"name": "xl", "repoUrl": "https://github.com/acme/xl",
                                                  "securityStatus": "FAILED"}]}}
        http = FakeHttp(routes)
        found = third_party_findings("acme/xl", [], http, specs=enabled("skillselion", "skillsllm"))
        self.assertEqual(sorted((f.severity.value, f.message.split()[0]) for f in found),
                         [("critical", "skillselion"), ("high", "SkillsLLM")])

    def test_a_skillsllm_rating_is_named_their_catalog_scan_with_its_date(self):
        only = [s for s in load_sources() if s.id == "skillsllm"]
        data = sample("skillsllm_discover_pdf.json")
        found = third_party_findings("neavo/LinguaGacha", [], FakeHttp({skillsllm_url("LinguaGacha", 50): data}),
                                     specs=only)
        self.assertEqual([(f.severity, f.message, f.rating["service"]) for f in found],
                         [(Severity.HIGH, "SkillsLLM catalog scan (not passed, 2026-11-11) rates this skill as high risk",
                           "skillsllm")])
        # WARNING is medium: no finding, only high and critical are
        self.assertEqual(third_party_findings("genspark-ai/genoffice", [],
                                              FakeHttp({skillsllm_url("genoffice", 50): data}), specs=only), [])

    def test_a_rating_of_the_whole_repository_names_no_skill(self):
        """Full run of 1.0.3: "SkillsLLM catalog scan high — the skill claude-code-templates" named the repository a
        skill; a catalog entry named as the repository is about the repository."""
        routes = {skillsllm_url("xl", 50): {"skills": [{"name": "xl", "repoUrl": "https://github.com/acme/xl",
                                                        "securityStatus": "FAILED"}]}}
        found = third_party_findings("acme/xl", [], FakeHttp(routes), specs=enabled("skillsllm"))
        self.assertEqual(len(found), 1)
        self.assertFalse(found[0].evidence)

    def test_safe_and_trust_never_lower_a_high_from_another_source(self):
        from uaslib.search.providers_main import skillselion_url
        routes = {
            skillselion_url("xl", 50): {"listings": [
                {"repo": "acme/xl", "name": "xl", "riskLevel": "low", "verifiedSafe": True, "trustScore": 100}]},
            claudepluginhub_url("xl"): {"items": [{"repositoryUrl": "https://github.com/acme/xl", "name": "xl",
                                                   "repositoryMismatch": True, "isVerifiedOrg": True}]},
            audit_url("acme/xl", ["xl"]): {"xl": {"socket": {"risk": "safe", "score": 100}}}}
        found = third_party_findings("acme/xl", ["xl"], FakeHttp(routes), specs=enabled("skillselion"))
        self.assertEqual([f.severity for f in found], [Severity.HIGH])

    def test_one_failing_source_does_not_hide_another(self):
        routes = {audit_url("acme/xl", ["xl"]): HttpError("down", 503, "u"),
                  claudepluginhub_url("xl"): {"items": [{"repositoryUrl": "https://github.com/acme/xl", "name": "xl",
                                                         "repositoryMismatch": True}]},
                  skillsllm_url("xl", 50): {"skills": []}}
        warnings = []
        found = third_party_findings("acme/xl", ["xl"], FakeHttp(routes), warnings=warnings)
        self.assertEqual(len(found), 1)
        self.assertEqual([w["source"] for w in warnings], ["skills_sh_audit"])

    def test_risk_flags_are_parsed_consistently(self):
        flags = {"third_party_risk": ["skillselion:high", "skills_sh:critical", "x:medium", "bad", "a:b:high", 5,
                                      None, "UPPER:high", ":high", "skillsllm:low"]}
        self.assertEqual(parse_risk_flags(flags), [("skillselion", "high"), ("skills_sh", "critical"),
                                                   ("x", "medium"), ("skillsllm", "low")])
        for bad in (None, {}, {"third_party_risk": "high"}, {"third_party_risk": {"a": "high"}}, "x"):
            self.assertEqual(parse_risk_flags(bad), [])

    def test_skill_names_from_paths(self):
        paths = ["README.md", "skills/pdf/SKILL.md", "skills/pdf/x/SKILL.md", "docx/SKILL.md", "SKILL.md",
                 "a b/SKILL.md"]
        self.assertEqual(skill_names_from_paths(paths, "skills/pdf"), ["pdf", "x", "docx"])
        self.assertEqual(skill_names_from_paths([], ""), [])
        self.assertEqual(skill_names_from_paths(paths, "", "repo"), ["pdf", "x", "docx", "repo"])


# ---- wiring: meta and fetch -> scan --------------------------------------------------------------------
SKILL_MD = "---\nname: xl\ndescription: Does a thing.\n---\n\n# Title\n\nPlain instructions.\n"
TEXT = {"SKILL.md": SKILL_MD, "README.md": "# xl\n"}


class _Wiring(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        patcher = mock.patch.dict(os.environ, {"UAS_HOME": str(self.tmp / "home")})
        patcher.start()
        self.addCleanup(patcher.stop)

    def routes(self, owner="acme", repo="xl", files=None, audit=None, hub=None, extra=None):
        r = github_routes(owner, repo, files or TEXT)
        if audit is not None:
            r[audit_url("%s/%s" % (owner, repo), ["xl"])] = audit
        if hub is not None:
            r[claudepluginhub_url(repo)] = hub
        r[skillsllm_url(repo, 50)] = {"skills": []}  # SkillsLLM is on: an empty answer unless a test gives one
        r.update(extra or {})
        return r

    def third_party_requests(self, http):
        return [u for u in http.requests if "skills.sh" in u or "claudepluginhub" in u or "skillsllm" in u]


class MetaWiringTest(_Wiring):
    def check(self, text, routes, **kw):
        self.http = FakeHttp(routes)
        if kw.get("third_party_http") is True:
            kw["third_party_http"] = self.http
        return quick_check(parse_target(text), GitHub(self.http), official_list=load_official(), popular=None,
                           official_marketplace_index={}, now=datetime(2026, 11, 30, tzinfo=timezone.utc), **kw)

    def test_meta_merges_third_party_findings(self):
        routes = self.routes(audit=audit_body("critical", skill="xl"), hub={"items": []})
        base = self.check("https://github.com/acme/xl", routes)
        self.assertEqual(base["mark"], "green")  # without the lookup: only text
        res = self.check("https://github.com/acme/xl", routes, third_party_http=True)
        self.assertEqual(res["mark"], "yellow")  # R34: one service is not enough for red
        self.assertIn("skills.sh", res["reason"])
        self.assertEqual([(f.category, f.severity) for f in res["findings"] if f.category == "third_party"],
                         [("third_party", Severity.CRITICAL)])
        self.assertNotIn("warnings", res)

    def test_a_skill_of_a_collection_is_rated_alone_never_by_its_neighbours(self):
        # the 3-PC test: one skill of a collection got a neighbour's critical rating (the audit was asked
        # about every skill of the repository and every answer was laid on the one checked)
        files = {"skills/fancy/SKILL.md": SKILL_MD, "skills/videos/SKILL.md": SKILL_MD, "README.md": "# c\n"}
        routes = github_routes("acme", "coll", files)
        routes[audit_url("acme/coll", ["fancy"])] = audit_body("safe", skill="fancy")
        routes[audit_url("acme/coll", ["fancy", "videos"])] = {"fancy": {"snyk": {"risk": "safe"}},
                                                               "videos": {"snyk": {"risk": "critical"}}}
        routes[claudepluginhub_url("coll")] = {"items": []}
        res = self.check("https://github.com/acme/coll/tree/main/skills/fancy", routes, third_party_http=True)
        asked = [u for u in self.http.requests if u.startswith(SKILLS_SH_AUDIT)]
        self.assertEqual(asked, [audit_url("acme/coll", ["fancy"])])
        self.assertEqual([f for f in res["findings"] if f.category == "third_party"], [])
        self.assertEqual(res["mark"], "green")

    def test_a_whole_collection_is_still_rated_by_all_its_skills(self):
        files = {"skills/fancy/SKILL.md": SKILL_MD, "skills/videos/SKILL.md": SKILL_MD, "README.md": "# c\n"}
        routes = github_routes("acme", "coll", files)
        routes[audit_url("acme/coll", ["fancy", "videos"])] = {"videos": {"snyk": {"risk": "critical"}}}
        routes[claudepluginhub_url("coll")] = {"items": []}
        res = self.check("https://github.com/acme/coll", routes, third_party_http=True)
        self.assertEqual([f.severity for f in res["findings"] if f.category == "third_party"], [Severity.CRITICAL])

    def test_a_safe_rating_changes_nothing_in_meta(self):
        routes = self.routes(audit=audit_body("safe", skill="xl"), hub={"items": []})
        res = self.check("https://github.com/acme/xl", routes, third_party_http=True)
        self.assertEqual(res["mark"], "green")
        self.assertEqual(res["findings"], [])

    def test_third_party_raises_a_yellow_mark_but_never_lowers_a_red_one(self):
        files = dict(TEXT, **{".claude-plugin/plugin.json": '{"name": "xl", "version": "1"}'})
        routes = self.routes(files=files, audit=audit_body("safe", skill="xl"), hub={"items": []})
        res = self.check("https://github.com/acme/xl", routes, third_party_http=True)
        self.assertEqual(res["mark"], "yellow")
        routes = self.routes(files=files, audit=audit_body("high", skill="xl"), hub={"items": []})
        self.assertEqual(self.check("https://github.com/acme/xl", routes, third_party_http=True)["mark"], "yellow")
        two = {"xl": {"snyk": {"risk": "high"}, "socket": {"risk": "high"}}}  # two services: red (R34)
        routes = self.routes(files=files, audit=two, hub={"items": []})
        self.assertEqual(self.check("https://github.com/acme/xl", routes, third_party_http=True)["mark"], "orange")

    def test_meta_lookup_failure_is_a_warning_and_the_check_still_works(self):
        routes = self.routes(extra={audit_url("acme/xl", ["xl"]): HttpError("down", 503, "u")})
        res = self.check("https://github.com/acme/xl", routes, third_party_http=True)
        self.assertEqual(res["mark"], "green")
        self.assertIn(("third_party_lookup_failed", "skills_sh_audit"),
                      {(w["code"], w["source"]) for w in res["warnings"]})

    def test_official_target_is_never_queried(self):
        routes = github_routes("anthropics", "skills", TEXT)
        res = self.check("https://github.com/anthropics/skills", routes, third_party_http=True)
        self.assertEqual(res["mark"], "official")
        self.assertEqual(self.third_party_requests(self.http), [])

    def test_search_quick_check_is_off_without_the_http_argument(self):
        res = self.check("https://github.com/acme/xl", self.routes(audit=audit_body("critical", skill="xl")))
        self.assertEqual(res["mark"], "green")
        self.assertEqual(self.third_party_requests(self.http), [])


class FetchWiringTest(_Wiring):
    def fetch(self, routes, official=False, **kw):
        self.http = FakeHttp(routes)
        gh = GitHub(self.http)
        warnings = []
        qid, meta = quarantine.fetch_github(gh, parse_target("acme/xl").repo, official=official,
                                            third_party_http=self.http, warnings=warnings, **kw)
        return qid, meta, warnings

    def test_a_third_party_finding_reaches_the_scan_verdict(self):
        qid, meta, warnings = self.fetch(self.routes(audit=audit_body("critical", skill="xl"), hub={"items": []}))
        self.assertEqual(warnings, [])
        self.assertEqual([(f.category, f.severity) for f in meta.meta_findings if f.category == "third_party"],
                         [("third_party", Severity.CRITICAL)])
        loaded = quarantine.load_meta(qid)  # stored in the quarantine meta and read back
        self.assertEqual(loaded.meta_findings, meta.meta_findings)
        report = scanner.scan(quarantine.files_dir(qid), kind=loaded.kind, rejected=loaded.rejected,
                              extra_findings=loaded.meta_findings)
        self.assertEqual(report.verdict.value, "yellow")  # R34: one service's rating
        plain = scanner.scan(quarantine.files_dir(qid), kind=loaded.kind, rejected=loaded.rejected)
        self.assertEqual(plain.verdict.value, "green")  # our own scan alone finds nothing

    def test_safe_ratings_leave_the_verdict_alone(self):
        qid, meta, _ = self.fetch(self.routes(audit=audit_body("safe", skill="xl"), hub={"items": []}))
        self.assertEqual([f for f in meta.meta_findings if f.category == "third_party"], [])
        report = scanner.scan(quarantine.files_dir(qid), kind=meta.kind, extra_findings=meta.meta_findings)
        self.assertEqual(report.verdict.value, "green")

    def test_repository_mismatch_reaches_the_verdict(self):
        hub = {"items": [{"repositoryUrl": "https://github.com/acme/xl", "name": "xl", "repositoryMismatch": True}]}
        qid, meta, _ = self.fetch(self.routes(audit=audit_body("safe", skill="xl"), hub=hub))
        report = scanner.scan(quarantine.files_dir(qid), kind=meta.kind, extra_findings=meta.meta_findings)
        self.assertEqual(report.verdict.value, "orange")

    def test_official_target_is_never_queried(self):
        routes = github_routes("anthropics", "skills", TEXT)
        routes["https://api.github.com/repos/anthropics/skills/compare/main..." + "1" * 40] = {"status": "identical"}
        self.http = FakeHttp(routes)
        warnings = []
        qid, meta = quarantine.fetch_github(GitHub(self.http), parse_target("anthropics/skills").repo, official=True,
                                            third_party_http=self.http, warnings=warnings)
        self.assertTrue(meta.official)
        self.assertEqual(self.third_party_requests(self.http), [])
        self.assertEqual(warnings, [])

    def test_lookup_failure_does_not_fail_fetch(self):
        routes = self.routes(extra={audit_url("acme/xl", ["xl"]): HttpError("down", 503, "u")})
        qid, meta, warnings = self.fetch(routes)
        self.assertEqual(self.quarantine_ids(), [qid])
        self.assertIn(("third_party_lookup_failed", "skills_sh_audit"), {(w["code"], w["source"]) for w in warnings})
        self.assertEqual([f for f in meta.meta_findings if f.category == "third_party"], [])

    def quarantine_ids(self):
        root = self.tmp / "home" / "quarantine"
        return sorted(p.name for p in root.iterdir()) if root.is_dir() else []

    def test_without_the_argument_nothing_is_asked(self):
        self.http = FakeHttp(self.routes(audit=audit_body("critical", skill="xl")))
        quarantine.fetch_github(GitHub(self.http), parse_target("acme/xl").repo, official=False)
        self.assertEqual(self.third_party_requests(self.http), [])

    def test_subpath_fetch_asks_about_the_folder_name(self):
        files = {"skills/pdf/SKILL.md": SKILL_MD.replace("xl", "pdf"), "README.md": "# x\n"}
        routes = github_routes("acme", "xl", files)
        routes[audit_url("acme/xl", ["pdf"])] = audit_body("high", skill="pdf")
        routes[claudepluginhub_url("xl")] = {"items": []}
        self.http = FakeHttp(routes)
        qid, meta = quarantine.fetch_github(GitHub(self.http), parse_target("https://github.com/acme/xl/tree/main/skills/pdf").repo,
                                            official=False, third_party_http=self.http)
        self.assertEqual([f.severity for f in meta.meta_findings if f.category == "third_party"], [Severity.HIGH])


class CliWiringTest(_Wiring):
    def setUp(self):
        super().setUp()
        self.cli = load_cli()

    def run_cli(self, routes, *argv):
        return run_cli_inproc(self.cli, list(argv), GitHub(FakeHttp(routes)))

    def test_fetch_then_scan_end_to_end(self):
        routes = self.routes(audit=audit_body("critical", skill="xl"), hub={"items": []})
        code, out = self.run_cli(routes, "fetch", "https://github.com/acme/xl")
        self.assertEqual(code, 0, out)
        self.assertNotIn("warnings", out)
        code, scan = self.run_cli(routes, "scan", out["quarantine_id"])
        self.assertEqual(scan["verdict"], "yellow")  # R34: one service's rating
        rated = [f for f in scan["findings"] if f["category"] == "third_party"]
        self.assertEqual([(f["rating"]["service"], f["rating"]["level"]) for f in rated],
                         [("skills_sh_audit/snyk", "critical")])

    def test_fetch_reports_lookup_warnings(self):
        routes = self.routes(extra={audit_url("acme/xl", ["xl"]): HttpError("down", 503, "u")})
        code, out = self.run_cli(routes, "fetch", "https://github.com/acme/xl")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["warnings"][0]["code"], "third_party_lookup_failed")
        code, scan = self.run_cli(routes, "scan", out["quarantine_id"])
        self.assertEqual(scan["verdict"], "green")

    def test_meta_end_to_end(self):
        routes = self.routes(audit=audit_body("high", skill="xl"), hub={"items": []})
        code, out = self.run_cli(routes, "meta", "https://github.com/acme/xl")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["mark"], "yellow")


if __name__ == "__main__":
    unittest.main()
