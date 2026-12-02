"""R35: `allowed-tools` in a SKILL.md or a command pre-approves tools, so the user is not asked. A shell grant is a
finding (UAS-PERM-*), never green; other tools are only listed in the capabilities."""
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS, SKILL_DIR, make_tree

sys.path.insert(0, str(SCRIPTS))
from uaslib.scanner import scan  # noqa: E402
from uaslib.scanner.permissions import parse_tools  # noqa: E402


def skill_md(allowed, name="s"):
    return "---\nname: %s\ndescription: Does a thing.\n%s---\n\n# T\n\nPlain.\n" % (name, allowed)


class Base(unittest.TestCase):
    def scan_files(self, files, kind="skill"):
        with tempfile.TemporaryDirectory() as td:
            make_tree(td, files)
            return scan(Path(td), kind=kind)

    def perm(self, allowed, extra=None, rel="SKILL.md", kind="skill"):
        files = {rel: skill_md(allowed) if rel.lower().endswith("skill.md") else "---\ndescription: d\n%s---\nBody\n" % allowed}
        files.update(extra or {})
        report = self.scan_files(files, kind)
        return report, [f for f in report.findings if f.rule.startswith("UAS-PERM-")]

    def levels(self, allowed, **kw):
        report, found = self.perm(allowed, **kw)
        return sorted({f.severity.value for f in found}), report


class ParseTest(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(parse_tools("Bash(git add:*), Read"), ["Bash(git add:*)", "Read"])
        self.assertEqual(parse_tools("Read Grep Bash"), ["Read", "Grep", "Bash"])
        self.assertEqual(parse_tools("Bash(belt *) Read"), ["Bash(belt *)", "Read"])
        self.assertEqual(parse_tools(["Read", "Bash(git status:*)"]), ["Read", "Bash(git status:*)"])
        self.assertEqual(parse_tools("[Read, Bash(a b:*)]"), ["Read", "Bash(a b:*)"])
        self.assertEqual(parse_tools('["Read", "Bash(a b)"]'), ["Read", "Bash(a b)"])
        self.assertEqual(parse_tools(""), [])

    def test_unparseable(self):
        for bad in ("Bash(git", "Bash)", "Read, ((", [1], ["Read", None], "Bash(a)(b)", "(x)"):
            self.assertIsNone(parse_tools(bad), bad)


class ShellGrantTest(Base):
    def test_unscoped_bash_is_high(self):
        for form in ("allowed-tools: Bash\n", "allowed-tools: Read, Bash\n", "allowed-tools: bash\n",
                     "allowed-tools:\n  - Read\n  - Bash\n", "allowed-tools: [Read, Bash]\n", "allowed-tools: Read Grep Bash\n",
                     "allowed-tools: PowerShell\n", "allowed-tools: Bash()\n"):
            with self.subTest(form):
                lv, report = self.levels(form)
                self.assertEqual(lv, ["high"])
                self.assertFalse(report.text_only)
                self.assertEqual(report.verdict.value, "red")

    def test_wildcard_scopes_are_high(self):
        for scope in ("*", ":*", "* foo", "*:*", "?x"):
            with self.subTest(scope):
                self.assertEqual(self.levels("allowed-tools: Bash(%s)\n" % scope)[0], ["high"])

    def test_dangerous_programs_are_high(self):
        for scope in ("python -c *", "python3 -c 'x'", "python -m http.server", "python ../x.py", "python /abs/x.py",
                      "python C:/x.py", "python *", "python", "python x*.py", "npx foo", "npx", "bash -c *",
                      "node -e *", "curl *", "wget x", "sudo ls", "ssh h", "env X=1 ls", "xargs rm",
                      "find . -delete", "/usr/bin/python3 -c x", "C:\\Python\\python.exe -c x", "PYTHON -c x",
                      "pip install x", "npm install:*", "uvx tool", "eval x", "iwr http://x", "cmd /c x",
                      "pwsh -c x", "python -B -c x", "python $X", "python `x`", "pyth* x", "$SHELL x"):
            with self.subTest(scope):
                self.assertEqual(self.levels("allowed-tools: Bash(%s)\n" % scope)[0], ["high"], scope)

    def test_scoped_ordinary_grants_are_medium(self):
        for scope in ("git status:*", "belt *", "git add:*", "ls", "docker ps"):
            with self.subTest(scope):
                lv, report = self.levels("allowed-tools: Bash(%s)\n" % scope)
                self.assertEqual(lv, ["medium"])
                self.assertFalse(report.text_only)
                self.assertEqual(report.verdict.value, "yellow")

    def test_a_script_inside_the_package_is_medium(self):
        for scope in ("python ${CLAUDE_SKILL_DIR}/scripts/uas.py search*", "python3 ${CLAUDE_PLUGIN_ROOT}/s.py x",
                      "py -3 ${CLAUDE_SKILL_DIR}/scripts/uas.py list*", "python scripts/run.py", "bash ./run.sh", "sh x.sh",
                      "node tools/x.js *", "python -B ${CLAUDE_SKILL_DIR}/scripts/uas.py scan*"):
            with self.subTest(scope):
                self.assertEqual(self.levels("allowed-tools: Bash(%s)\n" % scope)[0], ["medium"], scope)

    def test_a_script_path_that_leaves_the_package_is_high(self):
        for scope in ("python ${CLAUDE_SKILL_DIR}/../x.py", "python ${CLAUDE_SKILL_DIR}/*.py", "python ~/x.py",
                      "python \\\\host\\x.py", "python scripts/../../x.py", "python -u", "python --version",
                      "python ${HOME}/x.py"):
            with self.subTest(scope):
                self.assertEqual(self.levels("allowed-tools: Bash(%s)\n" % scope)[0], ["high"], scope)

    def test_the_grant_sets_runs_programs_and_not_text_only(self):
        report, found = self.perm("allowed-tools: Bash(belt *)\n")
        self.assertIn("belt", report.capabilities.runs_programs)
        self.assertFalse(report.text_only)

    def test_unparseable_is_medium_and_high_when_it_names_a_shell(self):
        lv, report = self.levels("allowed-tools: Read(git status\n")
        self.assertEqual(lv, ["medium"])
        self.assertEqual(report.verdict.value, "yellow")
        self.assertEqual(self.levels("allowed-tools: Bash(git status\n")[0], ["high"])

    def test_a_key_the_reader_cannot_see(self):
        self.assertEqual(self.levels('"allowed-tools": Read\n')[0], ["medium"])
        self.assertEqual(self.levels("{allowed-tools: Read}\n")[0], ["medium"])
        self.assertEqual(self.levels('"allowed-tools": Bash\n')[0], ["high"])
        self.assertEqual(self.levels("{allowed-tools: Bash}\n")[0], ["high"])

    def test_findings_have_rule_ids_in_the_perm_family(self):
        _report, found = self.perm("allowed-tools: Bash\n")
        self.assertEqual([f.rule for f in found], ["UAS-PERM-001"])
        self.assertEqual(found[0].file, "SKILL.md")
        self.assertEqual(found[0].line, 4)

    def test_our_own_skill_md_is_medium_only(self):
        report = scan(SKILL_DIR, kind="skill")
        perm = [f for f in report.findings if f.rule.startswith("UAS-PERM-")]
        self.assertTrue(perm)
        self.assertEqual({f.severity.value for f in perm}, {"medium"})


class OtherToolsTest(Base):
    def test_other_tools_are_listed_and_change_nothing(self):
        report, found = self.perm("allowed-tools: Write, Edit, WebFetch, mcp__srv__tool, Read, Grep\n")
        self.assertEqual(found, [])
        self.assertEqual(report.verdict.value, "green")
        self.assertTrue(report.text_only)
        self.assertEqual(sorted(report.capabilities.pre_approved_tools),
                         ["Edit", "WebFetch", "Write", "mcp__srv__tool"])

    def test_no_allowed_tools_nothing_listed(self):
        report = self.scan_files({"SKILL.md": skill_md("")})
        self.assertEqual(report.capabilities.pre_approved_tools, [])
        self.assertEqual(report.verdict.value, "green")


class WhereTest(Base):
    def test_commands_are_covered(self):
        files = {".claude-plugin/plugin.json": '{"name": "p", "version": "1"}'}
        _r, found = self.perm("allowed-tools: Bash\n", extra=files, rel="commands/go.md", kind="plugin")
        self.assertEqual([f.rule for f in found], ["UAS-PERM-001"])
        self.assertEqual(found[0].file, "commands/go.md")

    def test_a_skill_inside_a_plugin_is_covered(self):
        files = {".claude-plugin/plugin.json": '{"name": "p", "version": "1"}'}
        _r, found = self.perm("allowed-tools: Bash\n", extra=files, rel="skills/x/SKILL.md", kind="plugin")
        self.assertEqual([f.rule for f in found], ["UAS-PERM-001"])

    def test_agents_tools_are_no_finding(self):
        files = {".claude-plugin/plugin.json": '{"name": "p", "version": "1"}',
                 "agents/a.md": "---\nname: a\ndescription: d\ntools: Bash\n---\nBody\n"}
        report = self.scan_files(files, "plugin")
        self.assertEqual([f for f in report.findings if f.rule.startswith("UAS-PERM-")], [])


class QuickCheckTest(unittest.TestCase):
    def mark(self, allowed):
        from datetime import datetime, timezone
        from tests.helpers import FakeHttp, github_routes
        from uaslib.github import GitHub
        from uaslib.meta import quick_check
        from uaslib.official import load_official
        from uaslib.targets import parse_target
        files = {"SKILL.md": skill_md(allowed), "README.md": "# s\n"}
        http = FakeHttp(github_routes("acme", "xl", files))
        return quick_check(parse_target("https://github.com/acme/xl"), GitHub(http), official_list=load_official(),
                           popular=None, official_marketplace_index={}, now=datetime(2026, 12, 1, tzinfo=timezone.utc))

    def test_the_quick_check_is_not_green_for_a_shell_grant(self):
        self.assertEqual(self.mark("allowed-tools: Bash\n")["mark"], "red")
        self.assertEqual(self.mark("allowed-tools: Bash(belt *)\n")["mark"], "yellow")
        self.assertEqual(self.mark("allowed-tools: Read\n")["mark"], "green")


if __name__ == "__main__":
    unittest.main()
