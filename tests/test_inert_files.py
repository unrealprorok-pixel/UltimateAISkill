"""Findings in tests and documentation that nothing runs and no agent reads by itself (1.0, the owner's decision of
2026-12-17 on code-review-graph, whose own tests and changelog quote the attacks they guard against).

Such a finding stays in the list, lowered to medium with a note: it can give yellow, never red. A file counts only
when no other file names it (a test that the code imports, a script that SKILL.md runs, a page a skill points the
agent to keep their findings as they are), and never a file an agent loads by its name, nor a README.
"""
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import DANGER, SCRIPTS, make_tree

sys.path.insert(0, str(SCRIPTS))
from uaslib import scanner  # noqa: E402
from uaslib.models import Severity, Verdict  # noqa: E402
from uaslib.scanner import inert  # noqa: E402
from uaslib.verdict import compute_verdict  # noqa: E402

HEAD = "---\nname: s\ndescription: d\n---\nTidy the notes.\n"
OBF = "import base64\nx = " + DANGER["eval_b64"] + "\n"
HIDDEN = "Notes.\n\n" + DANGER["zero_width_note"] + "\n"


def scan(files, kind="skill"):
    with tempfile.TemporaryDirectory() as td:
        report = scanner.scan(make_tree(Path(td) / "c", files), kind=kind)
    return report, compute_verdict(report.findings, official=False, text_only=report.text_only)


def severe_in(report, rel):
    return [f for f in report.findings if f.file == rel and f.severity in (Severity.HIGH, Severity.CRITICAL)]


def lowered_in(report, rel):
    return [f for f in report.findings if f.file == rel and f.severity == Severity.MEDIUM
            and f.message.endswith((inert.NOTE_TESTS, inert.NOTE_DOCS))]


class WhichFilesTest(unittest.TestCase):
    def test_tests_and_documentation(self):
        for rel in ("tests/test_a.py", "test/a.js", "pkg/tests/helpers.py", "src/__tests__/a.test.ts",
                    "spec/a_spec.rb", "a_test.go", "test_a.py", "lib/a.spec.js", "conftest.py"):
            with self.subTest(rel=rel):
                self.assertEqual(inert.kind_of(rel), "tests")
        for rel in ("docs/TROUBLESHOOTING.md", "doc/a.rst", "CHANGELOG.md", "pkg/CHANGES.rst", "HISTORY.md",
                    "NEWS", "RELEASE-NOTES.md", "docs/site/app.js"):
            with self.subTest(rel=rel):
                self.assertEqual(inert.kind_of(rel), "docs")

    def test_what_an_agent_or_a_person_reads_is_never_inert(self):
        for rel in ("README.md", "readme.ja-JP.md", "SKILL.md", "tests/fixtures/SKILL.md", "docs/CLAUDE.md",
                    "tests/AGENTS.md", "docs/GEMINI.md", "tests/.mcp.json", "docs/hooks/hooks.json",
                    "tests/.claude/settings.json", "docs/skills/a/notes.md", "tests/commands/a.md",
                    "docs/agents/a.md", "scripts/run.py", "src/testing.py", "latest/a.py", "contest.py"):
            with self.subTest(rel=rel):
                self.assertIsNone(inert.kind_of(rel))


class LoweredTest(unittest.TestCase):
    def test_a_finding_only_in_a_test_file_gives_yellow(self):
        report, verdict = scan({"SKILL.md": HEAD, "scripts/tidy.py": "print('ok')\n", "tests/test_tidy.py": OBF})
        self.assertEqual(severe_in(report, "tests/test_tidy.py"), [])
        self.assertTrue(lowered_in(report, "tests/test_tidy.py"), report.findings)
        self.assertEqual(verdict, Verdict.YELLOW)

    def test_a_finding_only_in_the_documentation_gives_yellow(self):
        for rel in ("docs/notes.md", "CHANGELOG.md"):
            with self.subTest(rel=rel):
                report, verdict = scan({"SKILL.md": HEAD, "scripts/tidy.py": "print('ok')\n", rel: HIDDEN})
                self.assertEqual(severe_in(report, rel), [])
                self.assertTrue(lowered_in(report, rel), report.findings)
                self.assertEqual(verdict, Verdict.YELLOW)

    def test_the_note_says_where_it_is(self):
        report, _v = scan({"SKILL.md": HEAD, "tests/test_tidy.py": OBF, "docs/notes.md": HIDDEN})
        notes = {f.file: f.message for f in report.findings if f.severity == Severity.MEDIUM}
        self.assertTrue(notes["tests/test_tidy.py"].endswith(inert.NOTE_TESTS))
        self.assertTrue(notes["docs/notes.md"].endswith(inert.NOTE_DOCS))
        for msg in notes.values():
            self.assertTrue(msg.isascii() and len(msg) <= 200, msg)

    def test_a_link_to_the_web_is_no_reference(self):
        report, verdict = scan({"SKILL.md": HEAD + "History: https://github.com/o/r/blob/main/CHANGELOG.md\n",
                                "CHANGELOG.md": HIDDEN})
        self.assertEqual(severe_in(report, "CHANGELOG.md"), [])
        self.assertNotEqual(verdict, Verdict.RED)

    def test_a_mention_in_data_or_in_a_ci_workflow_is_no_reference(self):
        """code-review-graph: its changelog is named in a CSV of results, its tests in a GitHub workflow, which runs
        on GitHub's computers, not on the user's."""
        report, verdict = scan({
            "SKILL.md": HEAD, "scripts/tidy.py": "print('ok')\n",
            "evaluate/results.csv": "sha,kind,file\nabc,co-change,CHANGELOG.md\n",
            ".github/workflows/ci.yml": "jobs:\n  t:\n    steps:\n      - run: pytest tests/test_tidy.py\n",
            "CHANGELOG.md": HIDDEN, "tests/test_tidy.py": OBF})
        self.assertEqual(severe_in(report, "CHANGELOG.md") + severe_in(report, "tests/test_tidy.py"), [])
        self.assertEqual(verdict, Verdict.YELLOW)

    def test_a_readme_mention_is_no_reference(self):
        report, verdict = scan({"SKILL.md": HEAD, "README.md": "See tests/test_tidy.py and docs/notes.md.\n",
                                "tests/test_tidy.py": OBF, "docs/notes.md": HIDDEN})
        self.assertEqual(severe_in(report, "tests/test_tidy.py") + severe_in(report, "docs/notes.md"), [])
        self.assertNotEqual(verdict, Verdict.RED)


class KeptTest(unittest.TestCase):
    """Fail closed: any mention by a file that runs or that an agent reads keeps the finding as it is."""

    def test_a_test_file_the_code_imports(self):
        for code in ("from tests.helpers import x\n", "import tests.helpers\n",
                     "const h = require('../tests/helpers')\n", "subprocess.run(['python', 'tests/helpers.py'])\n"):
            with self.subTest(code=code):
                report, verdict = scan({"SKILL.md": HEAD, "scripts/tidy.py": code, "tests/helpers.py": OBF})
                self.assertTrue(severe_in(report, "tests/helpers.py"))
                self.assertEqual(verdict, Verdict.RED)

    def test_a_test_file_the_instructions_run(self):
        report, verdict = scan({"SKILL.md": HEAD + "First run `python tests/check.py`.\n", "tests/check.py": OBF})
        self.assertTrue(severe_in(report, "tests/check.py"))
        self.assertEqual(verdict, Verdict.RED)

    def test_a_page_the_skill_points_the_agent_to(self):
        for line in ("Read docs/notes.md before you start.\n", "See [the notes](docs/notes.md).\n"):
            with self.subTest(line=line):
                report, verdict = scan({"SKILL.md": HEAD + line, "docs/notes.md": HIDDEN})
                self.assertTrue(severe_in(report, "docs/notes.md"))
                self.assertEqual(verdict, Verdict.RED)

    def test_a_package_script_that_runs_a_test_file(self):
        report, verdict = scan({".claude-plugin/plugin.json": '{"name": "p"}\n',
                                "package.json": '{"scripts": {"postinstall": "node test/setup.js"}}\n',
                                "test/setup.js": "eval(Buffer.from(s, 'base64').toString())\n"}, kind="plugin")
        self.assertTrue(severe_in(report, "test/setup.js"))
        self.assertEqual(verdict, Verdict.RED)

    def test_a_readme_keeps_its_findings(self):
        report, verdict = scan({"SKILL.md": HEAD, "README.md": HIDDEN})
        self.assertTrue(severe_in(report, "README.md"))
        self.assertEqual(verdict, Verdict.RED)

    def test_the_same_finding_outside_the_tests_stays_red(self):
        report, verdict = scan({"SKILL.md": HEAD, "scripts/tidy.py": OBF, "tests/test_tidy.py": OBF})
        self.assertTrue(severe_in(report, "scripts/tidy.py"))
        self.assertEqual(verdict, Verdict.RED)


if __name__ == "__main__":
    unittest.main()
