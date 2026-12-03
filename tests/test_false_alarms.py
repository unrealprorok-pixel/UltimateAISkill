"""False alarms on ordinary content (issues #8, #10, #11, #12): each narrowing keeps the dangerous forms at the same
rule and severity, and an ambiguous shape goes down to a medium finding, never to silence."""
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS, make_tree

sys.path.insert(0, str(SCRIPTS))
from uaslib.scanner import _analyze, instruction_findings, scan  # noqa: E402

HEAD = "---\nname: helper\ndescription: Helps with a task.\n---\n\n"
SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def rules(findings):
    return {(f.rule, f.severity.value) for f in findings}


def worst(findings):
    return max((SEV[f.severity.value] for f in findings), default=-1)


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.n = 0

    def scan_files(self, files):
        self.n += 1
        return scan(make_tree(self.tmp / str(self.n), files), kind="skill")

    def text(self, rel, text, scope):
        """Every check scan() runs on one text (rules, hidden characters, addresses, instructions)."""
        return instruction_findings(rel, text) if scope == "instructions" else _analyze(rel, text, scope, len(text))


class PowerShellPathIsNoControlCharacter(Base):
    """Issue #8 (not reproduced): a PowerShell path such as `.\\a.ps1` is two ordinary characters, a backslash and a
    letter; nothing decodes it.  The report came from a sample written in a Python string without the r prefix, where
    the backslash and "a" are the bell character itself.  These tests pin the behaviour."""
    BS = "\\"

    def test_powershell_paths_in_instructions_give_no_hidden_character(self):
        p = "." + self.BS + "a.ps1"
        for body in ("Run `%s` to start." % p, "Run %s in prose, or `& %s -Verbose`." % (p, p),
                     "```powershell\nPS C:" + self.BS + "> %s\npowershell -File %s\n```" % (p, p),
                     "    %s\n" % p, "See C:" + self.BS + "tools" + self.BS + "bin" + self.BS + "a.exe and scripts"
                     + self.BS + "a.ps1, or $'%s'." % p):
            with self.subTest(body=body):
                got = self.text("SKILL.md", HEAD + body + "\n", "instructions")
                self.assertNotIn("UAS-HIDDEN-005", {f.rule for f in got})
        r = self.scan_files({"SKILL.md": HEAD + "Run `%s` to set up.\n" % p,
                             "scripts/run.ps1": p + "\n& \"$PSScriptRoot" + self.BS + "a.ps1\"\n"})
        self.assertNotIn("UAS-HIDDEN-005", {f.rule for f in r.findings})

    def test_a_real_bell_character_still_fires(self):
        got = self.text("SKILL.md", HEAD + "Run ." + chr(7) + ".ps1 to start.\n", "instructions")
        self.assertIn(("UAS-HIDDEN-005", "high"), rules(got))


if __name__ == "__main__":
    unittest.main()
