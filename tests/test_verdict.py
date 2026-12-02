import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import BENIGN_SKILL, SCRIPTS, make_tree

sys.path.insert(0, str(SCRIPTS))
from uaslib import scanner  # noqa: E402
from uaslib.models import Finding, Severity, Verdict  # noqa: E402
from uaslib.verdict import apply_raise, compute_verdict  # noqa: E402


def F(sev):
    return Finding("R", Severity(sev), "c", "m")


class VerdictTableTest(unittest.TestCase):
    def test_table(self):
        cases = [([], True, False, Verdict.OFFICIAL),
                 ([F("critical")], False, True, Verdict.RED),
                 ([F("high")], False, True, Verdict.RED),
                 ([F("medium")], False, True, Verdict.YELLOW),
                 ([], False, False, Verdict.YELLOW),
                 ([F("low")], False, True, Verdict.GREEN),
                 ([], False, True, Verdict.GREEN),
                 ([F("low")], False, False, Verdict.YELLOW),
                 ([F("high"), F("medium")], False, False, Verdict.RED)]
        for findings, official, text_only, expected in cases:
            with self.subTest(findings=[f.severity.value for f in findings], official=official,
                              text_only=text_only):
                self.assertEqual(compute_verdict(findings, official=official, text_only=text_only),
                                 expected)

    def test_unknown_severity_fails_closed(self):
        for bad in ("bogus", None, 7):
            with self.subTest(bad=bad):
                self.assertEqual(compute_verdict([Finding("R", bad, "c", "m")], official=False,
                                                 text_only=True), Verdict.RED)
        self.assertEqual(compute_verdict([Finding("R", "high", "c", "m")], official=False,
                                         text_only=True), Verdict.RED)

    def test_official_ignores_findings(self):
        self.assertEqual(compute_verdict([F("critical")], official=True, text_only=False),
                         Verdict.OFFICIAL)

    def test_agent_raise_only_raises(self):
        self.assertEqual(compute_verdict([], official=False, text_only=True, agent_raise=Verdict.YELLOW),
                         Verdict.YELLOW)
        self.assertEqual(compute_verdict([], official=False, text_only=True, agent_raise=Verdict.RED),
                         Verdict.RED)
        self.assertEqual(compute_verdict([F("high")], official=False, text_only=True,
                                         agent_raise=Verdict.YELLOW), Verdict.RED)
        self.assertEqual(compute_verdict([F("medium")], official=False, text_only=True,
                                         agent_raise=Verdict.GREEN), Verdict.YELLOW)

    def test_official_can_be_raised_not_lowered(self):
        self.assertEqual(compute_verdict([], official=True, text_only=True, agent_raise=Verdict.RED),
                         Verdict.RED)
        self.assertEqual(compute_verdict([], official=True, text_only=True, agent_raise=Verdict.GREEN),
                         Verdict.OFFICIAL)

    def test_raise_only_up(self):
        self.assertEqual(apply_raise(Verdict.YELLOW, Verdict.RED), Verdict.RED)
        self.assertEqual(apply_raise(Verdict.YELLOW, Verdict.YELLOW), Verdict.YELLOW)
        self.assertEqual(apply_raise(Verdict.OFFICIAL, Verdict.RED), Verdict.RED)
        for cur, req in [(Verdict.RED, Verdict.YELLOW), (Verdict.YELLOW, Verdict.GREEN),
                         (Verdict.RED, Verdict.OFFICIAL), (Verdict.OFFICIAL, Verdict.GREEN)]:
            with self.subTest(cur=cur, req=req):
                with self.assertRaises(ValueError) as cm:
                    apply_raise(cur, req)
                self.assertEqual(str(cm.exception), "cannot_lower")


class ScanVerdictWiringTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)

    def test_text_only_skill_green(self):
        text = "\n".join(line for line in BENIGN_SKILL["SKILL.md"].split("\n") if "pip install" not in line)
        root = make_tree(self.tmp / "a", {"SKILL.md": text})
        report = scanner.scan(root, kind="skill")
        self.assertTrue(report.text_only)
        self.assertEqual(report.verdict, Verdict.GREEN)

    def test_a_skill_that_tells_the_agent_to_install_a_package_is_yellow(self):
        # ruling R38: a one-time install of a named package is medium and never text only
        root = make_tree(self.tmp / "a2", {"SKILL.md": BENIGN_SKILL["SKILL.md"]})
        report = scanner.scan(root, kind="skill")
        self.assertFalse(report.text_only)
        self.assertEqual(report.verdict, Verdict.YELLOW)
        self.assertEqual([f.rule for f in report.findings], ["UAS-PKG-016"])

    def test_code_without_findings_is_yellow(self):
        root = make_tree(self.tmp / "b", dict(BENIGN_SKILL))
        report = scanner.scan(root, kind="skill")
        self.assertFalse(report.text_only)
        self.assertNotEqual(report.verdict, Verdict.GREEN)

    def test_scan_fails_closed_on_any_exception(self):
        root = make_tree(self.tmp / "c", {"SKILL.md": BENIGN_SKILL["SKILL.md"]})
        for exc in (RuntimeError("boom"), MemoryError()):
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(scanner, "classify", side_effect=exc):
                    report = scanner.scan(root, kind="skill")
                self.assertEqual(report.verdict, Verdict.RED)
                self.assertFalse(report.text_only)
                self.assertTrue(any(f.rule == "UAS-SCAN-006" and f.severity == Severity.HIGH
                                    for f in report.findings))

    def test_missing_or_non_folder_root_is_red(self):
        (self.tmp / "f.txt").write_text("x", encoding="utf-8")
        for root in (self.tmp / "nope", self.tmp / "f.txt"):
            with self.subTest(root=root.name):
                report = scanner.scan(root, kind="skill")
                self.assertEqual(report.verdict, Verdict.RED)
                self.assertTrue(any(f.rule == "UAS-SCAN-006" for f in report.findings))

    def test_scan_fails_closed_when_manifests_raise(self):
        root = make_tree(self.tmp / "d", {"SKILL.md": BENIGN_SKILL["SKILL.md"]})
        with mock.patch.object(scanner.manifests, "inspect", side_effect=ValueError("x")):
            report = scanner.scan(root, kind="skill")
        self.assertEqual(report.verdict, Verdict.RED)


if __name__ == "__main__":
    unittest.main()
