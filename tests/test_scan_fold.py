"""A short scan answer for a big candidate (self-test of 0.9.0).

code-review-graph gave 281 findings, 100 of them lowered in its tests and documentation, and 160 paths read outside the
project: an answer of 111 KB, and Codex ran the scan three times to read it all. Over 40 findings, ``findings`` keeps
the first ones of each rule and ``findings_folded`` counts the rest; ``uas.py scan <qid> --full`` lists every one. The
verdict is computed from every finding before the answer is folded."""
import sys
import unittest

from tests.helpers import DANGER, SCRIPTS, run_cli
from tests.test_cli_scan import HEAD, _Base

sys.path.insert(0, str(SCRIPTS))
from uaslib import fold  # noqa: E402
from uaslib.models import Capabilities, Finding, Severity  # noqa: E402


def finding(rule="UAS-NET-001", sev=Severity.MEDIUM, msg="Connects to an external domain", file="a.py", line=1):
    return Finding(rule, sev, "network", msg, file=file, line=line)


class FoldTest(unittest.TestCase):
    def test_a_few_findings_stay_as_they_are(self):
        found = [finding(file="f%d.py" % i) for i in range(fold.FOLD_OVER)]
        self.assertEqual(fold.findings(found), {"findings": found})

    def test_many_of_one_rule_keep_two_and_count_the_rest_by_file(self):
        found = [finding(file="docs/f%d.md" % (i % 7), line=i) for i in range(60)]
        out = fold.findings(found)
        self.assertEqual(out["findings"], found[:2])
        self.assertEqual(out["findings_total"], 60)
        [folded] = out["findings_folded"]
        self.assertEqual((folded["rule"], folded["severity"], folded["category"], folded["message"], folded["more"]),
                         ("UAS-NET-001", "medium", "network", "Connects to an external domain", 58))
        self.assertEqual(len(folded["files"]), fold.MAX_FILES)
        self.assertEqual(set(folded["files"]), {"docs/f%d.md" % i for i in (2, 3, 4, 5, 6)})  # most first, then first seen
        self.assertEqual(sum(folded["files"].values()), 58 - 8 - 8)
        self.assertEqual(folded["other_files"], 2)
        self.assertEqual(out["folded_note"], fold.FOLDED_NOTE)
        self.assertTrue(fold.FOLDED_NOTE.isascii())
        self.assertIn("--full", fold.FOLDED_NOTE)

    def test_high_and_critical_keep_five_and_the_order_stays(self):
        crit = [finding("UAS-EXEC-001", Severity.CRITICAL, "Runs a downloaded script", "x%d.sh" % i) for i in range(8)]
        med = [finding(file="m%d.py" % i) for i in range(40)]
        found = med[:20] + crit + med[20:]
        out = fold.findings(found)
        self.assertEqual(out["findings"], med[:2] + crit[:5])  # in the order they came
        by_rule = {f["rule"]: f["more"] for f in out["findings_folded"]}
        self.assertEqual(by_rule, {"UAS-NET-001": 38, "UAS-EXEC-001": 3})

    def test_another_message_or_severity_is_another_group(self):
        # a finding lowered in tests or documentation carries a note in its message: it is counted apart
        found = ([finding(msg="Connects to an external domain") for _ in range(25)]
                 + [finding(msg="Connects to an external domain (only in tests)") for _ in range(25)])
        out = fold.findings(found)
        self.assertEqual(len(out["findings"]), 4)
        self.assertEqual(sorted(f["more"] for f in out["findings_folded"]), [23, 23])

    def test_a_finding_with_no_file_is_counted_but_not_named(self):
        found = [finding(file=None) for _ in range(45)]
        [folded] = fold.findings(found)["findings_folded"]
        self.assertEqual((folded["more"], folded["files"]), (43, {}))

    def test_paths_read_outside_the_project_are_cut_to_twenty(self):
        caps = Capabilities(network=["a.org"], reads_outside_project=["/p%03d" % i for i in range(160)])
        out = fold.capabilities(caps)
        self.assertEqual(out["reads_outside_project"], ["/p%03d" % i for i in range(fold.MAX_PATHS)])
        self.assertEqual(out["reads_outside_project_more"], 160 - fold.MAX_PATHS)
        self.assertEqual(out["network"], ["a.org"])
        few = fold.capabilities(Capabilities(reads_outside_project=["/etc/hosts"]))
        self.assertEqual(few["reads_outside_project"], ["/etc/hosts"])
        self.assertNotIn("reads_outside_project_more", few)


class ScanFoldCliTest(_Base):
    def test_a_big_candidate_gets_a_short_answer_and_full_gives_all(self):
        files = {"SKILL.md": HEAD + "hello\n"}
        for i in range(45):  # documentation that nothing runs: each a lowered, medium finding
            files["docs/step%02d.md" % i] = "# Step\n\n    %s\n" % DANGER["curl_bash"]
        qid = self.fetch(files)["quarantine_id"]
        code, short = run_cli("scan", qid, env=self.env)
        self.assertEqual(code, 0, short)
        code, full = run_cli("scan", qid, "--full", env=self.env)
        self.assertEqual(code, 0, full)
        self.assertEqual(short["verdict"], full["verdict"])
        self.assertEqual(short.get("explanation"), full.get("explanation"))
        self.assertGreater(len(full["findings"]), fold.FOLD_OVER)
        self.assertEqual(short["findings_total"], len(full["findings"]))
        self.assertLess(len(short["findings"]), len(full["findings"]))
        self.assertEqual(len(short["findings"]) + sum(f["more"] for f in short["findings_folded"]),
                         len(full["findings"]))
        for key in ("findings_total", "findings_folded", "folded_note"):
            self.assertNotIn(key, full)

    def test_a_small_candidate_has_no_folding_fields(self):
        qid = self.fetch({"SKILL.md": HEAD + "hello\n"})["quarantine_id"]
        _code, s = run_cli("scan", qid, env=self.env)
        for key in ("findings_total", "findings_folded", "folded_note"):
            self.assertNotIn(key, s)


if __name__ == "__main__":
    unittest.main()
