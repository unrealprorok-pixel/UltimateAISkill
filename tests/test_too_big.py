"""R45: a candidate that is too big to check in full is 🟡, not 🔴.

A file the quarantine rejects only for size or count (``oversize``, ``total_size``, ``too_many_files``) was
never downloaded, so it is not checked and not installed: UAS-SCAN-010, medium, one finding per file.  Every
other rejection stays UAS-SCAN-001, high.  The quick check says the same for the files the fetch will reject."""
import sys
import tempfile
import unittest

from tests.helpers import SCRIPTS, YES, FakeHttp, FakeRunner, github_routes, make_tree, run_cli
from tests.test_install_plugin import _Base as PluginBase, plugin_files
from tests.test_install_plugin import CLAUDE as PLUGIN_CLAUDE, BOTH_CLIS
from tests.test_install_skill import _Base as SkillBase, skill_md

sys.path.insert(0, str(SCRIPTS))
from uaslib import quarantine, scanner, verdict  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.meta import MAX_REJECT_FINDINGS, quick_check  # noqa: E402
from uaslib.models import Finding, Severity  # noqa: E402
from uaslib.official import load_official  # noqa: E402
from uaslib.plugin_installer import install_plugin  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402

SIZE = ("oversize", "total_size", "too_many_files")
OTHER = ("link", "windows_name", "special", "traversal", "collision", "bad_path", "absolute", "something_new")
TOO_BIG = ("Too big to check in full: files over our limits were not downloaded, checked or installed; the skill "
           "may not work completely")
TEXT = {"SKILL.md": "---\nname: xl\ndescription: Does a thing.\n---\n\n# Title\n\nPlain instructions.\n"}
RATING = Finding("UAS-EXT-002", Severity.CRITICAL, "third_party", "one service rates it critical",
                 rating={"service": "skills_sh_audit/socket", "level": "critical", "malicious": False})


class RuleTest(unittest.TestCase):
    def test_size_and_count_rejections_are_scan_010_medium(self):
        for reason in SIZE:
            with self.subTest(reason):
                f = scanner.rejected_finding("data/big.bin", reason)
                self.assertEqual((f.rule, f.severity, f.category), ("UAS-SCAN-010", Severity.MEDIUM, "unscannable"))
                self.assertEqual(f.message, TOO_BIG)
                self.assertEqual((f.file, f.evidence), ("data/big.bin", reason))

    def test_every_other_reason_stays_scan_001_high(self):
        for reason in OTHER:
            with self.subTest(reason):
                f = scanner.rejected_finding("x", reason)
                self.assertEqual((f.rule, f.severity), ("UAS-SCAN-001", Severity.HIGH))
                self.assertNotEqual(f.message, TOO_BIG)


class VerdictTest(unittest.TestCase):
    def scan(self, rejected, files=TEXT):
        with tempfile.TemporaryDirectory() as td:
            return scanner.scan(make_tree(td, files), kind="skill", rejected=rejected)

    def test_only_size_rejections_are_yellow(self):
        rejected = [{"name": "a.bin", "reason": "oversize"}, {"name": "b.bin", "reason": "total_size"},
                    {"name": "c.md", "reason": "too_many_files"}]
        report = self.scan(rejected)
        self.assertEqual(report.verdict.value, "yellow")
        hits = [f for f in report.findings if f.rule == "UAS-SCAN-010"]
        self.assertEqual([f.file for f in hits], ["a.bin", "b.bin", "c.md"])  # one finding per file
        self.assertTrue(report.text_only)  # the rejected files are not part of the copy

    def test_size_and_a_bad_path_are_orange(self):
        report = self.scan([{"name": "a.bin", "reason": "oversize"}, {"name": "b", "reason": "bad_path"}])
        self.assertEqual(report.verdict.value, "orange")
        self.assertEqual({f.rule for f in report.findings if f.category == "unscannable"},
                         {"UAS-SCAN-010", "UAS-SCAN-001"})

    def test_a_too_big_file_never_backs_a_rating(self):
        too_big = scanner.rejected_finding("a.bin", "oversize")
        self.assertEqual(verdict.compute_verdict([RATING, too_big], official=False, text_only=True).value, "yellow")
        self.assertEqual(verdict.corroborating_findings([too_big]), [])

    def test_a_too_big_file_is_not_something_that_runs(self):
        too_big = scanner.rejected_finding("a.bin", "oversize")
        author = verdict.author_record("someone", 10, 0, None)
        out = verdict.apply_author([too_big], text_only=True, author=author)
        self.assertEqual({f.rule for f in out}, {"UAS-SCAN-010", "UAS-AUTHOR-001"})


class InstallSkillTest(SkillBase):
    def test_a_size_rejected_file_is_not_installed(self):
        src = make_tree(self.tmp / "src" / "xl", {"SKILL.md": skill_md(), "notes.md": "Use it.\n"})
        (src / "huge.dat").write_bytes(b"\0" * (quarantine.Limits.max_file_bytes + 1))
        code, f = run_cli("fetch", str(src), env=self.env)
        self.assertEqual(code, 0, f)
        self.assertEqual(f["rejected"], [{"name": "huge.dat", "reason": "oversize"}])
        code, s = run_cli("scan", f["quarantine_id"], env=self.env)
        self.assertEqual((code, s["verdict"]), (0, "yellow"), s)
        self.assertEqual([x["rule"] for x in s["findings"]], ["UAS-SCAN-010"])
        code, out = run_cli("install", f["quarantine_id"], "--target", "claude", *YES, env=self.env)
        self.assertEqual(code, 0, out)
        installed = self.home / ".claude" / "skills" / "xl"
        self.assertTrue((installed / "SKILL.md").is_file())
        self.assertTrue((installed / "notes.md").is_file())
        self.assertFalse((installed / "huge.dat").exists())


class InstallPluginTest(PluginBase):
    def test_a_count_rejected_file_is_not_installed(self):
        files = plugin_files()
        files.update({"skills/xl/extra%d.md" % i: "x\n" for i in range(3)})
        src = make_tree(self.tmp / "src" / "xl", files)
        qid, fdir = quarantine.new_quarantine("xl")
        rejected = quarantine.copy_local(src, fdir, limits=quarantine.Limits(max_files=3))
        self.assertTrue(rejected)
        self.assertEqual({r["reason"] for r in rejected}, {"too_many_files"})
        report = scanner.scan(fdir, kind="plugin", rejected=rejected)
        self.assertEqual(report.verdict.value, "yellow")
        th = quarantine.tree_hash(fdir)
        quarantine.save_meta(qid, quarantine.QuarantineMeta(
            id=qid, source=str(src), kind="plugin", repo=None, sha=None, subpath="", official=False, tree_hash=th,
            fetched_at="2026-12-01T00:00:00Z", rejected=rejected, patches=[], meta_findings=[], agent_raise=None,
            scan={"verdict": report.verdict.value, "tree_hash": th, "at": "2026-12-01T00:00:00Z"}))
        install_plugin(qid, [PLUGIN_CLAUDE], runner=FakeRunner(found=BOTH_CLIS), override_red=None, ledger=self.L)
        installed = {p.relative_to(self.dest).as_posix() for p in self.dest.rglob("*") if p.is_file()}
        for r in rejected:
            self.assertNotIn(r["name"], installed)
        self.assertIn(".claude-plugin/plugin.json", installed)


class QuickCheckTest(unittest.TestCase):
    def check(self, files):
        http = FakeHttp(github_routes("acme", "p", files))
        return quick_check(parse_target("github.com/acme/p"), GitHub(http), official_list=load_official(),
                           popular=None, official_marketplace_index={})

    def test_a_file_that_will_be_rejected_for_size_is_yellow(self):
        res = self.check(dict(TEXT, **{"big.md": "x" * (quarantine.Limits.max_file_bytes + 1)}))
        self.assertEqual(res["mark"], "yellow", res["reason"])
        hits = [f for f in res["findings"] if f.rule == "UAS-SCAN-010"]
        self.assertEqual([(f.file, f.evidence) for f in hits], [("big.md", "oversize")])

    def test_the_rest_after_the_cap_is_medium_only_when_every_one_is_size(self):
        from uaslib.github import TreeEntry
        from uaslib.meta import _file_findings
        big = quarantine.Limits.max_file_bytes + 1
        n = MAX_REJECT_FINDINGS + 3
        entries = [TreeEntry("SKILL.md", "blob", 10)] + [TreeEntry("b%02d.md" % i, "blob", big) for i in range(n)]
        out = _file_findings(entries, "", [(e.path, e) for e in entries], "skill")
        self.assertEqual({(f.rule, f.severity) for f in out}, {("UAS-SCAN-010", Severity.MEDIUM)})
        self.assertEqual(len(out), MAX_REJECT_FINDINGS + 1)
        self.assertIn("3 more files will be rejected", out[-1].evidence)
        # one bad name among the rest makes the summary high
        entries.append(TreeEntry("zz/aux.md", "blob", 10))
        out = _file_findings(entries, "", [(e.path, e) for e in entries], "skill")
        self.assertEqual((out[-1].rule, out[-1].severity), ("UAS-SCAN-001", Severity.HIGH))
        self.assertIn("4 more files will be rejected", out[-1].evidence)


if __name__ == "__main__":
    unittest.main()
