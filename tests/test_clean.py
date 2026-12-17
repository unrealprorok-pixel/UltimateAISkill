"""Final review I3: ``uas.py clean`` frees the quarantine and the request cache, and nothing else."""
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import ROOT, SCRIPTS, SKILL_MD, make_dir_link, make_tree, readmes, remove_dir_link, run_cli

sys.path.insert(0, str(SCRIPTS))
from uaslib import jsonout  # noqa: E402


def snapshot(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


class _CleanHome(unittest.TestCase):
    """A UltimateAISkill home with a journal, a local marketplace, a cache and two quarantines: old-aaaa1111 (last
    used 30 days ago, 🔴) and new-bbbb2222 (just now)."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.home = self.tmp / "home"
        make_tree(self.home, {
            "installed.json": '{"version": 1, "entries": []}\n',
            "marketplace/plugins/kept-plugin/.claude-plugin/plugin.json": '{"name": "kept-plugin"}\n',
            "marketplace/.claude-plugin/marketplace.json": '{"name": "local", "plugins": []}\n',
            "cache/" + "a" * 64 + ".bin": b"x" * 1000,
            "cache/" + "a" * 64 + ".json": '{"url": "u", "fetched_at": 1}',
            "cache/skills_sh_descriptions.json": "{}",
            "cache/skillsmp_budget.json": '{"day": "2026-12-02", "used": 3}',
        })
        self.q("old-aaaa1111", b"o" * 300, verdict="red")
        self.q("new-bbbb2222", b"n" * 500, verdict="green")
        old = time.time() - 30 * 86400
        for p in [self.qdir("old-aaaa1111"), self.qdir("old-aaaa1111") / "meta.json", self.qdir("old-aaaa1111") / "files"]:
            os.utime(p, (old, old))
        os.utime(self.home / "cache" / ("a" * 64 + ".bin"), (old, old))

    def qdir(self, qid):
        return self.home / "quarantine" / qid

    def q(self, qid, body, verdict):
        make_tree(self.qdir(qid), {
            "files/SKILL.md": body,
            "meta.json": json.dumps({"id": qid, "source": "https://github.com/acme/" + qid,
                                     "scan": {"verdict": verdict, "tree_hash": "h", "at": "t"}})})

    def run_clean(self, *args):
        return run_cli("clean", *args, env={"UAS_HOME": str(self.home)})

    def assert_untouched(self, before, *prefixes):
        after = snapshot(self.home)
        for rel, data in before.items():
            if rel.startswith(prefixes):
                self.assertEqual(after.get(rel), data, rel)


class CleanTest(_CleanHome):
    def test_nothing_selected_is_a_usage_error(self):
        before = snapshot(self.home)
        code, out = self.run_clean()
        self.assertEqual((code, out["ok"], out["error"]["code"]), (1, False, "usage"))
        self.assertEqual(snapshot(self.home), before)

    def test_dry_run_lists_and_removes_nothing(self):
        before = snapshot(self.home)
        code, out = self.run_clean("--quarantine", "--cache", "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertTrue(out["dry_run"])
        self.assertEqual({i["id"] for i in out["removed"] if i["kind"] == "quarantine"}, {"old-aaaa1111", "new-bbbb2222"})
        self.assertEqual(out["bytes_freed"], sum(i["bytes"] for i in out["removed"]))
        self.assertGreater(out["bytes_freed"], 1800)
        self.assertEqual(snapshot(self.home), before)

    def test_a_dry_run_says_to_ask_in_the_chat_first(self):
        # self-test of 0.9.0 in Codex: "free the space" was asked only in the app's window that approves the command
        from uaslib import explain
        code, out = self.run_clean("--quarantine", "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["before_cleaning"], explain.BEFORE_CLEANING)
        for words in ("ask the user", "--dry-run", explain.WHOSE_YES, explain.NO_ANSWER):
            self.assertIn(words, out["before_cleaning"])
        code, out = self.run_clean("--quarantine")  # the clean-up itself: the question was asked already
        self.assertEqual(code, 0, out)
        self.assertNotIn("before_cleaning", out)

    def test_all_quarantines_and_nothing_else(self):
        before = snapshot(self.home)
        code, out = self.run_clean("--quarantine")
        self.assertEqual(code, 0, out)
        self.assertFalse(out["dry_run"])
        self.assertEqual(out["errors"], [])
        self.assertEqual(os.listdir(self.home / "quarantine"), [])
        self.assert_untouched(before, "installed.json", "marketplace/", "cache/")
        by_id = {i["id"]: i for i in out["removed"]}
        self.assertEqual(by_id["old-aaaa1111"]["verdict"], "red")
        self.assertEqual(by_id["old-aaaa1111"]["source"], "https://github.com/acme/old-aaaa1111")
        self.assertGreaterEqual(by_id["new-bbbb2222"]["bytes"], 500)

    def test_the_answer_names_the_language_of_the_reply(self):
        # self-tests of 0.3.0 and 0.3.3 in Claude Code: "да" to the clean-up, and the last reply came in English
        for args in (("--quarantine", "--dry-run"), ("--quarantine",), ("--cache",)):
            with self.subTest(args):
                code, out = self.run_clean(*args)
                self.assertEqual((code, list(out)[-1]), (0, "reply_in"), out)  # read last
                self.assertEqual(out["reply_in"], jsonout.REPLY_IN)
        for words in ("language", "user's own messages", "one word"):
            self.assertIn(words, jsonout.REPLY_IN)
        self.assertTrue(jsonout.REPLY_IN.isascii())  # Windows PowerShell garbles what is not

    def test_one_quarantine(self):
        code, out = self.run_clean("--quarantine", "old-aaaa1111")
        self.assertEqual(code, 0, out)
        self.assertEqual([i["id"] for i in out["removed"]], ["old-aaaa1111"])
        self.assertFalse(self.qdir("old-aaaa1111").exists())
        self.assertTrue((self.qdir("new-bbbb2222") / "files" / "SKILL.md").exists())

    def test_bad_and_missing_ids(self):
        for qid, want in (("../marketplace", "bad_id"), ("UPPER", "bad_id"), ("gone-00000000", "not_found")):
            with self.subTest(qid=qid):
                before = snapshot(self.home)
                code, out = self.run_clean("--quarantine", qid)
                self.assertEqual((code, out["error"]["code"]), (1, want))
                self.assertEqual(snapshot(self.home), before)

    def test_older_than_keeps_recent_ones(self):
        code, out = self.run_clean("--older-than", "7")
        self.assertEqual(code, 0, out)
        self.assertEqual([i["id"] for i in out["removed"]], ["old-aaaa1111"])
        self.assertEqual([i["id"] for i in out["kept"]], ["new-bbbb2222"])
        self.assertTrue(self.qdir("new-bbbb2222").exists())
        self.assertFalse(self.qdir("old-aaaa1111").exists())
        code, out = self.run_clean("--older-than", "-1")
        self.assertEqual(out["error"]["code"], "usage")

    def test_older_than_must_be_a_finite_number_of_days(self):
        before = snapshot(self.home)
        # one CLI run per bad value, the other flags taken in turn (each flag at least twice); the library
        # check below covers every value with the same code path, without a process per case
        extras = ((), ("--cache",), ("--quarantine",), ("--dry-run",))
        for k, value in enumerate(("nan", "NaN", "inf", "-inf", "Infinity", "-1", "-0.5", "1e999", "abc")):
            extra = extras[k % len(extras)]
            with self.subTest(value=value, extra=extra):
                code, out = self.run_clean("--older-than=" + value, *extra)
                self.assertNotEqual(code, 0)
                self.assertEqual(out["error"]["code"], "usage")
                self.assertEqual(snapshot(self.home), before)
        code, out = self.run_clean("--older-than", "0", "--dry-run")
        self.assertEqual(code, 0, out)
        import sys
        from unittest import mock
        from tests.helpers import SCRIPTS
        sys.path.insert(0, str(SCRIPTS))
        from uaslib import cleanup
        with mock.patch.dict(os.environ, {"UAS_HOME": str(self.home)}):  # the library refuses it as well
            for value in (float("nan"), float("inf"), float("-inf"), -1, "7"):
                with self.assertRaises(cleanup.CleanError) as ctx:
                    cleanup.clean(quarantines="all", older_than=value, cache=True)
                self.assertEqual(ctx.exception.code, "usage")
        self.assertEqual(snapshot(self.home), before)

    def test_cache_keeps_the_skillsllm_pause(self):
        # SkillsLLM's terms: after a refusal it is not asked for a while, in later runs too; a clean keeps that
        (self.home / "cache" / "skillsllm_stop.json").write_bytes(b'{"until": "2026-12-14T12:15:00+00:00"}')
        code, out = self.run_clean("--cache")
        self.assertEqual(code, 0, out)
        self.assertEqual(sorted(os.listdir(self.home / "cache")), ["skillsllm_stop.json", "skillsmp_budget.json"])

    def test_cache_keeps_the_daily_budget_and_the_rest_of_the_home(self):
        before = snapshot(self.home)
        code, out = self.run_clean("--cache")
        self.assertEqual(code, 0, out)
        self.assertEqual(os.listdir(self.home / "cache"), ["skillsmp_budget.json"])
        self.assertEqual(out["removed"], [{"kind": "cache", "files": 3, "bytes": out["bytes_freed"]}])
        self.assertGreater(out["bytes_freed"], 1000)
        self.assert_untouched(before, "installed.json", "marketplace/", "quarantine/")

    def skills_sh_cache(self, blocked_until):
        """The skills.sh cache with answers and the time until which skill pages must not be read."""
        doc = {"v": 1, "blocked_until": blocked_until,
               "entries": {"acme/xl/xl": {"d": "Reads Excel files." * 20, "dt": time.time(), "i": 30, "it": time.time()}}}
        path = self.home / "cache" / "skills_sh_descriptions.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def stop_mark_in_force(self):
        import sys
        from unittest import mock
        from tests.helpers import SCRIPTS
        sys.path.insert(0, str(SCRIPTS))
        from uaslib.search import providers_skills_sh as ps
        with mock.patch.dict(os.environ, {"UAS_HOME": str(self.home)}):
            return ps.DescriptionCache().pages_blocked()

    def test_cache_keeps_a_skills_sh_stop_mark_that_is_still_in_force(self):
        # review F7: skills.sh refused a page, so no skill page is read for a day; clean --cache keeps that
        path = self.skills_sh_cache(time.time() + 3600)
        size = path.stat().st_size
        self.assertTrue(self.stop_mark_in_force())
        code, out = self.run_clean("--cache", "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertEqual(path.stat().st_size, size)  # a dry run writes nothing
        code, out = self.run_clean("--cache")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["errors"], [])
        self.assertTrue(self.stop_mark_in_force())
        doc = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(doc["entries"], {})  # the cached answers are gone
        self.assertGreater(doc["blocked_until"], time.time())
        self.assertEqual(sorted(os.listdir(self.home / "cache")),
                         ["skills_sh_descriptions.json", "skillsmp_budget.json"])
        self.assertIn({"kind": "cache", "name": "skills_sh_descriptions.json", "reason": (
            "it holds the skills.sh stop mark, kept until it runs out; only its cached answers are removed")}, out["kept"])
        self.assertGreater(out["bytes_freed"], 1000)

    def test_cache_removes_a_stop_mark_that_ran_out(self):
        path = self.skills_sh_cache(time.time() - 60)
        self.assertFalse(self.stop_mark_in_force())
        code, out = self.run_clean("--cache")
        self.assertEqual(code, 0, out)
        self.assertFalse(path.exists())
        self.assertEqual(out["kept"], [])

    def test_cache_with_older_than(self):
        code, out = self.run_clean("--cache", "--older-than", "7")
        self.assertEqual(code, 0, out)
        left = sorted(os.listdir(self.home / "cache"))
        self.assertEqual(left, sorted(["a" * 64 + ".json", "skills_sh_descriptions.json", "skillsmp_budget.json"]))

    def test_a_link_inside_a_quarantine_is_removed_as_a_link(self):
        outside = make_tree(self.tmp / "outside", {"precious.txt": "keep me"})
        link = self.qdir("new-bbbb2222") / "files" / "lnk"
        make_dir_link(link, outside)
        self.addCleanup(lambda: remove_dir_link(link) if os.path.lexists(link) else None)
        code, out = self.run_clean("--quarantine")
        self.assertEqual(code, 0, out)
        self.assertEqual(out["errors"], [])
        self.assertFalse(self.qdir("new-bbbb2222").exists())
        self.assertEqual((outside / "precious.txt").read_text(), "keep me")
        self.assertLess(out["bytes_freed"], 5000)  # the target of the link is not counted

    def test_a_quarantine_folder_that_is_a_link_is_not_entered(self):
        outside = make_tree(self.tmp / "elsewhere", {"sub-12345678/files/a.txt": "keep me"})
        import shutil
        shutil.rmtree(self.home / "quarantine")
        make_dir_link(self.home / "quarantine", outside)
        self.addCleanup(remove_dir_link, self.home / "quarantine")
        code, out = self.run_clean("--quarantine")
        self.assertEqual((code, out["error"]["code"]), (1, "unsafe_folder"))
        self.assertEqual((outside / "sub-12345678" / "files" / "a.txt").read_text(), "keep me")

    def test_an_unreadable_journal_keeps_every_quarantine(self):
        (self.home / "installed.json").write_text("{broken", encoding="utf-8")
        before = snapshot(self.home)
        code, out = self.run_clean("--quarantine")
        self.assertEqual((code, out["error"]["code"]), (1, "ledger_unreadable"))
        self.assertEqual(snapshot(self.home), before)
        code, out = self.run_clean("--cache")  # the cache needs no journal
        self.assertEqual(code, 0, out)

    def test_an_empty_home_is_fine(self):
        code, out = run_cli("clean", "--quarantine", "--cache", env={"UAS_HOME": str(self.tmp / "nothing")})
        self.assertEqual((code, out["removed"], out["bytes_freed"]), (0, [], 0))


class AutoCleanTest(_CleanHome):
    """Owner decision 2026-12-05: every fetch first removes the downloads that were not used for a day."""

    def fetch(self):
        src = make_tree(self.tmp / "src" / "xl", {"SKILL.md": "---\nname: xl\ndescription: Spreadsheet helper.\n"
                                                              "---\n\nConvert spreadsheets.\n"})
        return run_cli("fetch", str(src), env={"UAS_HOME": str(self.home), "UAS_USER_HOME": str(self.tmp / "user")})

    def age(self, qid, hours):
        t = time.time() - hours * 3600
        for p in (self.qdir(qid), self.qdir(qid) / "meta.json", self.qdir(qid) / "files"):
            os.utime(p, (t, t))

    def test_fetch_removes_downloads_unused_for_a_day(self):
        before = snapshot(self.home)
        code, out = self.fetch()
        self.assertEqual(code, 0, out)
        self.assertFalse(self.qdir("old-aaaa1111").exists())
        self.assertTrue((self.qdir("new-bbbb2222") / "files" / "SKILL.md").exists())
        self.assertTrue((self.qdir(out["quarantine_id"]) / "files" / "SKILL.md").exists())
        self.assertEqual(out["cleaned"]["removed"], 1)
        self.assertGreaterEqual(out["cleaned"]["bytes_freed"], 300)
        self.assertNotIn("warnings", out)
        self.assert_untouched(before, "installed.json", "marketplace/", "cache/")

    def test_the_day_boundary(self):
        self.q("recent-cccc3333", b"r", verdict="red")
        self.age("recent-cccc3333", 23)
        self.q("stale-dddd4444", b"s", verdict="red")
        self.age("stale-dddd4444", 25)
        code, out = self.fetch()
        self.assertEqual(code, 0, out)
        self.assertTrue(self.qdir("recent-cccc3333").exists())
        self.assertFalse(self.qdir("stale-dddd4444").exists())

    def test_unreadable_journal_removes_nothing_and_warns(self):
        (self.home / "installed.json").write_text("{", encoding="utf-8")
        code, out = self.fetch()
        self.assertEqual(code, 0, out)
        self.assertTrue(self.qdir("old-aaaa1111").exists())
        self.assertNotIn("cleaned", out)
        self.assertEqual([w["code"] for w in out["warnings"]], ["quarantine_autoclean_failed"])

    def test_nothing_to_clean_adds_no_field(self):
        self.age("old-aaaa1111", 1)
        code, out = self.fetch()
        self.assertEqual(code, 0, out)
        self.assertNotIn("cleaned", out)
        self.assertTrue(self.qdir("old-aaaa1111").exists())

    def test_the_sweep_leaves_what_fetch_did_not_make(self):
        # final review I1: fetch runs without asking, so it removes only quarantine folders that fetch itself made
        qroot = self.home / "quarantine"
        make_tree(qroot, {"notes.txt": "mine\n", "photos/a.txt": "mine\n", "x-0000aaaa/other.txt": "mine\n"})
        t = time.time() - 2 * 86400
        for p in (qroot / "notes.txt", qroot / "photos", qroot / "photos" / "a.txt", qroot / "x-0000aaaa",
                  qroot / "x-0000aaaa" / "other.txt"):
            os.utime(p, (t, t))
        code, out = self.fetch()
        self.assertEqual(code, 0, out)
        self.assertEqual(out["cleaned"]["removed"], 1)  # old-aaaa1111 only
        self.assertFalse(self.qdir("old-aaaa1111").exists())
        for rel in ("notes.txt", "photos/a.txt", "x-0000aaaa/other.txt"):
            self.assertTrue((qroot / rel).exists(), rel)

    def test_a_refused_target_removes_nothing(self):
        code, out = run_cli("fetch", "not a link at all", env={"UAS_HOME": str(self.home)})
        self.assertEqual(code, 1, out)
        self.assertTrue(self.qdir("old-aaaa1111").exists())

    def test_sweep_keeps_a_quarantine_a_journal_entry_points_into(self):
        import sys
        from tests.helpers import SCRIPTS
        sys.path.insert(0, str(SCRIPTS))
        from uaslib import cleanup
        entry = {"name": "xl", "targets": [{"path": str(self.qdir("old-aaaa1111") / "files")}]}
        with mock.patch.dict(os.environ, {"UAS_HOME": str(self.home)}):
            got = cleanup.sweep_stale(ledger_entries=lambda: [entry])
            self.assertEqual((got["removed"], got["errors"]), (0, []))
            self.assertTrue(self.qdir("old-aaaa1111").exists())
            self.assertFalse(cleanup.drop_quarantine("old-aaaa1111", ledger_entries=lambda: [entry]))
            self.assertTrue(self.qdir("old-aaaa1111").exists())
            self.assertTrue(cleanup.drop_quarantine("new-bbbb2222", ledger_entries=lambda: [entry]))
            self.assertFalse(self.qdir("new-bbbb2222").exists())


class CleanDocsTest(unittest.TestCase):
    def test_skill_md_describes_clean_but_does_not_pre_approve_it(self):
        text = SKILL_MD.read_text("utf-8")
        head, body = text.split("\n---\n", 1)
        self.assertNotIn("clean", head)
        self.assertRegex(body, r"`clean\b")
        self.assertIn("--dry-run", body)
        self.assertRegex(body, r"`install`, `uninstall`, `pin`, `clean`, `sign-in` and `sign-out` change things[^.]{0,60}not pre-approved")

    def test_readmes_describe_clean(self):
        for path, _ in readmes(None, None):
            text = path.read_text("utf-8")
            self.assertTrue(re.search(r"uas\.py clean\b", text), path.name)
            self.assertIn("--older-than", text, path.name)

    def test_older_than_with_cache_is_explained(self):
        # review F8: --older-than filters what is selected; alone it selects the quarantines, with --cache only
        # the cache is selected (and --quarantine adds the quarantines back)
        from tests.helpers import load_cli
        parser = load_cli().build_parser()
        subs = next(a for a in parser._actions if getattr(a, "choices", None) and "clean" in a.choices)
        older = next(a for a in subs.choices["clean"]._actions if "--older-than" in a.option_strings)
        help_text = " ".join(older.help.split())
        for words in ("--cache", "--quarantine", "only the cache"):
            self.assertIn(words, help_text)
        for path, words in readmes(("--older-than 30 --cache", "only the cache", "--quarantine"),
                                   ("--older-than 30 --cache", "только кэш", "--quarantine")):
            flat = " ".join(path.read_text("utf-8").split())
            for w in words:
                self.assertIn(w, flat, (path.name, w))

    def test_clean_refusals_are_in_the_error_table(self):
        guide = (ROOT / "plugins" / "ultimate-ai-skill" / "skills" / "ultimate-ai-skill" / "references"
                 / "verdict-guide.md").read_text("utf-8")
        for code in ("unsafe_folder", "ledger_unreadable"):
            row = next((line for line in guide.splitlines() if line.startswith("| `%s`" % code)), None)
            self.assertIsNotNone(row, code)
            self.assertIn("never", row.lower(), code)  # nothing is removed or worked around by hand


if __name__ == "__main__":
    unittest.main()
