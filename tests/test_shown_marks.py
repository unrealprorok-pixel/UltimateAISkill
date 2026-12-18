"""1.0.2: the mark a list or a quick check showed is remembered, so that when the full check of the same candidate
gives another colour, the scan answer says so before the install question (a run of 1.0.1 on another computer: three
MCP servers were 🟡 in the list and 🔴 after the check, and nobody said why)."""
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tests.helpers import DANGER, SCRIPTS, load_cli, run_cli, temp_uas_home
from tests.test_cli_scan import HEAD, _Base

sys.path.insert(0, str(SCRIPTS))
from uaslib import paths, quarantine, shown_marks  # noqa: E402
from uaslib.models import RepoRef  # noqa: E402


class RememberTest(unittest.TestCase):
    def test_the_same_candidate_spelled_otherwise(self):
        with temp_uas_home():
            shown_marks.remember([("Owner/Repo", "/skills/X/", "yellow"), ("o/r", "", "green")])
            self.assertEqual(shown_marks.earlier("owner/repo", "skills/x"), "yellow")
            self.assertEqual(shown_marks.earlier("O/R"), "green")
            self.assertIsNone(shown_marks.earlier("owner/repo"))  # the repository is another item than its skill
            self.assertIsNone(shown_marks.earlier("o/r", "skills/x"))

    def test_only_the_four_colours_and_plain_names(self):
        with temp_uas_home():
            shown_marks.remember([("o/a", "", "official"), ("o/b", "", "unchecked"), ("o/c", "", None),
                                  ("not a repo", "", "red"), ("o/d", "", "orange")])
            self.assertEqual([shown_marks.earlier("o/" + n) for n in "abcd"], [None, None, None, "orange"])

    def test_the_last_one_shown_counts(self):
        with temp_uas_home():
            shown_marks.remember([("o/r", "", "green")])
            shown_marks.remember([("o/r", "", "red")])
            self.assertEqual(shown_marks.earlier("o/r"), "red")

    def test_old_marks_are_forgotten_and_the_file_stays_small(self):
        with temp_uas_home():
            old = datetime.now(timezone.utc) - timedelta(days=shown_marks.DAYS + 1)
            with mock.patch.object(shown_marks, "_now", return_value=old):
                shown_marks.remember([("o/old", "", "green")])
            self.assertIsNone(shown_marks.earlier("o/old"))
            shown_marks.remember([("o/r%d" % i, "", "green") for i in range(shown_marks.MAX + 20)])
            kept = json.loads((paths.uas_home() / "shown-marks.json").read_bytes().decode("utf-8"))
            self.assertEqual(len(kept), shown_marks.MAX)
            self.assertNotIn("o/old", kept)

    def test_a_broken_file_is_no_error(self):
        with temp_uas_home():
            paths.uas_home().mkdir(parents=True)
            (paths.uas_home() / "shown-marks.json").write_bytes(b"{not json")
            self.assertIsNone(shown_marks.earlier("o/r"))
            shown_marks.remember([("o/r", "", "yellow")])
            self.assertEqual(shown_marks.earlier("o/r"), "yellow")

    def test_a_home_that_cannot_be_written_is_no_error(self):
        with temp_uas_home(), mock.patch.object(shown_marks, "_write", side_effect=OSError("read-only")):
            shown_marks.remember([("o/r", "", "yellow")])  # no exception: a search never fails for this


class ChangedTest(unittest.TestCase):
    def test_worse_better_and_the_same(self):
        worse = shown_marks.changed("yellow", "red")
        self.assertEqual((worse["was"], worse["now"]), ("yellow", "red"))
        self.assertIn("\U0001f7e1", worse["say"]["ru"])
        self.assertIn("\U0001f534", worse["say"]["ru"])
        self.assertIn("предварительн", worse["say"]["ru"])
        self.assertIn("preliminary", worse["say"]["en"])
        better = shown_marks.changed("red", "orange")
        self.assertEqual(better["now"], "orange")
        self.assertNotEqual(better["say"]["ru"], worse["say"]["ru"].replace("\U0001f7e1", "\U0001f534"))
        for was, now in (("red", "red"), (None, "red"), ("yellow", "official"), ("unchecked", "red")):
            with self.subTest(was=was, now=now):
                self.assertIsNone(shown_marks.changed(was, now))


class WhatIsRememberedTest(unittest.TestCase):
    def test_the_rows_of_a_search_and_the_results_of_meta(self):
        cli = load_cli()
        search = {"candidates": [{"name": "x", "repo": "o/set", "subpath": "skills/x", "quick_check": {"mark": "yellow"}},
                                 {"name": "y", "repo": "o/y", "official": True}],
                  "mcp_servers": [{"name": "m", "repo": "o/mcp", "quick_check": {"mark": "green"}}]}
        meta = [{"asked": "o/one", "target": {"repo": "o/one", "subpath": ""}, "mark": "orange"},
                {"asked": "o/bad", "error": {"code": "network"}}]
        with temp_uas_home():
            cli._remember_marks(row for part in cli.LISTED_ROWS for row in search.get(part) or ())
            cli._remember_marks(meta)
            self.assertEqual([shown_marks.earlier("o/set", "skills/x"), shown_marks.earlier("o/mcp"),
                              shown_marks.earlier("o/one"), shown_marks.earlier("o/y")], ["yellow", "green", "orange", None])


class ScanSaysTest(_Base):
    def scan_of(self, files, earlier):
        f = self.fetch(files)
        qid = f["quarantine_id"]
        meta = quarantine.load_meta(qid)
        meta.repo, meta.subpath = RepoRef("someone", "tidy", "abc", "skills/tidy"), "skills/tidy"
        quarantine.save_meta(qid, meta)
        if earlier:
            shown_marks.remember([("someone/tidy", "skills/tidy", earlier)])
        _, s = run_cli("scan", qid, env=self.env)
        return s

    def test_a_mark_worse_than_in_the_list_is_said_before_the_question(self):
        s = self.scan_of({"SKILL.md": HEAD + DANGER["zero_width_note"]}, "yellow")
        self.assertEqual(s["verdict"], "red")
        self.assertEqual((s["mark_changed"]["was"], s["mark_changed"]["now"]), ("yellow", "red"))
        self.assertIn("mark_changed", s["how_to_show"])
        self.assertLess(list(s).index("mark_changed"), list(s).index("before_install"))

    def test_no_word_when_nothing_was_shown_or_nothing_changed(self):
        for earlier in (None, "red"):
            with self.subTest(earlier=earlier):
                s = self.scan_of({"SKILL.md": HEAD + DANGER["zero_width_note"]}, earlier)
                self.assertNotIn("mark_changed", s)


if __name__ == "__main__":
    unittest.main()
