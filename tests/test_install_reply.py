"""Full run of 1.1.2 in Kilo Code (block 10): the lead agent wrote into a subagent's task that the user had agreed, and
the subagent installed two skills the user never saw. The owner, 2026-12-23: a first install takes the user's own
words too (``--reply``), as a removal and a replacement do since 1.1.2."""
import sys
import unittest

from tests.helpers import SCRIPTS, YES, load_cli, run_cli_inproc
from tests.test_install_plugin import _Base as PluginBase
from tests.test_install_skill import CLAUDE, _Base

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain  # noqa: E402

NOTHING = ("", " ", "...", "…", "<their words>", "<the user's answer>")
# a run of 1.1.3 in Kilo Code: a subagent passed the request itself as the answer about what it had found
REQUESTS = ("найти и установить скилл для работы с CSV", "Найди скилл для работы с PDF и сразу установи лучший",
            "подбери мне плагин и поставь", "Поищи на https://skills.sh скилл для CSV и установи",
            "Find and install a skill for working with CSV files", "search for a csv skill, install the best one",
            "сразу установи лучший", "Поставь самый лучший плагин", "install the best", "just install the best one")
ANSWERS = ("да, ставь", "Установи первый", "install the one you found", "поставь find-skills", "да, тот, что ты нашёл",
           "найди и установи https://github.com/a/b/tree/main/skills/xl", "найди в папке C:\\work\\xl скилл и поставь",
           "поставь его для Kilo Code", "установи react-best-practices", "install the best practices skill",
           "ставь pdf, он лучше")


class FirstInstallTest(_Base):
    def cli(self, *argv):
        return run_cli_inproc(load_cli(), list(argv))

    def installed(self):
        return (self.home / ".claude/skills/xl/SKILL.md").exists()

    def refused(self, code, *argv):
        got, out = self.cli("install", *argv)
        self.assertEqual((got, out["error"]["code"]), (3, code), out)
        return out["error"]

    def test_without_the_users_words_nothing_is_installed(self):
        for verdict in ("green", "yellow", "orange"):
            with self.subTest(verdict=verdict):
                err = self.refused("no_reply", self.make_q(verdict=verdict), "--target", "claude")
                self.assertEqual(err["message"], explain.NO_REPLY_INSTALL)
                self.assertFalse(self.installed())
                self.assertIsNone(self.L.get("xl"))

    def test_an_official_copy_needs_them_too(self):
        self.refused("no_reply", self.make_q(official=True), "--target", "claude")
        self.assertFalse(self.installed())

    def test_nothing_said_is_no_answer(self):
        qid = self.make_q()
        for words in NOTHING:
            with self.subTest(words=words):
                self.refused("no_reply", qid, "--target", "claude", "--reply", words)
        self.assertFalse(self.installed())

    def test_a_request_to_find_something_is_no_answer(self):
        qid = self.make_q()
        for words in REQUESTS:
            with self.subTest(words=words):
                err = self.refused("no_reply", qid, "--target", "claude", "--reply", words)
                self.assertIn("a request to find something", err["message"])
        self.assertFalse(self.installed())

    def test_an_answer_that_only_looks_like_one_is_taken(self):
        for i, words in enumerate(ANSWERS):
            with self.subTest(words=words):
                qid = self.make_q({"SKILL.md": "---\nname: s%d\ndescription: Notes.\n---\n\nHi.\n" % i})
                code, out = self.cli("install", qid, "--target", "claude", "--reply", words)
                self.assertEqual(code, 0, out)

    def test_the_same_copy_is_installed_after_the_answer(self):
        qid = self.make_q()
        self.refused("no_reply", qid, "--target", "claude")
        code, out = self.cli("install", qid, "--target", "claude", "--reply", "да, ставь")
        self.assertEqual(code, 0, out)
        self.assertTrue(self.installed())

    def test_the_words_of_an_override_or_of_no_check_are_enough(self):
        code, out = self.cli("install", self.make_q(verdict="red"), "--target", "claude", "--override-red",
                             "всё равно поставь")
        self.assertEqual(code, 0, out)
        code, out = self.cli("install", self.make_q({"SKILL.md": "---\nname: yy\ndescription: Notes.\n---\n\nHi.\n"},
                                                    scanned=False), "--target", "claude", "--no-check",
                             "поставь без проверки")
        self.assertEqual(code, 0, out)

    def test_other_refusals_come_first(self):
        self.refused("red_requires_override", self.make_q(verdict="red"), "--target", "claude")
        self.refused("scan_required", self.make_q(scanned=False), "--target", "claude")
        self.install(self.make_q(), targets=(CLAUDE,))
        err = self.refused("exists_use_replace", self.make_q(), "--target", "claude")
        self.assertEqual(err["before_replacing"], explain.BEFORE_REPLACE)

    def test_replace_without_words_and_with_nothing_to_replace(self):
        self.refused("no_reply", self.make_q(), "--target", "claude", "--replace")
        self.assertFalse(self.installed())


class FirstPluginInstallTest(PluginBase):
    def cli(self, *argv):
        cli = load_cli()
        cli._runner = lambda: self.runner
        return run_cli_inproc(cli, list(argv))

    def test_a_plugin_needs_the_users_words_before_anything_runs(self):
        from tests.test_install_plugin import FakeRunner
        self.runner = FakeRunner(found={"claude": "/usr/bin/claude"})
        qid = self.make_q()
        code, out = self.cli("install", qid, "--target", "claude")
        self.assertEqual((code, out["error"]["code"]), (3, "no_reply"), out)
        self.assertEqual(self.runner.calls, [])
        self.assertFalse(self.dest.exists())
        self.assertIsNone(self.L.get("xl"))
        code, out = self.cli("install", qid, "--target", "claude", *YES)
        self.assertEqual(code, 0, out)
        self.assertTrue(self.dest.exists())


class SaysWhoseWordsTest(unittest.TestCase):
    def test_the_refusal_says_what_counts(self):
        text = explain.NO_REPLY_INSTALL
        self.assertTrue(text.isascii())
        for words in ("Nothing was installed", "it came before they saw what you found", "--reply '<their words>'", "never words of yours", "another agent",
                      "link or folder", "end your turn", explain.WHOSE_YES):
            self.assertIn(words, text)

    def test_the_description_says_what_a_yes_is(self):
        # a lead agent that never opened the skill wrote "find and install is the user's confirmation" into a task:
        # the description is all it had read
        from tests.test_skill_md import _meta
        self.assertIn("Installs only what the user saw and confirmed.", " ".join(_meta()["description"].split()))

    def test_the_answer_of_scan_names_the_words(self):
        self.assertIn("--reply '<their words>'", explain.BEFORE_INSTALL)

    def test_a_task_for_a_subagent_never_carries_a_yes(self):
        self.assertIn("never write into a subagent's task that the user has agreed", " ".join(explain.WHOSE_YES.split()))


if __name__ == "__main__":
    unittest.main()
