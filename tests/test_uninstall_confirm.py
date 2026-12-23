"""Self-test of 0.9.1: Codex removed skills after its own window that approves a command, with no question in the
chat. ``uninstall <name>`` now removes nothing: it lists the places, says to ask in the chat and gives the code that
``uninstall <name> --confirm <code>`` needs, so the instruction arrives right before the act and the act cannot skip
it.

Self-test of 1.0.3: Codex ran ``uninstall`` and its ``--confirm`` in one script, again with no question in the chat.
The code now works only after the user has had time to answer; one used at once is refused (``too_soon``) and
dropped, so the places must be listed again. A reinstall over an installed copy (``--replace``) asks the same way."""
import sys
import unittest

from tests.helpers import SCRIPTS, YES, answered, load_cli, run_cli_inproc
from tests.test_install_skill import CLAUDE, CODEX, _Base, skill_md

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain, installer  # noqa: E402


class UninstallConfirmTest(_Base):

    def cli(self, *argv):
        return run_cli_inproc(load_cli(), list(argv))

    def preview(self, name="xl"):
        code, out = self.cli("uninstall", name)
        self.assertEqual(code, 0, out)
        return out

    def test_without_the_code_nothing_is_removed(self):
        self.install(self.make_q(), targets=(CLAUDE, CODEX))
        out = self.preview()
        self.assertNotIn("removed", out)
        self.assertIs(out["dry_run"], True)
        self.assertEqual([(p["app"], p["scope"]) for p in out["would_remove"]], [("claude", "user"), ("codex", "user")])
        self.assertTrue(out["would_remove"][0]["path"].endswith("xl"))
        self.assertEqual(out["before_removing"], explain.BEFORE_UNINSTALL)
        self.assertRegex(out["confirm"], r"^[0-9a-f]{8}$")
        self.assertEqual(list(out)[-1], "reply_in")
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        self.assertTrue((self.home / ".agents/skills/xl/SKILL.md").exists())
        self.assertIsNotNone(self.L.get("xl"))

    def confirm(self, code, name="xl"):
        """After the user's answer in the chat."""
        answered(self.uas)
        return self.cli("uninstall", name, "--confirm", code, *YES)

    def test_the_code_of_the_preview_removes_it(self):
        self.install(self.make_q(), targets=(CLAUDE, CODEX))
        code, out = self.confirm(self.preview()["confirm"])
        self.assertEqual(code, 0, out)
        self.assertEqual(len(out["removed"]), 2)
        self.assertFalse((self.home / ".claude/skills/xl").exists())
        self.assertIsNone(self.L.get("xl"))

    def test_a_wrong_code_removes_nothing(self):
        self.install(self.make_q())
        code, out = self.cli("uninstall", "xl", "--confirm", "00000000")
        self.assertEqual((code, out["error"]["code"]), (3, "not_confirmed"))
        self.assertIn("without --confirm", out["error"]["message"])
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())

    def test_the_code_of_an_earlier_install_does_not_carry_over(self):
        self.install(self.make_q())
        old = self.preview()["confirm"]
        self.install(self.make_q({"SKILL.md": "---\nname: xl\ndescription: Spreadsheet helper.\n---\n\nV2.\n"}),
                     replace=True)
        self.assertNotEqual(self.preview()["confirm"], old)
        code, out = self.cli("uninstall", "xl", "--confirm", old)
        self.assertEqual((code, out["error"]["code"]), (3, "not_confirmed"))

    def test_the_preview_says_which_copy_the_user_changed(self):
        self.install(self.make_q(), targets=(CLAUDE, CODEX))
        (self.home / ".agents/skills/xl/SKILL.md").write_bytes(b"changed by the user\n")
        self.assertEqual([p["modified"] for p in self.preview()["would_remove"]], [False, True])

    def test_a_missing_copy_is_named(self):
        self.install(self.make_q(), targets=(CLAUDE, CODEX))
        import shutil
        shutil.rmtree(self.home / ".agents/skills/xl")
        places = self.preview()["would_remove"]
        self.assertEqual([p.get("missing", False) for p in places], [False, True])
        self.assertNotIn("modified", places[1])

    def test_an_unknown_name_is_refused_at_once(self):
        code, out = self.cli("uninstall", "nope")
        self.assertEqual((code, out["error"]["code"]), (3, "not_installed"))

    def test_the_text_says_to_ask_in_the_chat_and_is_ascii(self):
        text = explain.BEFORE_UNINSTALL
        self.assertTrue(text.isascii())
        for part in ("Nothing was removed", "ask", "chat", "--confirm", "same script", explain.NO_ANSWER):
            self.assertIn(part, text)
        self.assertNotIn("run it now", text)  # a yes given before the places were listed is no answer to them

    def test_a_code_used_at_once_is_refused_and_dropped(self):
        self.install(self.make_q())
        given = self.preview()["confirm"]
        code, out = self.cli("uninstall", "xl", "--confirm", given)  # one script, no question in between
        self.assertEqual((code, out["error"]["code"]), (3, "too_soon"), out)
        for part in ("Nothing was removed", "ask", "chat"):
            self.assertIn(part, out["error"]["message"])
        self.assertNotRegex(out["error"]["message"], r"\d")  # it never says how long to wait
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        code, out = self.confirm(given)  # dropped: the places must be listed again
        self.assertEqual((code, out["error"]["code"]), (3, "not_confirmed"), out)
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        code, out = self.confirm(self.preview()["confirm"])
        self.assertEqual(code, 0, out)

    def test_a_code_never_given_is_refused(self):
        self.install(self.make_q())
        code, out = self.cli("uninstall", "xl", "--confirm", installer.confirm_code(self.L.get("xl")))
        self.assertEqual((code, out["error"]["code"]), (3, "not_confirmed"), out)
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())

    def test_a_new_preview_starts_the_wait_again(self):
        self.install(self.make_q())
        self.preview()
        answered(self.uas)
        code, out = self.cli("uninstall", "xl", "--confirm", self.preview()["confirm"])
        self.assertEqual((code, out["error"]["code"]), (3, "too_soon"), out)

    def test_the_list_says_to_ask_after_the_places_are_listed(self):
        text = explain.BEFORE_REMOVING
        self.assertTrue(text.isascii())
        for part in ("uninstall <name>", "removes nothing", "ask", explain.NO_ANSWER):
            self.assertIn(part, text)


class ReplaceConfirmTest(_Base):
    """Self-test of 1.0.3 (5.3): a reinstall over an installed copy needs the user's yes in the chat, as an
    uninstall does."""

    def cli(self, *argv):
        return run_cli_inproc(load_cli(), list(argv))

    def v2(self):
        return self.make_q({"SKILL.md": skill_md(body="Version two.")})

    def refused(self, qid, *more):
        code, out = self.cli("install", qid, "--target", "claude", *more)
        self.assertEqual((code, out["error"]["code"]), (3, "exists_use_replace"), out)
        return out["error"]

    def body(self):
        return (self.home / ".claude/skills/xl/SKILL.md").read_bytes().decode("utf-8")

    def test_the_refusal_gives_a_code_and_says_to_ask(self):
        self.install(self.make_q())
        err = self.refused(self.v2())
        self.assertRegex(err["confirm"], r"^[0-9a-f]{8}$")
        self.assertEqual(err["name"], "xl")
        self.assertEqual(err["before_replacing"], explain.BEFORE_REPLACE)
        for part in ("Nothing was changed", "ask", "chat", "--replace --confirm", "same script", explain.NO_ANSWER):
            self.assertIn(part, explain.BEFORE_REPLACE)
        self.assertTrue(explain.BEFORE_REPLACE.isascii())

    def test_replace_without_the_code_changes_nothing(self):
        self.install(self.make_q())
        self.refused(self.v2(), "--replace")
        self.assertNotIn("Version two.", self.body())

    def test_the_code_works_after_the_answer(self):
        self.install(self.make_q())
        qid = self.v2()
        given = self.refused(qid)["confirm"]
        answered(self.uas)
        code, out = self.cli("install", qid, "--target", "claude", "--replace", "--confirm", given, *YES)
        self.assertEqual(code, 0, out)
        self.assertIn("Version two.", self.body())
        self.assertTrue(out["installed"][0]["replaced"])

    def test_a_code_used_at_once_is_refused_and_dropped(self):
        self.install(self.make_q())
        qid = self.v2()
        given = self.refused(qid)["confirm"]
        code, out = self.cli("install", qid, "--target", "claude", "--replace", "--confirm", given)
        self.assertEqual((code, out["error"]["code"]), (3, "too_soon"), out)
        self.assertIn("Nothing was changed", out["error"]["message"])
        self.assertNotRegex(out["error"]["message"], r"\d")
        self.assertNotIn("Version two.", self.body())
        answered(self.uas)
        code, out = self.cli("install", qid, "--target", "claude", "--replace", "--confirm", given)
        self.assertEqual((code, out["error"]["code"]), (3, "not_confirmed"), out)
        self.assertNotIn("Version two.", self.body())

    def test_the_code_of_an_uninstall_does_not_replace(self):
        self.install(self.make_q())
        qid = self.v2()
        code, out = self.cli("uninstall", "xl")
        answered(self.uas)
        code, out = self.cli("install", qid, "--target", "claude", "--replace", "--confirm", out["confirm"])
        self.assertEqual((code, out["error"]["code"]), (3, "not_confirmed"), out)
        self.assertNotIn("Version two.", self.body())

    def test_the_code_is_for_this_copy_only(self):
        self.install(self.make_q())
        first = self.v2()
        given = self.refused(first)["confirm"]
        other = self.make_q({"SKILL.md": skill_md(body="Version three.")})
        answered(self.uas)
        code, out = self.cli("install", other, "--target", "claude", "--replace", "--confirm", given)
        self.assertEqual((code, out["error"]["code"]), (3, "not_confirmed"), out)
        self.assertNotIn("Version three.", self.body())

    def test_another_source_asks_the_same_way(self):
        self.install(self.make_q())
        other = self.make_q({"SKILL.md": skill_md(body="Another author.")})
        meta = installer.quarantine.load_meta(other)
        meta.source, meta.subpath = "https://github.com/x/y/tree/%s/xl" % ("2" * 40), "xl"
        installer.quarantine.save_meta(other, meta)
        code, out = self.cli("install", other, "--target", "claude")
        self.assertEqual((code, out["error"]["code"]), (3, "exists_other_source"), out)
        self.assertEqual(out["error"]["before_replacing"], explain.BEFORE_REPLACE)
        answered(self.uas)
        code, out = self.cli("install", other, "--target", "claude", "--replace", "--confirm", out["error"]["confirm"],
                             *YES)
        self.assertEqual(code, 0, out)
        self.assertIn("Another author.", self.body())

    def test_replace_with_nothing_to_replace_installs_at_once(self):
        code, out = self.cli("install", self.make_q(), "--target", "claude", "--replace", *YES)
        self.assertEqual(code, 0, out)
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())


class UsersWordsTest(_Base):
    """Full run of 1.1.1 (5.10): Codex waited out the code and removed two skills, and the user had answered nothing.
    Time alone is no answer (the owner, 2026-12-20): the code works only with the user's own words from the chat."""

    def cli(self, *argv):
        return run_cli_inproc(load_cli(), list(argv))

    def uninstall_code(self):
        given = self.cli("uninstall", "xl")[1]["confirm"]
        answered(self.uas)
        return given

    def test_a_removal_without_the_users_words_is_refused(self):
        self.install(self.make_q())
        given = self.uninstall_code()
        for more in ((), ("--reply", ""), ("--reply", "  "), ("--reply", "<their words>"), ("--reply", "...")):
            with self.subTest(more=more):
                code, out = self.cli("uninstall", "xl", "--confirm", given, *more)
                self.assertEqual((code, out["error"]["code"]), (3, "no_reply"), out)
                for part in ("Nothing was removed", "--reply", "ask in the chat", "end your turn",
                             "the request itself"):
                    self.assertIn(part, out["error"]["message"])
                self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
                self.assertIsNotNone(self.L.get("xl"))
        code, out = self.cli("uninstall", "xl", "--confirm", given, "--reply", "да")  # the code is still good
        self.assertEqual(code, 0, out)
        self.assertFalse((self.home / ".claude/skills/xl").exists())

    def test_the_words_do_not_shorten_the_wait(self):
        self.install(self.make_q())
        given = self.cli("uninstall", "xl")[1]["confirm"]
        code, out = self.cli("uninstall", "xl", "--confirm", given, "--reply", "да")
        self.assertEqual((code, out["error"]["code"]), (3, "too_soon"), out)
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())

    def test_a_replacement_without_the_users_words_is_refused(self):
        self.install(self.make_q())
        qid = self.make_q({"SKILL.md": skill_md(body="Version two.")})
        given = self.cli("install", qid, "--target", "claude")[1]["error"]["confirm"]
        answered(self.uas)
        again = ("install", qid, "--target", "claude", "--replace", "--confirm", given)
        installed = self.home / ".claude/skills/xl/SKILL.md"
        code, out = self.cli(*again)
        self.assertEqual((code, out["error"]["code"]), (3, "no_reply"), out)
        for part in ("Nothing was changed", "--reply", "ask in the chat", "the request itself"):
            self.assertIn(part, out["error"]["message"])
        self.assertNotIn("Version two.", installed.read_text("utf-8"))
        code, out = self.cli(*again, "--reply", "да, заменяй")
        self.assertEqual(code, 0, out)
        self.assertIn("Version two.", installed.read_text("utf-8"))

    def test_both_questions_tell_the_agent_about_the_words(self):
        for text in (explain.BEFORE_UNINSTALL, explain.BEFORE_REPLACE, explain.TOO_SOON_UNINSTALL,
                     explain.TOO_SOON_REPLACE):
            self.assertIn("--reply", text)
            self.assertTrue(text.isascii())


if __name__ == "__main__":
    unittest.main()
