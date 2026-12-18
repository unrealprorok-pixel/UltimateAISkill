"""Self-test of 0.9.1: Codex removed skills after its own window that approves a command, with no question in the
chat. ``uninstall <name>`` now removes nothing: it lists the places, says to ask in the chat and gives the code that
``uninstall <name> --confirm <code>`` needs, so the instruction arrives right before the act and the act cannot skip
it."""
import sys
import unittest

from tests.helpers import SCRIPTS, load_cli, run_cli_inproc
from tests.test_install_skill import CLAUDE, CODEX, _Base

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain  # noqa: E402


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

    def test_the_code_of_the_preview_removes_it(self):
        self.install(self.make_q(), targets=(CLAUDE, CODEX))
        code, out = self.cli("uninstall", "xl", "--confirm", self.preview()["confirm"])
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
        for part in ("Nothing was removed", "ask", "chat", "--confirm", explain.NO_ANSWER):
            self.assertIn(part, text)


if __name__ == "__main__":
    unittest.main()
