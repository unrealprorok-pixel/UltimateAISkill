"""Full run of 1.0.3 (8.9): «install --target claude,kilo» was refused as a whole because the skill was in Claude Code
already, and the agent then put a second copy into Kilo Code's own folder, though Kilo Code reads Claude Code's skills
folder too. An app that reads the folder of another target sees the skill there and gets no copy of its own; a target
that has this very version already is left as it is while the others are installed."""
import unittest

from tests.test_install_skill import CLAUDE, CODEX, _Base, skill_md
from uaslib.installer import InstallTarget

KILO = InstallTarget("kilo", "user")


class SeenViaTest(_Base):

    def test_an_app_that_reads_the_folder_of_another_gets_no_copy(self):
        res = self.install(self.make_q(), [CLAUDE, KILO])
        self.assertEqual([i["app"] for i in res["installed"]], ["claude"])
        self.assertIn("kilo", res["installed"][0]["also_seen_by"])
        self.assertEqual(res["skipped"], [{"app": "kilo", "scope": "user", "seen_via": "claude",
                                           "path": res["installed"][0]["path"]}])
        self.assertFalse((self.home / ".kilo/skills/xl").exists())
        self.assertEqual([t["app"] for t in self.L.get("xl").targets], ["claude"])

    def test_the_same_version_in_one_app_does_not_stop_the_other(self):
        self.install(self.make_q(), [CLAUDE])
        res = self.install(self.make_q(), [CLAUDE, CODEX])
        self.assertEqual([i["app"] for i in res["installed"]], ["codex"])
        self.assertEqual([(s["app"], s.get("already_installed")) for s in res["skipped"]], [("claude", True)])
        self.assertEqual(sorted(t["app"] for t in self.L.get("xl").targets), ["claude", "codex"])

    def test_an_app_that_sees_the_installed_copy_needs_nothing(self):
        self.install(self.make_q(), [CLAUDE])
        e = self.refused("shared_folder", self.install, self.make_q(), [KILO])
        self.assertIn("nothing to install", e.message)
        self.assertFalse((self.home / ".kilo/skills/xl").exists())

    def test_nothing_new_anywhere_is_still_a_reinstall_to_ask_about(self):
        self.install(self.make_q(), [CLAUDE])
        e = self.refused("exists_use_replace", self.install, self.make_q(), [CLAUDE, KILO])
        self.assertEqual(e.extra["name"], "xl")

    def test_another_version_is_never_skipped(self):
        self.install(self.make_q(), [CLAUDE])
        two = self.make_q({"SKILL.md": skill_md(body="Version two.")})
        self.refused("exists_use_replace", self.install, two, [CLAUDE, CODEX])
        res = self.install(two, [CLAUDE, CODEX], replace=True)
        self.assertEqual(sorted(i["app"] for i in res["installed"]), ["claude", "codex"])

    def test_a_changed_copy_is_never_taken_for_this_version(self):
        self.install(self.make_q(), [CLAUDE])
        (self.home / ".claude/skills/xl/SKILL.md").write_bytes(b"changed by the user\n")
        self.refused("exists_use_replace", self.install, self.make_q(), [CLAUDE, CODEX])
        self.assertFalse((self.home / ".agents/skills/xl").exists())


if __name__ == "__main__":
    unittest.main()
