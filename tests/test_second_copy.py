"""Full run of 1.1.2 in Codex (8.9): a skill Codex had for all projects was installed once more into the current project
(its sandbox lets it write only there), with no word that Codex then shows it twice. A project copy of what the app
has already everywhere is made only when the user asks for one (``--second-copy``)."""
import sys
import unittest

from tests.helpers import SCRIPTS, YES, load_cli, run_cli_inproc
from tests.test_install_skill import CLAUDE, CODEX, _Base, skill_md

sys.path.insert(0, str(SCRIPTS))
from uaslib.installer import InstallTarget  # noqa: E402


class SecondCopyTest(_Base):
    def setUp(self):
        super().setUp()
        self.proj = self.tmp / "proj"
        self.proj.mkdir()

    def here(self, app):
        return InstallTarget(app, "project", self.proj)

    def cli(self, *argv):
        return run_cli_inproc(load_cli(), list(argv))

    def test_what_the_app_has_for_all_projects_is_not_copied_into_one(self):
        self.install(self.make_q(), targets=(CODEX,))
        err = self.refused("installed_for_all_projects", self.install, self.make_q(), targets=(self.here("codex"),))
        self.assertIn(".agents", err.message)
        self.assertIn("--second-copy", err.message)
        self.assertFalse((self.proj / ".agents").exists())

    def test_an_app_that_reads_that_folder_has_it_too(self):
        self.install(self.make_q(), targets=(CLAUDE,))
        self.refused("installed_for_all_projects", self.install, self.make_q(), targets=(self.here("kilo"),))

    def test_the_user_can_have_a_copy_in_the_project(self):
        self.install(self.make_q(), targets=(CODEX,))
        code, out = self.cli("install", self.make_q(), "--target", "codex", "--scope", "project", "--project-dir",
                             str(self.proj), "--second-copy", *YES)
        self.assertEqual(code, 0, out)
        self.assertTrue((self.proj / ".agents/skills/xl/SKILL.md").exists())
        self.assertIn("twice", out["installed"][0]["note"])
        self.assertEqual(len(self.L.get("xl").targets), 2)

    def test_the_command_says_so_before_it_asks_for_words(self):
        self.install(self.make_q(), targets=(CODEX,))
        code, out = self.cli("install", self.make_q(), "--target", "codex", "--scope", "project", "--project-dir",
                             str(self.proj))
        self.assertEqual((code, out["error"]["code"]), (3, "installed_for_all_projects"), out)

    def test_another_app_gets_its_copy_and_this_one_is_named(self):
        self.install(self.make_q(), targets=(CODEX,))
        out = self.install(self.make_q(), targets=(self.here("codex"), self.here("claude")))
        self.assertEqual([i["app"] for i in out["installed"]], ["claude"])
        self.assertEqual([(s["app"], s["already_installed"], s["for_all_projects"]) for s in out["skipped"]],
                         [("codex", True, True)])

    def test_a_copy_the_user_changed_or_removed_does_not_count(self):
        self.install(self.make_q(), targets=(CODEX,))
        (self.home / ".agents/skills/xl/SKILL.md").write_bytes(b"changed by the user\n")
        out = self.install(self.make_q(), targets=(self.here("codex"),))
        self.assertEqual([i["scope"] for i in out["installed"]], ["project"])

    def test_a_first_project_copy_and_a_user_copy_after_it_work_as_before(self):
        out = self.install(self.make_q(), targets=(self.here("codex"),))
        self.assertNotIn("note", out["installed"][0])
        out = self.install(self.make_q(), targets=(CODEX,))
        self.assertEqual([i["scope"] for i in out["installed"]], ["user"])

    def test_another_version_is_still_another_version(self):
        self.install(self.make_q(), targets=(CODEX,))
        self.refused("other_version_installed", self.install, self.make_q({"SKILL.md": skill_md(body="Version two.")}),
                     targets=(self.here("codex"),))


if __name__ == "__main__":
    unittest.main()
