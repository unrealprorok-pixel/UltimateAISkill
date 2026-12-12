"""The apps UltimateAISkill works in: their folders, which one is running it, and what fits each."""
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib import apps  # noqa: E402

UAS = ("ultimate-ai-skill", "scripts", "uas.py")


class TableTest(unittest.TestCase):
    def test_the_five_apps(self):
        self.assertEqual(apps.IDS, ("claude", "codex", "kilo", "dsh", "antigravity"))
        for a in apps.IDS:
            self.assertTrue(apps.get(a).title)
            self.assertTrue(apps.get(a).hint)

    def test_unknown_app(self):
        self.assertIsNone(apps.get("cursor"))
        self.assertIsNone(apps.get(None))

    def test_plugin_apps(self):
        self.assertEqual(apps.PLUGIN_APPS, ("claude", "codex", "antigravity"))


class NamesTest(unittest.TestCase):
    """What a user or an agent may write for an app."""

    def test_a_list_of_ids(self):
        self.assertEqual(apps.parse_names("kilo,dsh"), ["kilo", "dsh"])
        self.assertEqual(apps.parse_names(" claude , codex "), ["claude", "codex"])

    def test_both_stays_claude_and_codex(self):
        self.assertEqual(apps.parse_names("both"), ["claude", "codex"])
        self.assertEqual(apps.parse_names("both,kilo"), ["claude", "codex", "kilo"])

    def test_other_names_of_the_same_apps(self):
        for name, app in (("ChatGPT", "codex"), ("claude-code", "claude"), ("kilocode", "kilo"),
                          ("deepseek", "dsh"), ("deepseek-harness", "dsh"), ("gemini", "antigravity"),
                          ("agy", "antigravity")):
            self.assertEqual(apps.parse_names(name), [app], name)

    def test_the_same_app_twice_counts_once(self):
        self.assertEqual(apps.parse_names("codex,chatgpt,codex"), ["codex"])

    def test_unknown_or_empty(self):
        for bad in ("", ",", "cursor", "claude,cursor", "claude;codex"):
            with self.assertRaises(ValueError, msg=bad) as e:
                apps.parse_names(bad)
            self.assertIn("antigravity", str(e.exception))  # the message lists the names that work


class FolderTest(unittest.TestCase):
    def test_skill_folders(self):
        cases = {"claude": (".claude/skills", ".claude/skills"), "codex": (".agents/skills", ".agents/skills"),
                 "kilo": (".kilo/skills", ".kilo/skills"), "dsh": (".dsh/skills", ".dsh/skills"),
                 "antigravity": (".gemini/config/skills", ".agents/skills")}
        for app, (user, project) in cases.items():
            self.assertEqual("/".join(apps.get(app).folder("user")) + "/skills", user)
            self.assertEqual("/".join(apps.get(app).folder("project")) + "/skills", project)

    def test_who_else_reads_the_folder(self):
        self.assertEqual(apps.also_read_by("codex", "user"), ["kilo", "dsh"])  # Antigravity does not
        self.assertEqual(apps.also_read_by("codex", "project"), ["kilo", "dsh", "antigravity"])
        self.assertEqual(apps.also_read_by("antigravity", "project"), ["codex", "kilo", "dsh"])
        self.assertEqual(apps.also_read_by("antigravity", "user"), [])
        self.assertEqual(apps.also_read_by("claude", "user"), ["kilo"])
        self.assertEqual(apps.also_read_by("kilo", "user"), [])
        self.assertEqual(apps.also_read_by("dsh", "project"), [])


class RunningInTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.home = Path(td.name) / "home"

    def at(self, *folder, env=None):
        return apps.running_in(self.home.joinpath(*folder, *UAS), env or {})

    def test_a_folder_only_one_app_reads(self):
        for folder, app in (((".claude", "plugins", "cache", "m", "p", "0.3.0", "skills"), "claude"),
                            ((".codex", "plugins", "cache", "m", "p", "skills"), "codex"),
                            ((".kilo", "skills"), "kilo"), ((".dsh", "skills"), "dsh"),
                            ((".gemini", "config", "skills"), "antigravity"),
                            ((".gemini", "config", "plugins", "x", "skills"), "antigravity")):
            got = self.at(*folder)
            self.assertEqual((got["app"], got["how"]), (app, "folder"), folder)

    def test_the_folder_beats_marks_left_by_a_parent_app(self):
        # Claude Code started the Codex CLI: its own mark is still in the environment
        got = self.at(".codex", "plugins", "cache", "m", "p", "skills", env={"CLAUDECODE": "1"})
        self.assertEqual(got["app"], "codex")

    def test_marks_of_the_environment(self):
        for name, app in (("CLAUDECODE", "claude"), ("CODEX_THREAD_ID", "codex"), ("KILO_PID", "kilo"),
                          ("DSH_SHELL", "dsh"), ("ANTIGRAVITY_CONVERSATION_ID", "antigravity"),
                          ("ANTIGRAVITY_AGENT", "antigravity")):
            got = self.at("work", "UltimateAISkill", env={name: "1"})
            self.assertEqual((got["app"], got["how"]), (app, "environment"), name)

    def test_an_empty_mark_is_no_mark(self):
        self.assertIsNone(self.at("work", env={"CLAUDECODE": ""})["app"])

    def test_the_shared_folder_needs_a_mark(self):
        got = self.at(".agents", "skills")
        self.assertEqual((got["app"], got["how"]), (None, None))
        self.assertEqual(got["possible"], ["codex", "kilo", "dsh", "antigravity"])
        got = self.at(".agents", "skills", env={"DSH_SHELL": "1"})
        self.assertEqual((got["app"], got["how"]), ("dsh", "folder and environment"))

    def test_a_mark_of_an_app_that_does_not_read_the_folder_is_not_believed(self):
        got = self.at(".agents", "skills", env={"CLAUDECODE": "1"})
        self.assertIsNone(got["app"])
        self.assertEqual(got["possible"], ["codex", "kilo", "dsh", "antigravity"])

    def test_the_claude_skills_folder(self):
        self.assertEqual(self.at(".claude", "skills", env={"CLAUDECODE": "1"})["app"], "claude")
        self.assertEqual(self.at(".claude", "skills", env={"KILO_PID": "77"})["app"], "kilo")
        self.assertEqual(self.at(".claude", "skills")["possible"], ["claude", "kilo"])

    def test_two_marks_and_no_telling_folder(self):
        got = self.at("work", env={"CLAUDECODE": "1", "CODEX_THREAD_ID": "x"})
        self.assertIsNone(got["app"])
        self.assertEqual(got["possible"], ["claude", "codex"])

    def test_nothing_known(self):
        got = self.at("work")
        self.assertEqual(got, {"app": None, "how": None, "possible": list(apps.IDS)})

    def test_a_folder_of_the_same_name_higher_up_does_not_count(self):
        # a project kept under ~/.claude/... : the nearest folder decides
        self.assertEqual(self.at(".claude", "work", "proj", ".kilo", "skills")["app"], "kilo")


class FitTest(unittest.TestCase):
    def test_a_skill_fits_every_app(self):
        self.assertEqual(apps.fits("skill", []), list(apps.IDS))

    def test_a_plugin_fits_by_its_format(self):
        self.assertEqual(apps.fits("plugin", ["claude"]), ["claude", "codex", "antigravity"])
        self.assertEqual(apps.fits("plugin", ["codex"]), ["codex"])
        self.assertEqual(apps.fits("plugin", ["antigravity"]), ["antigravity"])
        self.assertEqual(apps.fits("plugin", ["dsh"]), ["dsh"])
        self.assertEqual(apps.fits("plugin", ["codex", "antigravity"]), ["codex", "antigravity"])

    def test_a_plugin_of_unknown_format_is_a_claude_plugin(self):
        # every marketplace and catalog read before 0.3.0 lists Claude Code plugins
        self.assertEqual(apps.fits("plugin", []), ["claude", "codex", "antigravity"])
        self.assertEqual(apps.fits("plugin", ["strange"]), ["claude", "codex", "antigravity"])


if __name__ == "__main__":
    unittest.main()
