"""Plugins in Antigravity (``agy plugin install <folder>``), and the apps that take no plugins."""
import json
import os
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import FakeRunner, make_tree
from tests.test_install_plugin import CLAUDE, LIST_C, _Base, plugin_files

from uaslib import procrun  # noqa: E402  (tests.test_install_plugin put the scripts folder on the path)
from uaslib.installer import InstallTarget, install  # noqa: E402
from uaslib.models import RepoRef  # noqa: E402
from uaslib.plugin_installer import confirm_from_apps, uninstall_plugin  # noqa: E402

ANTIGRAVITY = InstallTarget("antigravity", "user")
KILO, DSH = InstallTarget("kilo", "user"), InstallTarget("dsh", "user")
AGY = {"agy": "/opt/agy", "claude": "/usr/bin/claude"}


class AntigravityPluginTest(_Base):
    def agy(self, *argv):
        return ["agy", "plugin"] + [str(a) for a in argv]

    def theirs(self, name="xl"):
        return self.home / ".gemini" / "config" / "plugins" / name

    def test_the_checked_copy_is_installed_from_its_folder(self):
        res = self.install(self.make_q(), [ANTIGRAVITY], FakeRunner(found=AGY))
        self.assertEqual(self.runner.calls, [self.agy("install", self.dest)])
        self.assertTrue((self.dest / ".claude-plugin/plugin.json").exists())
        self.assertEqual([(i["app"], i["plugin"]) for i in res["installed"]], [("antigravity", "xl")])
        self.assertIn("Antigravity", res["installed"][0]["hint"])
        self.assertEqual((res["errors"], res["manual_commands"]), ([], []))
        self.assertEqual(self.statuses(), {("antigravity", "user"): "installed"})

    def test_together_with_claude_code(self):
        res = self.install(self.make_q(), [CLAUDE, ANTIGRAVITY], FakeRunner(found=AGY))
        self.assertEqual([i["app"] for i in res["installed"]], ["claude", "antigravity"])
        self.assertIn(self.agy("install", self.dest), self.runner.calls)

    def test_without_agy_the_user_gets_the_command(self):
        res = self.install(self.make_q(), [ANTIGRAVITY], FakeRunner())
        self.assertEqual([m["argv"] for m in res["manual_commands"]], [self.agy("install", self.dest)])
        self.assertEqual(res["errors"][0]["reason"], "cli_not_found")
        self.assertEqual(self.statuses(), {("antigravity", "user"): "manual_pending"})

    def test_a_failed_command_is_given_to_the_user(self):
        runner = FakeRunner(found=AGY, results={tuple(self.agy("install", self.dest)): (1, "", "Error: no")})
        res = self.install(self.make_q(), [ANTIGRAVITY], runner)
        self.assertEqual((res["installed"], res["errors"][0]["reason"]), ([], "command_failed"))
        self.assertEqual(self.statuses(), {("antigravity", "user"): "manual_pending"})

    def test_a_plugin_of_the_same_name_that_is_not_ours_is_never_replaced(self):
        # agy replaces it without a word (checked with agy 1.5.29), files the user added included
        make_tree(self.theirs(), {"plugin.json": "{}", "mine.txt": "mine"})
        runner = FakeRunner(found=AGY)
        for targets in ([ANTIGRAVITY], [CLAUDE, ANTIGRAVITY]):
            e = self.refused("name_conflict", self.install, self.make_q(), targets, runner, replace=True)
            self.assertIn(str(self.theirs()), e.message)
        self.assertEqual(runner.calls, [])
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.L.entries(), [])

    def test_our_own_plugin_is_replaced_on_request(self):
        self.install(self.make_q(), [ANTIGRAVITY], FakeRunner(found=AGY))
        make_tree(self.theirs(), {"plugin.json": "{}"})
        self.refused("exists_use_replace", self.install, self.v2(), [ANTIGRAVITY], FakeRunner(found=AGY))
        res = self.install(self.v2(), [ANTIGRAVITY], FakeRunner(found=AGY), replace=True)
        self.assertEqual(self.runner.calls, [self.agy("install", self.dest)])
        self.assertTrue(res["installed"][0]["replaced"])

    def test_a_project_install_is_refused(self):
        self.refused("bad_scope", self.install, self.make_q(), [InstallTarget("antigravity", "project", self.home)],
                     FakeRunner(found=AGY))

    def test_an_official_plugin_of_anthropic_goes_in_as_the_checked_copy(self):
        qid = self.make_q(official=True, repo=RepoRef("anthropics", "claude-plugins-official", None, "plugins/xl"))
        self.install(qid, [ANTIGRAVITY], FakeRunner(found=AGY))
        self.assertEqual(self.runner.calls, [self.agy("install", self.dest)])

    def test_uninstall(self):
        self.install(self.make_q(), [ANTIGRAVITY], FakeRunner(found=AGY))
        runner = FakeRunner(found=AGY)
        res = uninstall_plugin("xl", runner=runner, ledger=self.L)
        self.assertEqual(runner.calls[0], self.agy("uninstall", "xl"))
        self.assertEqual([r["app"] for r in res["removed"]], ["antigravity"])
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.L.entries(), [])

    def test_what_the_user_installed_by_hand_is_confirmed(self):
        self.install(self.make_q(), [ANTIGRAVITY], FakeRunner())
        confirm_from_apps(self.L)
        self.assertEqual(self.statuses(), {("antigravity", "user"): "manual_pending"})
        make_tree(self.home / ".gemini/config", {"import_manifest.json": json.dumps(
            {"imports": [{"name": "xl", "source": "claude-code"}]}), "plugins/xl/plugin.json": "{}"})
        confirm_from_apps(self.L)
        self.assertEqual(self.statuses(), {("antigravity", "user"): "installed"})

    def test_a_broken_record_confirms_nothing(self):
        self.install(self.make_q(), [ANTIGRAVITY], FakeRunner())
        for text in ("[", "[]", '{"imports": 5}', '{"imports": [5, {"name": ["xl"]}]}'):
            make_tree(self.home / ".gemini/config", {"import_manifest.json": text, "plugins/xl/plugin.json": "{}"})
            confirm_from_apps(self.L)
            self.assertEqual(self.statuses(), {("antigravity", "user"): "manual_pending"}, text)


class NoPluginsTest(_Base):
    """Kilo Code and DeepSeek Harness take skills only."""

    def test_refused_with_the_skills_inside(self):
        files = dict(plugin_files(), **{"skills/two/SKILL.md": "---\nname: two\ndescription: d\n---\n"})
        for targets in ([KILO], [CLAUDE, DSH]):
            qid = self.make_q(files, repo=RepoRef("o", "r", None, "plugins/xl"))
            e = self.refused("plugin_not_for_app", self.install, qid, targets)
            self.assertEqual(e.extra["skills"], ["skills/two", "skills/xl"])
            self.assertEqual(e.extra["links"][0], "https://github.com/o/r/tree/%s/plugins/xl/skills/two" % ("1" * 40))
            self.assertEqual(self.runner.calls, [])
        self.assertEqual(self.L.entries(), [])
        self.assertIn(LIST_C[0], AGY)

    def test_a_plugin_without_skills(self):
        files = {".claude-plugin/plugin.json": '{"name": "xl"}', "commands/a.md": "Do it."}
        e = self.refused("plugin_not_for_app", self.install, self.make_q(files), [KILO])
        self.assertEqual((e.extra["skills"], e.extra["links"]), ([], []))

    def test_a_plugin_of_deepseek_harness_is_installed_by_the_harness(self):
        # it is an npm package: its own Plugins page installs it, from npm and not from the checked folder
        def go(package, more=None, **kw):
            qid = self.make_q(dict({"package.json": package}, **(more or {})), kind="unknown", **kw)
            return self.refused("installed_by_dsh", install, qid, [DSH], replace=False, override_red=None,
                                runner=FakeRunner(), ledger=self.L)
        e = go('{"name": "@o/dsh-note", "version": "1.2.0", "dsh": {"entry": "x.js"}}')
        self.assertEqual((e.extra["npm_package"], e.extra["version"], e.extra["skills"]), ("@o/dsh-note", "1.2.0", []))
        self.assertIn("npm", e.message)
        e = go('{"name": "dsh-note", "engines": {"dsh": ">=0.2"}}', {"skills/one/SKILL.md": "---\nname: one\n---\n"},
               repo=RepoRef("o", "r", None, "plugins/xl"))
        self.assertEqual((e.extra["npm_package"], e.extra["version"], e.extra["skills"]), ("dsh-note", None, ["skills/one"]))
        self.assertEqual(e.extra["links"], ["https://github.com/o/r/tree/%s/plugins/xl/skills/one" % ("1" * 40)])
        # a name or a version that is not one is not repeated: the agent could run it
        e = go('{"name": "x; rm -rf ~", "version": "$(id)", "dsh": {}}')
        self.assertEqual((e.extra["npm_package"], e.extra["version"]), (None, None))
        self.assertEqual(self.L.entries(), [])

    def test_a_plugin_for_both_goes_to_claude_code_as_usual(self):
        files = dict(plugin_files(), **{"package.json": '{"name": "xl", "dsh": {}}'})
        for targets in ([DSH], [CLAUDE, DSH]):
            self.refused("installed_by_dsh", install, self.make_q(files), targets, replace=False, override_red=None,
                         runner=FakeRunner(), ledger=self.L)
        res = install(self.make_q(files), [CLAUDE], replace=False, override_red=None, runner=FakeRunner(found=AGY),
                      ledger=self.L)
        self.assertEqual([i["app"] for i in res["installed"]], ["claude"])

    def test_another_npm_package_is_not_taken_for_one(self):
        for package in ('{"name": "x"}', "[", "[]", '{"name": "x", "dsh": true}', '{"name": "x", "engines": {"node": "20"}}',
                        '{"name": "x", "engines": 5}'):
            qid = self.make_q({"package.json": package}, kind="unknown")
            self.refused("not_installable", install, qid, [DSH], replace=False, override_red=None,
                         runner=FakeRunner(), ledger=self.L)

    def test_antigravity_does_not_load_a_plugin_made_for_codex_only(self):
        # agy 1.5.29: "no plugin.json found at the plugin root"
        files = {".codex-plugin/plugin.json": '{"name": "xl"}', "skills/one/SKILL.md": "---\nname: one\n---\n"}
        e = self.refused("plugin_not_for_app", self.install, self.make_q(files), [ANTIGRAVITY], FakeRunner(found=AGY))
        self.assertEqual(e.extra["skills"], ["skills/one"])
        self.assertIn("Codex", e.message)
        self.assertEqual(self.runner.calls, [])

    def test_a_plugin_of_another_app_in_claude_code_comes_with_a_warning(self):
        # Claude Code 2 takes it from a marketplace and loads the parts in its own places (checked)
        files = {"gemini-extension.json": '{"name": "xl"}', "skills/one/SKILL.md": "---\nname: one\n---\n"}
        res = self.install(self.make_q(files), [CLAUDE], FakeRunner(found=AGY))
        self.assertEqual([i["app"] for i in res["installed"]], ["claude"])
        self.assertIn("made for Antigravity", res["warnings"][0])
        res = self.install(self.make_q(plugin_files("yy")), [CLAUDE], FakeRunner(found=AGY))
        self.assertNotIn("warnings", res)

    def test_a_skill_with_only_a_plugin_manifest_is_installed_as_a_skill(self):
        files = {".claude-plugin/plugin.json": '{"name": "xl"}',
                 "SKILL.md": "---\nname: xl\ndescription: d\n---\nBody\n"}
        res = install(self.make_q(files), [KILO, DSH, ANTIGRAVITY], replace=False, override_red=None,
                      runner=FakeRunner(), ledger=self.L)
        self.assertTrue(res["installed_as_skill"])
        self.assertTrue((self.home / ".kilo/skills/xl/SKILL.md").exists())


class FindAgyTest(unittest.TestCase):
    """Antigravity does not put ``agy`` on PATH on Windows: it is looked for in its own folder too."""

    def test_its_own_folder_after_path(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / ".gemini" / "bin" / ("agy.exe" if os.name == "nt" else "agy")
            exe.parent.mkdir(parents=True)
            with mock.patch.dict(os.environ, {"PATH": ""}), \
                    mock.patch.object(procrun.Path, "home", staticmethod(lambda: Path(td))):
                self.assertIsNone(procrun.find_program("agy"))
                exe.write_bytes(b"MZ")
                exe.chmod(0o755)
                self.assertEqual(procrun.find_program("agy"), str(exe))
                self.assertIsNone(procrun.find_program("kilo"))


if __name__ == "__main__":
    unittest.main()
