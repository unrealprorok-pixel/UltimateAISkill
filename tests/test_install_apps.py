"""Installing skills into Kilo Code, DeepSeek Harness and Antigravity, next to Claude Code and Codex."""
import json
import os
import unittest
from unittest import mock

from tests.helpers import YES, FakeRunner, load_cli, run_cli_inproc
from tests.test_install_skill import CLAUDE, CODEX, _Base, skill_md

from uaslib import apps, installer  # noqa: E402  (tests.test_install_skill put the scripts folder on the path)
from uaslib.installer import InstallTarget, detect_apps, uninstall_skill  # noqa: E402

KILO, DSH, ANTIGRAVITY = (InstallTarget(a, "user") for a in ("kilo", "dsh", "antigravity"))
FOLDERS = {"kilo": ".kilo/skills", "dsh": ".dsh/skills", "antigravity": ".gemini/config/skills"}


class NewAppsTest(_Base):
    def test_each_app_gets_its_own_copy(self):
        res = self.install(self.make_q(), [KILO, DSH, ANTIGRAVITY])
        for app, folder in FOLDERS.items():
            self.assertTrue((self.home / folder / "xl/notes/usage.md").exists(), app)
            self.assertEqual(self.leftovers(self.home / folder), [])
        self.assertEqual([i["app"] for i in res["installed"]], list(FOLDERS))
        self.assertEqual([i["hint"] for i in res["installed"]], [apps.get(a).hint for a in FOLDERS])
        self.assertEqual([t["app"] for t in self.L.get("xl").targets], list(FOLDERS))
        self.assertFalse((self.home / ".agents").exists())

    def test_project_folders(self):
        proj = self.tmp / "proj"
        proj.mkdir()
        self.install(self.make_q(), [InstallTarget(a, "project", proj) for a in ("kilo", "dsh")])
        for folder in (".kilo/skills", ".dsh/skills"):
            self.assertTrue((proj / folder / "xl/SKILL.md").exists(), folder)
        self.assertFalse((proj / ".agents").exists())
        self.assertEqual(len(self.L.entries()), 1)  # the ledger reads back

    def test_kilo_and_harness_see_the_project_folder_of_antigravity(self):
        """1.1: in a project both read .agents/skills too, where Antigravity's copy goes: one of their own would
        show the skill twice."""
        proj = self.tmp / "proj"
        proj.mkdir()
        res = self.install(self.make_q(), [InstallTarget(a, "project", proj) for a in ("kilo", "dsh", "antigravity")])
        self.assertTrue((proj / ".agents/skills/xl/SKILL.md").exists())
        self.assertFalse((proj / ".kilo").exists())
        self.assertFalse((proj / ".dsh").exists())
        self.assertEqual([(s["app"], s["seen_via"]) for s in res["skipped"]], [("kilo", "antigravity"),
                                                                              ("dsh", "antigravity")])
        self.assertEqual([i["app"] for i in res["installed"]], ["antigravity"])

    def test_the_result_names_the_apps_that_see_the_same_folder(self):
        res = self.install(self.make_q(), [CLAUDE, CODEX, ANTIGRAVITY])
        self.assertEqual([i["also_seen_by"] for i in res["installed"]], [["kilo"], ["kilo", "dsh"], []])

    def test_two_apps_with_one_project_folder_share_one_copy(self):
        proj = self.tmp / "proj"
        proj.mkdir()
        both = [InstallTarget("codex", "project", proj), InstallTarget("antigravity", "project", proj)]
        res = self.install(self.make_q(), both)
        self.assertEqual([i["app"] for i in res["installed"]], ["codex"])
        self.assertIn("antigravity", res["installed"][0]["also_seen_by"])
        self.assertEqual(len(self.L.get("xl").targets), 1)

    def test_an_app_that_sees_the_copy_already_is_told_so(self):
        proj = self.tmp / "proj"
        proj.mkdir()
        qid = self.make_q()
        self.install(qid, [InstallTarget("codex", "project", proj)])
        e = self.refused("shared_folder", self.install, qid, [InstallTarget("antigravity", "project", proj)])
        self.assertIn("codex", e.message)

    def test_uninstall(self):
        self.install(self.make_q(), [KILO, DSH, ANTIGRAVITY])
        res = uninstall_skill("xl", ledger=self.L)
        self.assertEqual([r["app"] for r in res["removed"]], list(FOLDERS))
        for folder in FOLDERS.values():
            self.assertFalse((self.home / folder / "xl").exists())
            self.assertTrue((self.home / folder).is_dir())  # only the skill's own folder goes
        self.assertEqual(self.L.entries(), [])

    def test_a_failed_install_leaves_no_new_folders(self):
        qid = self.make_q()
        with mock.patch.object(installer, "_swap_in", side_effect=OSError("disk")):
            with self.assertRaises(OSError):
                self.install(qid, [ANTIGRAVITY, KILO])
        self.assertFalse((self.home / ".gemini").exists())
        self.assertFalse((self.home / ".kilo").exists())

    def test_a_foreign_skill_is_not_overwritten(self):
        mine = self.home / ".gemini/config/skills/xl"
        mine.mkdir(parents=True)
        (mine / "SKILL.md").write_bytes(b"mine")
        self.refused("name_conflict", self.install, self.make_q(), [ANTIGRAVITY])
        self.assertEqual((mine / "SKILL.md").read_bytes(), b"mine")

    def test_a_file_in_place_of_the_app_folder(self):
        (self.home / ".gemini").write_bytes(b"x")
        self.refused("unsafe_path", self.install, self.make_q(), [ANTIGRAVITY])

    def test_a_linked_app_folder_is_used(self):  # R25a: the user's own dotfiles
        real = self.tmp / "dotfiles"
        real.mkdir()
        self.link(self.home / ".gemini", real)
        self.install(self.make_q(), [ANTIGRAVITY])
        self.assertTrue((real / "config/skills/xl/SKILL.md").exists())
        uninstall_skill("xl", ledger=self.L)
        self.assertFalse((real / "config/skills/xl").exists())

    def test_a_tampered_ledger_path_is_corrupt(self):
        self.install(self.make_q(), [ANTIGRAVITY])
        victim = self.home / "other" / "skills" / "xl"
        victim.mkdir(parents=True)
        for path in (victim, self.home / ".gemini/skills/xl", self.home / "config/skills/xl"):
            data = json.loads(self.L.path.read_text("utf-8"))
            data["entries"][0]["targets"][0].update(path=str(path), real_path=str(path))
            self.L.path.write_bytes(json.dumps(data).encode("utf-8"))
            self.refused("ledger_corrupt", uninstall_skill, "xl", ledger=self.L)
        self.assertTrue(victim.is_dir())


class DetectTest(_Base):
    def test_all_five_are_looked_for(self):
        for folder in (".config/kilo", ".dsh", ".gemini/antigravity"):
            (self.home / folder).mkdir(parents=True)
        got = detect_apps(FakeRunner())
        self.assertEqual(list(got), list(apps.IDS))
        self.assertEqual([a for a in got if got[a]["found"]], ["kilo", "dsh", "antigravity"])
        self.assertEqual(got["antigravity"]["skills_dir"], str(self.home / ".gemini" / "config" / "skills"))

    def test_the_old_gemini_cli_alone_is_not_antigravity(self):
        (self.home / ".gemini").mkdir()
        self.assertFalse(detect_apps(FakeRunner())["antigravity"]["found"])

    def test_a_moved_deepseek_home_is_reported(self):  # skills in ~/.dsh would not be seen there
        with mock.patch.dict(os.environ, {"DSH_HOME": str(self.tmp / "elsewhere")}):
            self.assertIn("elsewhere", detect_apps(FakeRunner())["dsh"]["warning"])
        with mock.patch.dict(os.environ, {"DSH_HOME": str(self.home / ".dsh")}):
            self.assertNotIn("warning", detect_apps(FakeRunner())["dsh"])


class CliTest(_Base):
    def setUp(self):
        super().setUp()
        self.cli = load_cli()
        for name in {m for a in apps.IDS for m in apps.get(a).marks}:
            os.environ.pop(name, None)  # the test run itself may be started by one of the apps (restored after)

    def run_cli(self, *argv):
        with mock.patch.object(self.cli, "_runner", lambda: FakeRunner()):
            return run_cli_inproc(self.cli, list(argv))

    def test_install_takes_a_list_of_apps(self):
        code, out = self.run_cli("install", self.make_q(), "--target", "kilo,deepseek", *YES)
        self.assertEqual(code, 0, out)
        self.assertEqual([i["app"] for i in out["installed"]], ["kilo", "dsh"])

    def test_an_experimental_app_is_named_in_the_result(self):
        code, out = self.run_cli("install", self.make_q(), "--target", "claude,antigravity", *YES)
        self.assertEqual((code, len(out["warnings"])), (0, 1), out)
        self.assertIn("Antigravity is experimental", out["warnings"][0])
        code, out = self.run_cli("install", self.make_q(), "--target", "kilo,dsh", *YES)
        self.assertNotIn("warnings", out)
        self.assertEqual([a for a, info in self.run_cli("doctor")[1]["apps"].items() if info.get("experimental")],
                         ["antigravity"])

    def test_an_unknown_app_is_a_usage_error(self):
        code, out = self.run_cli("install", self.make_q(), "--target", "cursor")
        self.assertEqual((code, out["error"]["code"]), (1, "usage"))
        self.assertIn("antigravity", out["error"]["message"])

    def test_doctor_says_which_app_runs_it(self):
        with mock.patch.dict(os.environ, {"KILO_PID": "5"}):
            code, out = self.run_cli("doctor")
        self.assertEqual((code, out["running_in"]["app"]), (0, "kilo"))
        code, out = self.run_cli("doctor")
        self.assertIsNone(out["running_in"]["app"])
        self.assertEqual(list(out["apps"]), list(apps.IDS))


if __name__ == "__main__":
    unittest.main()
