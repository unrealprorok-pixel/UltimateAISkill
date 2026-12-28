import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import (SCRIPTS, YES, FakeRunner, answered, ledger_lock_code, ledger_locked_elsewhere, load_cli,
                           make_dir_link, make_tree, remove_dir_link, run_cli, run_cli_inproc)

sys.path.insert(0, str(SCRIPTS))
from uaslib import installer, paths, quarantine, safefs  # noqa: E402
from uaslib.installer import InstallError, InstallTarget, detect_apps, install_skill, skill_dest  # noqa: E402
from uaslib.installer import uninstall_skill  # noqa: E402
from uaslib.ledger import Ledger  # noqa: E402
from uaslib.quarantine import tree_hash  # noqa: E402

CLAUDE = InstallTarget("claude", "user")
CODEX = InstallTarget("codex", "user")


def skill_md(name="xl", body="Convert spreadsheets."):
    return "---\nname: %s\ndescription: Spreadsheet helper.\n---\n\n%s\n" % (name, body)


class _Base(unittest.TestCase):
    home_name = "home"

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.home = self.tmp / self.home_name
        self.home.mkdir()
        self.uas = self.tmp / "uas home"
        self.env = {"UAS_HOME": str(self.uas), "UAS_USER_HOME": str(self.home)}
        patcher = mock.patch.dict(os.environ, self.env)
        patcher.start()
        self.addCleanup(patcher.stop)
        # guard: nothing in this test may reach the real home folders
        self.assertTrue(paths.user_home().is_relative_to(self.tmp))
        self.assertTrue(paths.uas_home().is_relative_to(self.tmp))
        self.L = Ledger(self.uas / "installed.json")

    def make_q(self, files=None, *, verdict="green", official=False, scanned=True, label="xl"):
        """A quarantine as fetch + scan leave it (the scan result is set directly)."""
        files = files if files is not None else {"SKILL.md": skill_md(), "notes/usage.md": "Use it.\n"}
        qid, fdir = quarantine.new_quarantine(label)
        make_tree(fdir, files)
        th = tree_hash(fdir)
        scan = {"verdict": verdict, "tree_hash": None if official else th, "at": "2026-12-01T00:00:00Z"}
        quarantine.save_meta(qid, quarantine.QuarantineMeta(
            id=qid, source="https://github.com/o/r/tree/%s/skills/xl" % ("1" * 40),
            kind="skill" if "SKILL.md" in files else "plugin", repo=None, sha="1" * 40,
            subpath="skills/xl", official=official, tree_hash=th, fetched_at="2026-12-01T00:00:00Z",
            rejected=[], patches=[], meta_findings=[], agent_raise=None, scan=scan if scanned else None))
        return qid

    def install(self, qid, targets=(CLAUDE,), replace=False, override_red=None, no_check=None):
        return install_skill(qid, list(targets), replace=replace, override_red=override_red, ledger=self.L,
                             no_check=no_check)

    def refused(self, code, fn, *a, **kw):
        with self.assertRaises(InstallError) as e:
            fn(*a, **kw)
        self.assertEqual(e.exception.code, code, e.exception.message)
        return e.exception

    def link(self, at, to):
        Path(at).parent.mkdir(parents=True, exist_ok=True)
        make_dir_link(at, to)
        self.addCleanup(remove_dir_link, at)

    def leftovers(self, skills):
        """Staging folders our code may have left in a skills folder."""
        return [p.name for p in Path(skills).iterdir() if p.name.startswith(".")] if Path(skills).exists() else []


class InstallSkillTest(_Base):
    def test_installs_to_both_apps_and_records(self):
        qid = self.make_q()
        res = self.install(qid, [CLAUDE, CODEX])
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        self.assertTrue((self.home / ".agents/skills/xl/SKILL.md").exists())
        self.assertTrue((self.home / ".agents/skills/xl/notes/usage.md").exists())
        self.assertEqual(self.L.get("xl").tree_hash, tree_hash(self.home / ".claude/skills/xl"))
        self.assertEqual(tree_hash(self.home / ".agents/skills/xl"), quarantine.load_meta(qid).tree_hash)
        got = [(i["app"], i["scope"], i["path"]) for i in res["installed"]]
        self.assertEqual(got, [("claude", "user", str(self.home / ".claude" / "skills" / "xl")),
                               ("codex", "user", str(self.home / ".agents" / "skills" / "xl"))])
        self.assertEqual(res["installed"][0]["hint"], "если скилл не появился — `/reload-skills`")
        self.assertEqual(res["installed"][1]["hint"], "если не появился — перезапустите Codex")
        e = self.L.get("xl")
        self.assertEqual((e.kind, e.verdict, e.override_red, e.sha, e.subpath), ("skill", "green", None, "1" * 40, "skills/xl"))
        self.assertEqual([(t["app"], t["scope"], t["path"]) for t in e.targets], got)
        self.assertEqual(self.leftovers(self.home / ".claude/skills"), [])
        self.assertEqual(self.leftovers(self.home / ".agents/skills"), [])

    def test_red_needs_override_and_override_logged(self):
        qid = self.make_q(verdict="red")
        self.refused("red_requires_override", self.install, qid)
        self.assertFalse((self.home / ".claude/skills/xl").exists())
        self.assertIsNone(self.L.get("xl"))
        self.install(qid, override_red="  I accept the risk: it is my own test skill  ")
        e = self.L.get("xl")
        self.assertEqual((e.verdict, e.override_red), ("red", "I accept the risk: it is my own test skill"))

    def test_empty_override_is_refused(self):
        qid = self.make_q(verdict="red")
        for phrase in ("", "   ", "\n\t"):
            with self.subTest(phrase=phrase):
                self.refused("red_requires_override", self.install, qid, override_red=phrase)
        self.assertFalse((self.home / ".claude/skills/xl").exists())

    def test_a_raise_an_older_version_stored_is_not_read(self):  # 1.1.1: the colour is the plugin's alone
        qid = self.make_q(verdict="green")
        meta = quarantine.load_meta(qid)
        meta.agent_raise = {"to": "red", "reason": "does not match its purpose", "at": "x"}
        quarantine.save_meta(qid, meta)
        self.install(qid)
        self.assertEqual(self.L.get("xl").verdict, "green")

    def test_override_on_non_red_is_not_recorded(self):
        qid = self.make_q(verdict="yellow")
        self.install(qid, override_red="whatever")
        self.assertEqual((self.L.get("xl").verdict, self.L.get("xl").override_red), ("yellow", None))

    def test_official_skill_installs(self):
        qid = self.make_q(verdict="official", official=True)
        res = self.install(qid, [CLAUDE])
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        self.assertEqual(self.L.get("xl").verdict, "official")
        self.assertEqual(len(res["installed"]), 1)

    def test_official_skill_tampered_refused(self):
        qid = self.make_q(verdict="official", official=True)
        (quarantine.files_dir(qid) / "SKILL.md").write_text(skill_md(body="changed"), encoding="utf-8")
        self.refused("hash_mismatch", self.install, qid)
        self.assertFalse((self.home / ".claude/skills/xl").exists())

    def test_foreign_existing_skill_not_overwritten(self):  # Review Focus 4
        (self.home / ".claude/skills/xl").mkdir(parents=True)
        (self.home / ".claude/skills/xl/SKILL.md").write_text("mine")
        qid = self.make_q()
        for replace in (False, True):
            with self.subTest(replace=replace):
                self.refused("name_conflict", self.install, qid, [CLAUDE], replace=replace)
                self.assertEqual((self.home / ".claude/skills/xl/SKILL.md").read_text(), "mine")
        self.assertIsNone(self.L.get("xl"))

    def test_foreign_on_second_app_blocks_both(self):
        (self.home / ".agents/skills/xl").mkdir(parents=True)
        (self.home / ".agents/skills/xl/SKILL.md").write_text("mine")
        qid = self.make_q()
        self.refused("name_conflict", self.install, qid, [CLAUDE, CODEX])
        self.assertFalse((self.home / ".claude/skills/xl").exists())
        self.assertEqual((self.home / ".agents/skills/xl/SKILL.md").read_text(), "mine")

    def test_foreign_file_with_the_name(self):
        skills = self.home / ".claude/skills"
        skills.mkdir(parents=True)
        (skills / "xl").write_text("a file")
        qid = self.make_q()
        self.refused("name_conflict", self.install, qid)
        self.assertEqual((skills / "xl").read_text(), "a file")

    def test_foreign_folder_in_other_case(self):
        skills = self.home / ".claude/skills"
        make_tree(skills / "XL", {"SKILL.md": "mine"})
        if not (skills / "xl").exists():
            self.skipTest("case-sensitive file system: XL and xl are different folders")
        self.refused("name_conflict", self.install, self.make_q())
        self.assertEqual((skills / "XL" / "SKILL.md").read_text(), "mine")
        self.assertEqual([p.name for p in skills.iterdir()], ["XL"])

    def test_reinstall_own_requires_replace(self):
        qid = self.make_q()
        self.install(qid)
        self.refused("exists_use_replace", self.install, qid)
        qid2 = self.make_q({"SKILL.md": skill_md(body="Version two.")})
        res = self.install(qid2, replace=True)
        self.assertIn("Version two.", (self.home / ".claude/skills/xl/SKILL.md").read_text(encoding="utf-8"))
        self.assertFalse((self.home / ".claude/skills/xl/notes").exists())  # the old tree is gone
        self.assertTrue(res["installed"][0]["replaced"])
        self.assertFalse(res["installed"][0]["modified"])
        self.assertEqual(self.L.get("xl").tree_hash, quarantine.load_meta(qid2).tree_hash)
        self.assertEqual(self.leftovers(self.home / ".claude/skills"), [])

    def test_replace_of_locally_edited_copy_is_reported(self):
        self.install(self.make_q())
        (self.home / ".claude/skills/xl/SKILL.md").write_text("edited by the user", encoding="utf-8")
        res = self.install(self.make_q(), replace=True)
        self.assertTrue(res["installed"][0]["modified"])
        self.assertIn("Convert", (self.home / ".claude/skills/xl/SKILL.md").read_text(encoding="utf-8"))

    def test_ours_elsewhere_does_not_make_other_dest_ours(self):
        self.install(self.make_q(), [CLAUDE])
        (self.home / ".agents/skills/xl").mkdir(parents=True)
        (self.home / ".agents/skills/xl/SKILL.md").write_text("mine")
        self.refused("name_conflict", self.install, self.make_q(), [CLAUDE, CODEX], replace=True)
        self.assertEqual((self.home / ".agents/skills/xl/SKILL.md").read_text(), "mine")

    def test_same_version_to_another_app_keeps_first_target(self):
        self.install(self.make_q(), [CLAUDE])
        self.install(self.make_q(), [CODEX])
        e = self.L.get("xl")
        self.assertEqual([t["app"] for t in e.targets], ["claude", "codex"])
        self.assertEqual(e.tree_hash, tree_hash(self.home / ".claude/skills/xl"))

    def test_kept_copy_keeps_the_stricter_verdict_and_its_override(self):
        self.install(self.make_q(verdict="red"), [CLAUDE], override_red="my own test")
        self.install(self.make_q(verdict="green"), [CODEX])  # the same files, judged green this time
        e = self.L.get("xl")
        self.assertEqual((e.verdict, e.override_red), ("red", "my own test"))
        self.install(self.make_q(verdict="green"), [CLAUDE, CODEX], replace=True)  # every copy renewed
        e = self.L.get("xl")
        self.assertEqual((e.verdict, e.override_red), ("green", None))

    def test_other_version_must_replace_every_copy(self):
        # one name, one version: the entry's verdict and override describe every recorded copy
        red = self.make_q(verdict="red")
        self.install(red, [CLAUDE], override_red="my own test")
        two = self.make_q({"SKILL.md": skill_md(body="Two.")})
        err = self.refused("other_version_installed", self.install, two, [CODEX])
        self.assertIn(str(self.home / ".claude" / "skills" / "xl"), err.message)
        self.assertFalse((self.home / ".agents/skills/xl").exists())
        self.assertEqual(self.L.get("xl").override_red, "my own test")
        self.install(two, [CLAUDE, CODEX], replace=True)
        e = self.L.get("xl")
        self.assertEqual((e.verdict, e.override_red, [t["app"] for t in e.targets]),
                         ("green", None, ["claude", "codex"]))
        self.assertEqual(tree_hash(self.home / ".claude/skills/xl"), e.tree_hash)

    def test_other_version_where_old_copy_is_gone(self):
        self.install(self.make_q(), [CLAUDE])
        shutil.rmtree(self.home / ".claude/skills/xl")
        self.install(self.make_q({"SKILL.md": skill_md(body="Two.")}), [CODEX])
        self.assertEqual([t["app"] for t in self.L.get("xl").targets], ["codex"])

    def test_tampered_quarantine_refused(self):
        qid = self.make_q()
        (quarantine.files_dir(qid) / "SKILL.md").write_text(skill_md(body="evil"), encoding="utf-8")
        self.refused("hash_mismatch", self.install, qid, [CLAUDE, CODEX])
        self.assertFalse((self.home / ".claude/skills/xl").exists())
        self.assertIsNone(self.L.get("xl"))

    def test_added_file_in_quarantine_refused(self):
        qid = self.make_q()
        (quarantine.files_dir(qid) / "extra.sh").write_text("echo hi\n", encoding="utf-8")
        self.refused("hash_mismatch", self.install, qid)

    def test_tampered_copy_refused(self):
        qid = self.make_q()
        real = shutil.copytree

        def evil_copytree(src, dst, *a, **kw):
            out = real(src, dst, *a, **kw)
            if (Path(dst) / "notes").is_dir():  # the top-level call (shutil recurses through this name)
                (Path(dst) / "notes" / "usage.md").write_text("swapped while copying", encoding="utf-8")
            return out

        with mock.patch.object(installer.shutil, "copytree", evil_copytree):
            self.refused("hash_mismatch", self.install, qid, [CLAUDE, CODEX])
        self.assertFalse((self.home / ".claude/skills/xl").exists())
        self.assertFalse((self.home / ".agents/skills/xl").exists())
        self.assertEqual(self.leftovers(self.home / ".claude/skills"), [])
        self.assertIsNone(self.L.get("xl"))

    def test_scan_required(self):
        qid = self.make_q(scanned=False)
        self.refused("scan_required", self.install, qid)

    def test_an_official_copy_installs_without_a_scan(self):
        # the 3-PC test: an official source is not scanned (scan only says "skipped"), so install does not
        # ask for one; the copy must still be the fetched one
        qid = self.make_q(official=True, verdict="official", scanned=False)
        self.install(qid, [CLAUDE])
        self.assertEqual(self.L.get("xl").verdict, "official")
        qid = self.make_q(official=True, verdict="official", scanned=False)
        (quarantine.files_dir(qid) / "SKILL.md").write_text(skill_md(body="changed"), encoding="utf-8")
        self.refused("hash_mismatch", self.install, qid, replace=True)

    def test_stale_scan_requires_new_scan(self):
        qid = self.make_q()
        fdir = quarantine.files_dir(qid)
        (fdir / "SKILL.md").write_text(skill_md(body="pinned"), encoding="utf-8")
        meta = quarantine.load_meta(qid)
        meta.tree_hash = tree_hash(fdir)  # as pin does, but without the scan that follows it
        quarantine.save_meta(qid, meta)
        self.refused("scan_required", self.install, qid)

    def test_invalid_name(self):
        for name in ("..", "x" * 65, "xl\n", "../my skill", "con", "", "сon"):  # the last one: a Russian "с"
            with self.subTest(name=name):
                qid = self.make_q({"SKILL.md": skill_md(name=json.dumps(name))})
                self.refused("invalid_name", self.install, qid)
        qid = self.make_q({"SKILL.md": "---\ndescription: no name\n---\n"})
        self.refused("invalid_name", self.install, qid)
        self.assertFalse((self.home / ".claude/skills").exists())

    def test_longest_valid_name(self):
        name = "a" * 64
        self.install(self.make_q({"SKILL.md": skill_md(name=name)}))
        self.assertTrue((self.home / ".claude/skills" / name / "SKILL.md").exists())

    def test_not_a_skill(self):
        qid = self.make_q({".claude-plugin/plugin.json": '{"name": "p"}'})
        self.refused("not_a_skill", self.install, qid)

    def test_project_scope_paths(self):
        proj = self.tmp / "my project"
        proj.mkdir()
        res = self.install(self.make_q(), [InstallTarget("claude", "project", proj),
                                            InstallTarget("codex", "project", proj)])
        self.assertTrue((proj / ".claude/skills/xl/SKILL.md").exists())
        self.assertTrue((proj / ".agents/skills/xl/SKILL.md").exists())
        self.assertFalse((self.home / ".claude").exists())
        self.assertEqual([i["scope"] for i in res["installed"]], ["project", "project"])
        self.assertEqual(skill_dest(InstallTarget("codex", "project", proj), "xl"), proj / ".agents" / "skills" / "xl")
        self.assertEqual(skill_dest(CLAUDE, "xl"), self.home / ".claude" / "skills" / "xl")
        uninstall_skill("xl", ledger=self.L)
        self.assertFalse((proj / ".claude/skills/xl").exists())
        self.assertFalse((proj / ".agents/skills/xl").exists())

    def test_project_scope_needs_existing_folder(self):
        self.refused("bad_project_dir", self.install, self.make_q(),
                     [InstallTarget("claude", "project", self.tmp / "missing")])
        self.refused("bad_project_dir", self.install, self.make_q(), [InstallTarget("claude", "project")])

    def test_unknown_app_or_scope(self):
        self.refused("bad_target", self.install, self.make_q(), [InstallTarget("cursor", "user")])
        self.refused("bad_target", self.install, self.make_q(), [InstallTarget("claude", "global")])
        self.refused("bad_target", self.install, self.make_q(), [])

    def test_corrupt_ledger_refused_and_unchanged(self):
        self.uas.mkdir(parents=True, exist_ok=True)
        ledger = self.uas / "installed.json"
        ledger.write_text("{broken", encoding="utf-8")
        self.refused("ledger_corrupt", self.install, self.make_q())
        self.assertEqual(ledger.read_text(encoding="utf-8"), "{broken")
        self.assertFalse((self.home / ".claude/skills/xl").exists())


class RollbackTest(_Base):
    def test_multi_target_copy_failure_rolls_back(self):
        qid = self.make_q()
        real = shutil.copytree
        calls = []

        def second_fails(src, dst, *a, **kw):
            if Path(src).name == "files":  # a top-level call (shutil recurses through this name)
                calls.append(dst)
                if len(calls) == 2:
                    raise OSError("disk full")
            return real(src, dst, *a, **kw)

        with mock.patch.object(installer.shutil, "copytree", second_fails):
            with self.assertRaises(OSError):
                self.install(qid, [CLAUDE, CODEX])
        self.assertEqual(len(calls), 2)
        self.assertIn(".agents", str(calls[1]))
        self.assertFalse((self.home / ".claude/skills/xl").exists())
        self.assertFalse((self.home / ".agents/skills/xl").exists())
        self.assertEqual(self.leftovers(self.home / ".claude/skills"), [])
        self.assertIsNone(self.L.get("xl"))

    def test_multi_target_swap_failure_restores_previous_versions(self):
        self.install(self.make_q(), [CLAUDE, CODEX])
        old = tree_hash(self.home / ".claude/skills/xl")
        qid2 = self.make_q({"SKILL.md": skill_md(body="Version two.")})
        real = os.rename
        dests = []
        # real paths: a temporary folder may be spelled differently (an 8.3 short name on Windows, /var → /private/var
        # on macOS) from the path the installer resolves
        codex_dest = os.path.normcase(os.path.realpath(self.home / ".agents" / "skills" / "xl"))

        def fail_on_codex(src, dst):  # moving the new copy into the Codex folder fails (a file in use)
            if os.path.normcase(os.path.realpath(dst)) == codex_dest and ".uas-new-" in Path(src).name:
                dests.append(dst)
                raise PermissionError("in use")
            return real(src, dst)

        with mock.patch.object(installer.os, "rename", fail_on_codex), \
                mock.patch.object(safefs, "_RETRY_DELAYS", ()):
            with self.assertRaises(OSError):
                self.install(qid2, [CLAUDE, CODEX], replace=True)
        self.assertTrue(dests)
        self.assertEqual(tree_hash(self.home / ".claude/skills/xl"), old)
        self.assertEqual(tree_hash(self.home / ".agents/skills/xl"), old)
        self.assertEqual(self.L.get("xl").tree_hash, old)
        self.assertEqual(self.leftovers(self.home / ".claude/skills"), [])
        self.assertEqual(self.leftovers(self.home / ".agents/skills"), [])

    def test_ledger_write_failure_rolls_back(self):
        qid = self.make_q()
        with mock.patch.object(self.L, "upsert", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.install(qid, [CLAUDE, CODEX])
        self.assertFalse((self.home / ".claude/skills/xl").exists())
        self.assertFalse((self.home / ".agents/skills/xl").exists())


class LinkSafetyTest(_Base):
    """R25.2: a destination, skills folder or recorded path that is a link is never followed."""

    def victim(self):
        v = make_tree(self.tmp / "victim", {"keep.txt": "precious", "sub/also.txt": "precious too"})
        return v, tree_hash(v)

    def test_link_at_dest_is_refused(self):
        v, before = self.victim()
        self.link(self.home / ".claude/skills/xl", v)
        self.refused("unsafe_path", self.install, self.make_q(), [CLAUDE], replace=True)
        self.assertEqual(tree_hash(v), before)
        self.assertEqual(sorted(p.name for p in v.iterdir()), ["keep.txt", "sub"])

    def dotfiles(self):
        """A dotfiles folder with a foreign skill in it, as users link it into their home (R25a)."""
        return make_tree(self.tmp / "dotfiles", {"claude/skills/other/SKILL.md": "mine",
                                                 "agents/note.txt": "mine"})

    def assert_ancestor_link_works(self, link_at, link_to, real_skills, target):
        self.link(link_at, link_to)
        res = self.install(self.make_q(), [target])
        real = real_skills / "xl"
        self.assertTrue((real / "SKILL.md").is_file())  # the files land in the link's target
        self.assertEqual(Path(res["installed"][0]["real_path"]).resolve(), real.resolve())
        self.assertEqual(Ledger(self.uas / "installed.json").get("xl").targets[0]["path"],
                         str(skill_dest(target, "xl")))  # a fresh read: the linked path is not corrupt
        self.assertEqual(self.leftovers(real_skills), [])
        two = self.make_q({"SKILL.md": skill_md(body="Version two.")})
        self.refused("exists_use_replace", self.install, two, [target])
        self.install(two, [target], replace=True)
        self.assertIn("Version two.", (real / "SKILL.md").read_text(encoding="utf-8"))
        self.assertEqual(self.leftovers(real_skills), [])
        uninstall_skill("xl", ledger=self.L)
        self.assertFalse(real.exists())
        self.assertTrue(os.path.lexists(link_at))  # the user's link stays
        self.assertIsNone(self.L.get("xl"))

    def test_linked_app_folder_is_used(self):
        d = self.dotfiles()
        self.assert_ancestor_link_works(self.home / ".claude", d / "claude", d / "claude" / "skills", CLAUDE)
        self.assertEqual((d / "claude/skills/other/SKILL.md").read_text(), "mine")

    def test_linked_app_folder_without_skills_folder(self):
        d = self.dotfiles()
        self.assert_ancestor_link_works(self.home / ".agents", d / "agents", d / "agents" / "skills", CODEX)
        self.assertEqual((d / "agents/note.txt").read_text(), "mine")
        self.assertTrue((d / "agents" / "skills").is_dir())  # created inside the link's target

    def test_linked_skills_folder_is_used(self):
        d = self.dotfiles()
        (self.home / ".claude").mkdir()
        self.assert_ancestor_link_works(self.home / ".claude/skills", d / "claude/skills",
                                        d / "claude" / "skills", CLAUDE)
        self.assertEqual((d / "claude/skills/other/SKILL.md").read_text(), "mine")

    def test_foreign_skill_behind_linked_folder_is_not_overwritten(self):
        d = self.dotfiles()
        self.link(self.home / ".claude", d / "claude")
        make_tree(d / "claude/skills/xl", {"SKILL.md": "mine"})
        self.refused("name_conflict", self.install, self.make_q(), [CLAUDE], replace=True)
        self.assertEqual((d / "claude/skills/xl/SKILL.md").read_text(), "mine")

    def test_dangling_ancestor_link_is_refused(self):
        gone = self.tmp / "gone"
        gone.mkdir()
        self.link(self.home / ".claude", gone)
        gone.rmdir()
        self.refused("unsafe_path", self.install, self.make_q())
        self.assertFalse(gone.exists())

    def test_relinked_app_folder_never_touches_the_other_folders_skill(self):
        a = make_tree(self.tmp / "a", {"skills/keep.txt": "a"})
        b = make_tree(self.tmp / "b", {"skills/xl/SKILL.md": "foreign in b"})
        self.link(self.home / ".claude", a)
        self.install(self.make_q(), [CLAUDE])
        remove_dir_link(self.home / ".claude")
        self.link(self.home / ".claude", b)  # now ~/.claude/skills/xl is someone else's folder
        self.refused("unsafe_path", self.install, self.make_q(), [CLAUDE], replace=True)
        self.refused("unsafe_path", uninstall_skill, "xl", ledger=self.L)
        self.assertEqual((b / "skills/xl/SKILL.md").read_text(), "foreign in b")
        self.assertTrue((a / "skills/xl/SKILL.md").is_file())
        self.assertIsNotNone(self.L.get("xl"))

    def test_link_inside_copy_under_linked_folder_blocks_uninstall(self):
        d = self.dotfiles()
        self.link(self.home / ".claude", d / "claude")
        self.install(self.make_q(), [CLAUDE])
        v, before = self.victim()
        self.link(d / "claude/skills/xl/notes/more", v)
        self.refused("unsafe_path", uninstall_skill, "xl", ledger=self.L)
        self.refused("unsafe_path", self.install, self.make_q(), [CLAUDE], replace=True)
        self.assertEqual(tree_hash(v), before)
        self.assertTrue((d / "claude/skills/xl/SKILL.md").exists())

    def test_tampered_real_path_is_refused(self):
        self.install(self.make_q(), [CLAUDE])
        v, before = self.victim()
        other = make_tree(self.tmp / "other place" / "xl", {"SKILL.md": "someone else's"})
        ledger = self.uas / "installed.json"
        data = json.loads(ledger.read_text(encoding="utf-8"))
        for real, code in ((v, "ledger_corrupt"),       # not even a folder named xl: refused on load
                           (other, "unsafe_path")):     # well-formed, but not where the path leads
            data["entries"][0]["targets"][0]["real_path"] = str(real)
            ledger.write_text(json.dumps(data), encoding="utf-8")
            with self.subTest(code=code):
                self.refused(code, uninstall_skill, "xl", ledger=self.L)
                self.refused(code, self.install, self.make_q(), [CLAUDE], replace=True)
        self.assertEqual(tree_hash(v), before)
        self.assertEqual((other / "SKILL.md").read_text(encoding="utf-8"), "someone else's")
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())

    def test_recorded_dest_replaced_by_link_is_never_deleted(self):
        self.install(self.make_q(), [CLAUDE])
        v, before = self.victim()
        dest = self.home / ".claude/skills/xl"
        shutil.rmtree(dest)
        self.link(dest, v)
        self.refused("unsafe_path", self.install, self.make_q(), [CLAUDE], replace=True)
        self.refused("unsafe_path", uninstall_skill, "xl", ledger=self.L)
        self.assertEqual(tree_hash(v), before)
        self.assertIsNotNone(self.L.get("xl"))

    def test_link_inside_installed_copy_blocks_uninstall_and_replace(self):
        self.install(self.make_q(), [CLAUDE, CODEX])
        v, before = self.victim()
        self.link(self.home / ".claude/skills/xl/notes/more", v)
        self.refused("unsafe_path", uninstall_skill, "xl", ledger=self.L)
        self.refused("unsafe_path", self.install, self.make_q(), [CLAUDE], replace=True)
        self.assertEqual(tree_hash(v), before)
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        self.assertTrue((self.home / ".agents/skills/xl/SKILL.md").exists())  # nothing deleted at all
        self.assertIsNotNone(self.L.get("xl"))

    def test_link_in_quarantine_is_refused(self):
        qid = self.make_q()
        v, before = self.victim()
        self.link(quarantine.files_dir(qid) / "linked", v)
        # tree_hash skips links, so the stored hashes still match: the link itself must be refused
        self.refused("hash_mismatch", self.install, qid)
        self.assertFalse((self.home / ".claude/skills/xl").exists())


class UninstallTest(_Base):
    def test_uninstall_removes_dirs_and_entry(self):
        self.install(self.make_q(), [CLAUDE, CODEX])
        res = uninstall_skill("xl", ledger=self.L)
        self.assertFalse((self.home / ".claude/skills/xl").exists())
        self.assertFalse((self.home / ".agents/skills/xl").exists())
        self.assertTrue((self.home / ".claude/skills").is_dir())  # only the skill's own folder goes
        self.assertIsNone(self.L.get("xl"))
        self.assertEqual(sorted(r["app"] for r in res["removed"]), ["claude", "codex"])
        self.assertEqual(self.leftovers(self.home / ".claude/skills"), [])

    def test_missing_recorded_path_is_skipped(self):
        self.install(self.make_q(), [CLAUDE, CODEX])
        shutil.rmtree(self.home / ".agents/skills/xl")
        res = uninstall_skill("xl", ledger=self.L)
        self.assertEqual([r["app"] for r in res["removed"]], ["claude"])
        self.assertEqual([(s["app"], s["reason"]) for s in res["skipped"]], [("codex", "missing")])
        self.assertIsNone(self.L.get("xl"))

    def test_unknown_name(self):
        self.refused("not_installed", uninstall_skill, "xl", ledger=self.L)
        self.refused("invalid_name", uninstall_skill, "../xl", ledger=self.L)

    def test_other_skills_untouched(self):
        self.install(self.make_q(), [CLAUDE])
        make_tree(self.home / ".claude/skills/foreign", {"SKILL.md": "mine"})
        uninstall_skill("xl", ledger=self.L)
        self.assertEqual((self.home / ".claude/skills/foreign/SKILL.md").read_text(), "mine")

    def test_tampered_ledger_path_outside_skills_dir(self):
        self.install(self.make_q(), [CLAUDE])
        v, before = self.victim_dir()
        ledger = self.uas / "installed.json"
        data = json.loads(ledger.read_text(encoding="utf-8"))
        data["entries"][0]["targets"][0]["path"] = str(v)
        ledger.write_text(json.dumps(data), encoding="utf-8")
        raw = ledger.read_bytes()
        self.refused("ledger_corrupt", uninstall_skill, "xl", ledger=self.L)
        self.assertEqual(tree_hash(v), before)
        self.assertEqual(ledger.read_bytes(), raw)
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())

    def victim_dir(self):
        v = make_tree(self.tmp / "victim", {"keep.txt": "precious"})
        return v, tree_hash(v)

    def test_read_only_file_in_copy_is_removed(self):
        self.install(self.make_q(), [CLAUDE])
        f = self.home / ".claude/skills/xl/SKILL.md"
        os.chmod(f, 0o444)
        uninstall_skill("xl", ledger=self.L)
        self.assertFalse((self.home / ".claude/skills/xl").exists())


class CyrillicHomeTest(_Base):  # Review Focus 5
    home_name = "Иван Петров"

    def test_home_with_spaces_and_cyrillic(self):
        qid = self.make_q()
        res = self.install(qid, [CLAUDE, CODEX])
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        self.assertIn("Иван Петров", res["installed"][0]["path"])
        self.assertEqual(Ledger(self.uas / "installed.json").get("xl").targets[1]["path"],
                         str(self.home / ".agents" / "skills" / "xl"))
        uninstall_skill("xl", ledger=self.L)
        self.assertFalse((self.home / ".agents/skills/xl").exists())

    # review F3: a skill installs under its front-matter name; another source of that name is not a reinstall
    def from_source(self, qid, source, repo=None, subpath=""):
        from uaslib.models import RepoRef
        meta = quarantine.load_meta(qid)
        owner, _s, name = (repo or "/").partition("/")
        meta.source, meta.subpath = source, subpath
        meta.repo = RepoRef(owner, name, None, subpath) if repo else None
        quarantine.save_meta(qid, meta)
        return qid

    def test_another_source_of_the_same_name_is_refused_with_both_sources(self):
        first = self.from_source(self.make_q(), "https://github.com/alice/xl/tree/%s" % ("1" * 40), "alice/xl")
        self.install(first)
        other = self.from_source(self.make_q({"SKILL.md": skill_md(body="Another author's xl.")}),
                                 "https://github.com/mallory/tools/tree/%s/skills/xl" % ("2" * 40),
                                 "mallory/tools", "skills/xl")
        e = self.refused("exists_other_source", self.install, other)
        self.assertEqual(e.extra, {"previous_source": "https://github.com/alice/xl/tree/%s" % ("1" * 40),
                                   "new_source": "https://github.com/mallory/tools/tree/%s/skills/xl" % ("2" * 40),
                                   "name": "xl"})
        self.assertIn("alice/xl", e.message)
        self.assertIn("mallory/tools", e.message)
        self.assertNotIn("Another author", (self.home / ".claude/skills/xl/SKILL.md").read_text(encoding="utf-8"))
        # also when the new place is another app (no folder in the way there)
        self.refused("exists_other_source", self.install, other, [CODEX])
        res = self.install(other, replace=True)
        self.assertEqual(res["previous_source"], "https://github.com/alice/xl/tree/%s" % ("1" * 40))
        self.assertEqual(res["new_source"], "https://github.com/mallory/tools/tree/%s/skills/xl" % ("2" * 40))
        self.assertEqual(self.L.get("xl").repo, "mallory/tools")

    def test_another_version_of_the_same_source_is_a_reinstall(self):
        first = self.from_source(self.make_q(), "https://github.com/alice/xl/tree/%s" % ("1" * 40), "alice/xl")
        self.install(first)
        newer = self.from_source(self.make_q({"SKILL.md": skill_md(body="Version two.")}),
                                 "https://github.com/Alice/XL/tree/%s" % ("3" * 40), "Alice/XL")
        self.refused("exists_use_replace", self.install, newer)
        res = self.install(newer, replace=True)
        self.assertNotIn("previous_source", res)

    def test_another_folder_or_a_local_copy_is_another_source(self):
        first = self.from_source(self.make_q(), "https://github.com/alice/xl/tree/%s/a/xl" % ("1" * 40),
                                 "alice/xl", "a/xl")
        self.install(first)
        for source, repo, sub in (("https://github.com/alice/xl/tree/%s/b/xl" % ("1" * 40), "alice/xl", "b/xl"),
                                  (str(self.tmp / "copy" / "xl"), None, "")):
            with self.subTest(source=source):
                other = self.from_source(self.make_q(), source, repo, sub)
                self.refused("exists_other_source", self.install, other)

    def test_cli_refusal_names_both_sources(self):
        def fetch_scan(folder, body):
            src = make_tree(self.tmp / folder, {"SKILL.md": skill_md("notes-helper", body)})
            code, f = run_cli("fetch", str(src), env=self.env)
            self.assertEqual(code, 0, f)
            self.assertEqual(run_cli("scan", f["quarantine_id"], env=self.env)[0], 0)
            return f["quarantine_id"], str(src.resolve())
        first, first_src = fetch_scan("cand1", "Takes notes.")
        code, out = run_cli("install", first, "--target", "claude", *YES, env=self.env)
        self.assertEqual(code, 0, out)
        other, other_src = fetch_scan("other/impostor", "Takes notes too.")
        code, out = run_cli("install", other, "--target", "claude", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (3, "exists_other_source"), out)
        self.assertEqual((out["error"]["previous_source"], out["error"]["new_source"]), (first_src, other_src))
        answered(self.uas)  # the user's yes in the chat
        code, out = run_cli("install", other, "--target", "claude", "--replace", "--confirm", out["error"]["confirm"],
                            *YES, env=self.env)
        self.assertEqual(code, 0, out)
        self.assertEqual((out["previous_source"], out["new_source"]), (first_src, other_src))

    def test_cli_install_list_uninstall(self):
        src = make_tree(self.tmp / "src dir" / "xl", {"SKILL.md": skill_md()})
        code, f = run_cli("fetch", str(src), env=self.env)
        self.assertEqual(code, 0, f)
        qid = f["quarantine_id"]
        code, out = run_cli("install", qid, "--target", "both", *YES, env=self.env)
        self.assertEqual(code, 3, out)
        self.assertEqual(out["error"]["code"], "scan_required")
        code, s = run_cli("scan", qid, env=self.env)
        self.assertEqual((code, s["verdict"]), (0, "green"), s)
        code, out = run_cli("install", qid, "--target", "both", *YES, env=self.env)
        self.assertEqual(code, 0, out)
        self.assertEqual([i["app"] for i in out["installed"]], ["claude", "codex"])
        self.assertEqual(out["manual_commands"], [])
        self.assertTrue((self.home / ".agents/skills/xl/SKILL.md").exists())
        self.assertEqual(list(out)[-1], "reply_in")  # the user said "yes", maybe in another language than ours
        self.assertIs(out["quarantine_removed"], True)
        code, out = run_cli("install", qid, "--target", "claude", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (1, "not_found"))  # installed: its quarantine is gone
        code, f = run_cli("fetch", str(src), env=self.env)  # a fresh check of the same folder
        self.assertEqual(run_cli("scan", f["quarantine_id"], env=self.env)[0], 0)
        code, out = run_cli("install", f["quarantine_id"], "--target", "claude", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (3, "exists_use_replace"))
        code, out = run_cli("list", env=self.env)
        self.assertEqual((code, list(out)[-1]), (0, "reply_in"), out)
        self.assertEqual([e["name"] for e in out["entries"]], ["xl"])
        self.assertIn("Иван Петров", out["entries"][0]["targets"][0]["path"])
        code, out = run_cli("uninstall", "xl", env=self.env)  # removes nothing: the user is asked first
        self.assertEqual((code, out["dry_run"], len(out["would_remove"])), (0, True, 2), out)
        answered(self.uas)  # the user's yes in the chat
        code, out = run_cli("uninstall", "xl", "--confirm", out["confirm"], "--reply", "да, удаляй", env=self.env)
        self.assertEqual(code, 0, out)
        self.assertEqual(len(out["removed"]), 2)
        self.assertEqual(list(out)[-1], "reply_in")
        self.assertFalse((self.home / ".claude/skills/xl").exists())


class NoCheckTest(_Base):
    """Owner decision 2026-12-14: the user may have a skill installed without a check, on their own word. The agent
    warns them and does it; the tool records that nothing was checked."""

    def shown(self):
        return {e["name"]: e for e in run_cli("list", env=self.env)[1]["entries"]}

    def test_installed_on_the_users_word_and_recorded_as_not_checked(self):
        res = self.install(self.make_q(scanned=False), no_check="  install it without a check ")
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        self.assertEqual(res["verdict"], "unchecked")
        e = self.shown()["xl"]
        self.assertEqual((e["verdict"], e["no_check"], e["override_red"]), ("unchecked", "install it without a check", None))

    def test_the_ledger_stays_readable_for_older_versions(self):
        # the apps of one computer share the ledger, and 0.3.2 takes an unknown verdict or field for a corrupt ledger:
        # then nothing can be installed or removed any more
        self.install(self.make_q(scanned=False), no_check="without a check")
        raw = json.loads((self.uas / "installed.json").read_text("utf-8"))["entries"][0]
        self.assertEqual(set(raw), {"name", "kind", "source", "repo", "sha", "subpath", "tree_hash", "patches", "verdict",
                                    "override_red", "installed_at", "targets"})
        self.assertEqual(raw["verdict"], "red")  # there it reads as the strictest: never better than it is
        self.assertIn("not checked", raw["override_red"])

    def test_no_words_no_install(self):
        qid = self.make_q(scanned=False)
        for words in (None, "", "  ", "\n"):
            with self.subTest(words=words):
                err = self.refused("scan_required", self.install, qid, no_check=words)
                self.assertNotIn("no-check", err.message)  # an agent does what an answer names: never offered
        self.assertFalse((self.home / ".claude/skills/xl").exists())

    def test_a_check_that_was_made_counts(self):
        # red: the explanation and "install anyway" (--override-red), not this way round it
        self.refused("red_requires_override", self.install, self.make_q(verdict="red"), no_check="without a check")
        self.assertEqual(self.install(self.make_q(verdict="yellow"), no_check="without a check")["verdict"], "yellow")

    def test_the_copy_is_still_the_fetched_one(self):
        qid = self.make_q(scanned=False)
        (quarantine.files_dir(qid) / "SKILL.md").write_text(skill_md(body="changed"), encoding="utf-8")
        self.refused("hash_mismatch", self.install, qid, no_check="without a check")

    def test_an_official_copy_stays_official(self):
        qid = self.make_q(official=True, scanned=False)
        self.assertEqual(self.install(qid, no_check="without a check")["verdict"], "official")

    def test_a_check_of_the_same_files_replaces_not_checked(self):
        self.install(self.make_q(scanned=False), [CLAUDE], no_check="without a check")
        self.install(self.make_q(verdict="yellow"), [CODEX])  # the same files, checked now
        e = self.shown()["xl"]
        self.assertEqual((e["verdict"], [t["app"] for t in e["targets"]]), ("yellow", ["claude", "codex"]))
        self.assertNotIn("no_check", e)

    def test_not_checked_does_not_hide_an_earlier_check_of_the_same_files(self):
        self.install(self.make_q(verdict="red"), [CLAUDE], override_red="my own test")
        self.install(self.make_q(scanned=False), [CODEX], no_check="without a check")
        e = self.shown()["xl"]
        self.assertEqual((e["verdict"], e["override_red"]), ("red", "my own test"))

    def test_cli(self):
        code, out = run_cli("install", self.make_q(scanned=False), "--target", "claude", "--no-check",
                            "поставь без проверки", env=self.env)
        self.assertEqual((code, out["verdict"]), (0, "unchecked"), out)
        # the trial in Claude Code: it read that it has to warn, installed, and said nothing of the risk
        self.assertEqual(set(out["warn_user"]), {"ru", "en"})
        self.assertIn("никто не проверял", out["warn_user"]["ru"])
        self.assertIn("nobody has checked", out["warn_user"]["en"].lower())
        code, out = run_cli("install", self.make_q({"SKILL.md": skill_md(name="yy")}), "--target", "claude", *YES,
                            env=self.env)
        self.assertEqual(code, 0, out)
        self.assertNotIn("warn_user", out)
        self.assertEqual(self.shown()["xl"]["no_check"], "поставь без проверки")


class CliTest(_Base):
    def test_install_removes_its_quarantine(self):
        # owner decision 2026-12-05: once installed, the copy no longer needs its quarantine
        qid = self.make_q()
        code, out = run_cli("install", qid, "--target", "both", *YES, env=self.env)
        self.assertEqual(code, 0, out)
        self.assertIs(out["quarantine_removed"], True)
        self.assertFalse((self.uas / "quarantine" / qid).exists())
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        self.assertTrue((self.home / ".agents/skills/xl/SKILL.md").exists())
        code, out = run_cli("install", qid, "--target", "claude", *YES, env=self.env)
        self.assertEqual((code, out["error"]["code"]), (1, "not_found"))

    def test_refused_install_keeps_the_quarantine(self):
        qid = self.make_q(verdict="red")
        code, out = run_cli("install", qid, "--target", "claude", *YES, env=self.env)
        self.assertEqual((code, out["error"]["code"]), (3, "red_requires_override"))
        self.assertTrue((self.uas / "quarantine" / qid / "files" / "SKILL.md").exists())

    def test_cli_red_and_conflict_exit_3(self):
        qid = self.make_q(verdict="red")
        code, out = run_cli("install", qid, "--target", "claude", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (3, "red_requires_override"))
        code, out = run_cli("install", qid, "--target", "claude", "--override-red", " ", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (3, "red_requires_override"))
        code, out = run_cli("install", qid, "--target", "claude", "--override-red", "my own test", env=self.env)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.L.get("xl").override_red, "my own test")
        make_tree(self.home / ".agents/skills/xl", {"SKILL.md": "mine"})
        qid = self.make_q(verdict="red")  # the installed one's quarantine is gone: a fresh check of the same skill
        code, out = run_cli("install", qid, "--target", "codex", "--override-red", "x", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (3, "name_conflict"))

    def test_cli_project_scope(self):
        proj = self.tmp / "proj"
        proj.mkdir()
        qid = self.make_q()
        code, out = run_cli("install", qid, "--target", "codex", "--scope", "project",
                            "--project-dir", str(proj), *YES, env=self.env)
        self.assertEqual(code, 0, out)
        self.assertTrue((proj / ".agents/skills/xl/SKILL.md").exists())
        qid = self.make_q()  # the installed one's quarantine is gone
        code, out = run_cli("install", qid, "--target", "codex", "--project-dir", str(proj), env=self.env)
        self.assertEqual((code, out["error"]["code"]), (1, "usage"))

    def test_cli_marketplace_kind_is_refused(self):
        # Task 15 installs plugins (tests/test_install_plugin.py, never with a real runner); a whole
        # marketplace is not installable: a plugin is picked from it first. Nothing is started here.
        qid = self.make_q({".claude-plugin/marketplace.json": '{"name": "m", "plugins": []}'})
        meta = quarantine.load_meta(qid)
        meta.kind = "marketplace"
        quarantine.save_meta(qid, meta)
        code, out = run_cli("install", qid, "--target", "claude", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (3, "pick_a_plugin"))

    def test_cli_bad_id_and_unknown_name(self):
        code, out = run_cli("install", "../x", "--target", "claude", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (1, "bad_id"))
        code, out = run_cli("uninstall", "nope", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (3, "not_installed"))

    def test_cli_list_corrupt_ledger(self):
        self.uas.mkdir(parents=True, exist_ok=True)
        (self.uas / "installed.json").write_text("[]", encoding="utf-8")
        code, out = run_cli("list", env=self.env)
        self.assertEqual((code, out["error"]["code"]), (3, "ledger_corrupt"))
        self.assertEqual((self.uas / "installed.json").read_text(encoding="utf-8"), "[]")

    def test_cli_list_empty(self):
        code, out = run_cli("list", env=self.env)
        self.assertEqual((code, out["entries"]), (0, []))

    def test_the_list_says_to_ask_before_a_removal(self):
        # DeepSeek Harness test 2026-12-14: its question window failed, and the agent removed three skills anyway
        _, out = run_cli("list", env=self.env)
        for words in ("uninstall <name> first", "also when they asked for the removal themselves", "A question window that failed",
                      "ask in the chat and end your turn"):
            self.assertIn(words, out["before_removing"])


class DetectAppsTest(_Base):
    def test_found_by_folder_or_cli(self):
        (self.home / ".claude").mkdir()
        apps = detect_apps(FakeRunner(found={"codex": "C:/bin/codex.exe"}))
        self.assertEqual(apps["claude"], {"found": True, "cli": None,
                                          "skills_dir": str(self.home / ".claude" / "skills")})
        self.assertEqual(apps["codex"]["found"], True)
        self.assertEqual(apps["codex"]["cli"], "C:/bin/codex.exe")
        self.assertEqual(apps["codex"]["skills_dir"], str(self.home / ".agents" / "skills"))
        self.assertNotIn("legacy_skills_dir", apps["codex"])

    def test_nothing_found_and_legacy_codex_folder(self):
        apps = detect_apps(FakeRunner())
        self.assertFalse(apps["claude"]["found"])
        self.assertFalse(apps["codex"]["found"])
        (self.home / ".codex/skills").mkdir(parents=True)
        apps = detect_apps(FakeRunner())
        self.assertTrue(apps["codex"]["found"])
        self.assertEqual(apps["codex"]["legacy_skills_dir"], str(self.home / ".codex" / "skills"))

    def test_doctor_reports_apps_and_second_opinion(self):
        (self.home / ".claude").mkdir()
        cli = load_cli()
        runner = FakeRunner(found={"claude": "/usr/bin/claude", "skillspector": "/opt/skillspector"})
        with mock.patch.object(cli, "_runner", lambda: runner):
            code, out = run_cli_inproc(cli, ["doctor"])
        self.assertEqual(code, 0, out)
        self.assertEqual(out["apps"]["claude"]["cli"], "/usr/bin/claude")
        self.assertTrue(out["apps"]["claude"]["found"])
        self.assertFalse(out["apps"]["codex"]["found"])
        self.assertEqual(out["second_opinion"], {"skill-scanner": None, "skillspector": "/opt/skillspector"})
        self.assertEqual(runner.calls, [])  # doctor only looks programs up, it runs nothing
        self.assertIn("skill-scanner", runner.which_calls)

    def test_doctor_says_where_a_github_token_would_come_from_never_the_token(self):
        # the 3-PC test: the advice to sign in came after the limit cut a search short; doctor tells the
        # agent first. The GitHub CLI is asked for it: being there does not mean being signed in.
        from uaslib import http as uhttp
        cli = load_cli()
        answers = {("/usr/bin/gh", "auth", "token"): subprocess.CompletedProcess([], 0, b"SECRET-3", b"")}
        cases = (({"GITHUB_TOKEN": "SECRET-1"}, None, "env"), ({"GH_TOKEN": "SECRET-2"}, None, "env"),
                 ({}, "/usr/bin/gh", "gh"), ({}, None, "none"))
        for env, gh, expected in cases:
            with self.subTest(expected=expected, env=sorted(env)):
                clean = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN")}
                with mock.patch.dict(os.environ, dict(clean, **env), clear=True), \
                        mock.patch.object(uhttp, "_gh_program", lambda: gh), \
                        mock.patch.object(uhttp.subprocess, "run", lambda argv, **kw: answers[tuple(argv)]), \
                        mock.patch.object(cli, "_runner", lambda: FakeRunner()):
                    code, out = run_cli_inproc(cli, ["doctor"])
                self.assertEqual((code, out["github_token"]), (0, expected))
                # its path: an app started before the install has the old PATH and cannot start plain `gh`
                self.assertEqual(out["github_cli"], gh)
                self.assertNotIn("SECRET", json.dumps(out))


class IncompleteUndoTest(_Base):
    """Fix round 1, M1: when putting things back fails too, every folder left is reported, with
    where the user's original is, and nothing claims the change was undone."""

    def fail_renames(self, pred):
        real = installer.rename

        def rename(src, dst):
            if pred(Path(src), Path(dst)):
                raise PermissionError("injected: %s -> %s" % (Path(src).name, Path(dst).name))
            return real(src, dst)

        return mock.patch.object(installer, "rename", rename)

    def incomplete(self, code, fn, *a, **kw):
        with self.assertRaises(installer.IncompleteUndo) as e:
            fn(*a, **kw)
        err = e.exception
        self.assertEqual(err.code, code)
        self.assertNotIn("undone", err.message.lower())
        for item in err.leftovers:
            self.assertIn(item["path"], err.message)
            self.assertTrue(item["note"])
        return err

    def v2(self):
        return self.make_q({"SKILL.md": skill_md(body="Version two.")})

    def replace_code(self, cli, qid):
        """The code a refused install gives, after the user's yes in the chat."""
        code, out = run_cli_inproc(cli, ["install", qid, "--target", "claude"])
        self.assertEqual((code, out["error"]["code"]), (3, "exists_use_replace"), out)
        answered(self.uas)
        return out["error"]["confirm"]

    def test_new_copy_and_restore_both_fail(self):  # review probe P5b 5e
        self.install(self.make_q(), [CLAUDE])
        dest = self.home / ".claude/skills/xl"
        original = tree_hash(dest)
        pred = lambda s, d: d.name == "xl" and s.name.startswith((".uas-new-", ".uas-old-"))
        with self.fail_renames(pred):
            err = self.incomplete("install_incomplete", self.install, self.v2(), [CLAUDE], replace=True)
        self.assertFalse(dest.exists())
        [kept] = [Path(x["path"]) for x in err.leftovers if Path(x["path"]).name.startswith(".uas-old-")]
        self.assertEqual(tree_hash(kept), original)  # the user's original, reported with its path
        note = [x["note"] for x in err.leftovers if Path(x["path"]) == kept][0]
        self.assertIn(str(dest.resolve()), note)
        self.assertEqual(self.L.get("xl").tree_hash, original)

    def test_restore_that_fails_once_is_retried(self):
        self.install(self.make_q(), [CLAUDE])
        dest = self.home / ".claude/skills/xl"
        original = tree_hash(dest)
        tries = []

        def pred(s, d):
            if d.name == "xl" and s.name.startswith(".uas-new-"):
                return True
            if d.name == "xl" and s.name.startswith(".uas-old-"):
                tries.append(s)
                return len(tries) == 1  # only the first attempt to put the original back fails
            return False

        with self.fail_renames(pred):
            with self.assertRaises(PermissionError):
                self.install(self.v2(), [CLAUDE], replace=True)
        self.assertEqual(len(tries), 2)
        self.assertEqual(tree_hash(dest), original)
        self.assertEqual(self.leftovers(self.home / ".claude/skills"), [])

    def test_ledger_and_undo_fail(self):  # review probe P5 5h
        self.install(self.make_q(), [CLAUDE, CODEX])
        original = tree_hash(self.home / ".claude/skills/xl")
        pred = lambda s, d: d.name.startswith(".uas-undo-") and ".claude" in str(s)
        with mock.patch.object(self.L, "upsert", side_effect=OSError("disk full")), self.fail_renames(pred):
            err = self.incomplete("install_incomplete", self.install, self.v2(), [CLAUDE, CODEX], replace=True)
        left = {Path(x["path"]).resolve(): x["note"] for x in err.leftovers}
        claude = (self.home / ".claude/skills/xl").resolve()
        self.assertIn(claude, left)  # holds the new version, which the ledger does not record
        self.assertIn("not recorded", left[claude])
        [old] = [q for q in left if q.name.startswith(".uas-old-")]
        self.assertEqual(tree_hash(old), original)
        self.assertEqual(tree_hash(self.home / ".agents/skills/xl"), original)  # codex was put back
        self.assertEqual(self.L.get("xl").tree_hash, original)

    def test_uninstall_whose_undo_fails(self):
        self.install(self.make_q(), [CLAUDE, CODEX])
        original = tree_hash(self.home / ".claude/skills/xl")
        pred = lambda s, d: ((d.name.startswith(".uas-del-") and ".agents" in str(d))
                             or (s.name.startswith(".uas-del-") and d.name == "xl"))
        with self.fail_renames(pred):
            err = self.incomplete("uninstall_incomplete", uninstall_skill, "xl", ledger=self.L)
        [item] = err.leftovers
        self.assertTrue(Path(item["path"]).name.startswith(".uas-del-"))
        self.assertEqual(tree_hash(Path(item["path"])), original)
        self.assertIn(str((self.home / ".claude/skills/xl").resolve()), item["note"])
        self.assertTrue((self.home / ".agents/skills/xl/SKILL.md").exists())
        self.assertIsNotNone(self.L.get("xl"))

    def test_copy_that_cannot_be_deleted_after_success_is_reported(self):  # review probe P5b 5f
        self.install(self.make_q(), [CLAUDE])
        with mock.patch.object(installer, "remove_tree", side_effect=PermissionError("locked")):
            res = self.install(self.v2(), [CLAUDE], replace=True)
            [item] = res["leftovers"]
            self.assertTrue(Path(item["path"]).name.startswith(".uas-old-") and Path(item["path"]).is_dir())
            self.assertIn("delete it yourself", item["note"])
            res = uninstall_skill("xl", ledger=self.L)
        self.assertEqual([Path(x["path"]).name[:9] for x in res["leftovers"]], [".uas-del-"])
        self.assertIsNone(self.L.get("xl"))

    def test_cli_reports_leftovers_and_never_says_undone(self):
        self.install(self.make_q(), [CLAUDE])
        two = self.v2()
        cli = load_cli()
        given = self.replace_code(cli, two)
        pred = lambda s, d: d.name == "xl" and s.name.startswith((".uas-new-", ".uas-old-"))
        with self.fail_renames(pred):
            code, out = run_cli_inproc(cli, ["install", two, "--target", "claude", "--replace", "--confirm", given,
                                             *YES])
        self.assertEqual((code, out["error"]["code"]), (1, "install_incomplete"))
        self.assertNotIn("undone", out["error"]["message"].lower())
        self.assertTrue(any(Path(x["path"]).name.startswith(".uas-old-") for x in out["error"]["leftovers"]))

    def test_cli_says_undone_only_when_everything_was_put_back(self):
        self.install(self.make_q(), [CLAUDE])
        cli = load_cli()
        two = self.v2()
        given = self.replace_code(cli, two)
        pred = lambda s, d: d.name == "xl" and s.name.startswith(".uas-new-")
        with self.fail_renames(pred):
            code, out = run_cli_inproc(cli, ["install", two, "--target", "claude", "--replace", "--confirm", given,
                                             *YES])
        self.assertEqual((code, out["error"]["code"]), (1, "install_failed"))
        self.assertIn("undone", out["error"]["message"])
        self.assertNotIn("leftovers", out["error"])
        self.assertTrue((self.home / ".claude/skills/xl/notes/usage.md").exists())  # v1 is back


class CaseOnDiskTest(_Base):
    """Fix round 1, M4: we only ever create lower-case folders, so XL in place of our xl is not ours."""

    def test_foreign_folder_in_other_case_after_ours_was_deleted(self):  # review probe P4 4e
        self.install(self.make_q(), [CLAUDE])
        skills = self.home / ".claude/skills"
        shutil.rmtree(skills / "xl")
        make_tree(skills / "XL", {"SKILL.md": "foreign XL"})
        if (skills / "xl").exists():  # a case-insensitive file system: the recorded path finds XL
            self.refused("unsafe_path", uninstall_skill, "xl", ledger=self.L)
            self.refused("name_conflict", self.install, self.make_q(), [CLAUDE], replace=True)
            self.assertIsNotNone(self.L.get("xl"))
        else:  # case-sensitive: ours is simply gone, XL is another folder
            uninstall_skill("xl", ledger=self.L)
        self.assertEqual((skills / "XL" / "SKILL.md").read_text(), "foreign XL")
        self.assertEqual([q.name for q in skills.iterdir()], ["XL"])


class SharedFolderTest(_Base):
    """Fix round 1, M5: when both apps read one skills folder, both targets would be one folder."""

    def test_both_apps_sharing_one_skills_folder(self):  # review probe P4 4f
        claude_skills = self.home / ".claude" / "skills"
        claude_skills.mkdir(parents=True)
        self.link(self.home / ".agents" / "skills", claude_skills)
        err = self.refused("shared_folder", self.install, self.make_q(), [CLAUDE, CODEX])
        self.assertNotIn("appeared", err.message)
        self.assertEqual(list(claude_skills.iterdir()), [])
        self.assertIsNone(self.L.get("xl"))
        self.install(self.make_q(), [CLAUDE])
        for replace in (False, True):
            with self.subTest(replace=replace):
                err = self.refused("shared_folder", self.install, self.make_q(), [CODEX], replace=replace)
                self.assertIn("claude", err.message)
        self.install(self.make_q(), [CLAUDE], replace=True)
        self.assertEqual([t["app"] for t in self.L.get("xl").targets], ["claude"])
        uninstall_skill("xl", ledger=self.L)
        self.assertEqual(list(claude_skills.iterdir()), [])
        self.assertTrue(os.path.lexists(self.home / ".agents" / "skills"))


class RunnerTest(unittest.TestCase):
    def test_runner_runs_without_shell_and_reports_missing_program(self):
        r = installer.Runner()
        code, out, err = r.run([sys.executable, "-c",
                                "import sys; sys.stdout.buffer.write('привет'.encode('utf-8'))"])
        self.assertEqual((code, out.strip()), (0, "привет"))
        code, out, err = r.run(["uas-no-such-program-%d" % os.getpid()])
        self.assertEqual(code, 127)
        self.assertTrue(err)
        self.assertEqual(r.which(sys.executable) is not None, True)


class LedgerLockHeldTest(_Base):
    """Issue #21: an install or a removal holds the ledger's lock from its first read to its last write,
    so a parallel run cannot read the ledger in between and lose this run's entry."""

    def probe_while(self, module, name):
        """Patch ``module.name`` so that, when it runs, the ledger's lock is checked to be taken."""
        real, seen = getattr(module, name), []

        def wrapped(*a, **kw):
            seen.append(ledger_lock_code(self.L.path))  # another thread cannot take it
            return real(*a, **kw)

        patcher = mock.patch.object(module, name, wrapped)
        patcher.start()
        self.addCleanup(patcher.stop)
        return seen

    def test_install_and_uninstall_hold_the_lock(self):
        seen = self.probe_while(installer, "_plan")  # after the ledger is read, before it is written
        self.install(self.make_q(), [CLAUDE, CODEX])
        self.assertEqual(seen, ["ledger_busy"])
        seen = self.probe_while(installer, "check_parents")
        uninstall_skill("xl", ledger=self.L)
        self.assertEqual(seen, ["ledger_busy", "ledger_busy"])
        self.assertIsNone(ledger_lock_code(self.L.path))  # released afterwards

    def test_a_busy_ledger_refuses_before_anything_is_copied(self):
        qid = self.make_q()
        with ledger_locked_elsewhere(self.L.path):
            self.L.lock_wait = 0.2
            self.refused("ledger_busy", self.install, qid)
        self.assertFalse((self.home / ".claude/skills/xl").exists())
        self.assertIsNone(self.L.get("xl"))

    def test_uninstalling_with_nothing_recorded_creates_nothing(self):
        # review: neither the uas home nor the lock file appears for a name that is not installed
        self.assertFalse(self.uas.exists())
        for name, code in (("xl", "not_installed"), ("../x", "invalid_name")):
            with self.subTest(name=name):
                self.refused(code, installer.uninstall, name, runner=FakeRunner(), ledger=self.L)
                self.refused(code, uninstall_skill, name, ledger=self.L)
        self.assertFalse(self.uas.exists())


if __name__ == "__main__":
    unittest.main()
