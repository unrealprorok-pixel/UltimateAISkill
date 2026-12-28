"""Task 15: plugins through the local marketplace, official plugins natively (spec 8, ruling R26).

No real ``claude`` or ``codex`` is ever started here: every install gets a FakeRunner. Every test
works in a temporary UAS_HOME and UAS_USER_HOME (checked in setUp), never the real home folders.
"""
import json
import os
import shlex
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path, PurePosixPath
from unittest import mock

from tests.helpers import (ROOT, SCRIPTS, YES, FakeRunner, answered, ledger_lock_code, ledger_locked_elsewhere, load_cli,
                           make_dir_link, make_tree, remove_dir_link, run_cli_inproc, time_limit)

sys.path.insert(0, str(SCRIPTS))
from uaslib import installer, paths, plugin_installer, procrun, quarantine  # noqa: E402
from uaslib.installer import (IncompleteUndo, InstallError, InstallTarget, PartialUninstall, Runner,  # noqa: E402
                              batch_safe, install, is_batch, uninstall)
from uaslib.ledger import Ledger, shown  # noqa: E402
from uaslib.models import RepoRef  # noqa: E402
from uaslib.plugin_installer import (LOCAL_MARKETPLACE, install_official_plugin, install_plugin,  # noqa: E402
                                     manual_command, uninstall_plugin, write_local_marketplace)
from uaslib.quarantine import tree_hash  # noqa: E402

CLAUDE = InstallTarget("claude", "user")
CODEX = InstallTarget("codex", "user")
LIST_C = ["claude", "plugin", "marketplace", "list"]
LIST_X = ["codex", "plugin", "marketplace", "list"]
BOTH_CLIS = {"claude": "/usr/bin/claude", "codex": "/usr/bin/codex"}
LIST_C_OFFICIAL = ["claude", "plugin", "marketplace", "list"]  # an official marketplace is looked up first
ADD_C_OFFICIAL = ["claude", "plugin", "marketplace", "add", "anthropics/claude-plugins-official"]
OFFICIAL_CLAUDE = RepoRef("anthropics", "claude-plugins-official", None, "plugins/xl")
OFFICIAL_CODEX = RepoRef("openai", "plugins", None, "plugins/xl")


def plugin_files(name="xl", body="Convert spreadsheets.", manifest=None):
    manifest = manifest if manifest is not None else {"name": name, "version": "1.0.0",
                                                      "description": "Spreadsheet helper."}
    return {".claude-plugin/plugin.json": json.dumps(manifest),
            "skills/xl/SKILL.md": "---\nname: xl\ndescription: Spreadsheet helper.\n---\n\n%s\n" % body}


def c_install(name="xl", scope="user"):
    return ["claude", "plugin", "install", "%s@%s" % (name, LOCAL_MARKETPLACE), "--scope", scope]


def x_add(name="xl"):
    return ["codex", "plugin", "add", "%s@%s" % (name, LOCAL_MARKETPLACE)]


class _Base(unittest.TestCase):
    uas_name = "uas home"

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.use_uas(self.tmp / self.uas_name)

    def use_uas(self, uas):
        self.uas = Path(uas)
        self.env = {"UAS_HOME": str(self.uas), "UAS_USER_HOME": str(self.home)}
        patcher = mock.patch.dict(os.environ, self.env)
        patcher.start()
        self.addCleanup(patcher.stop)
        # guard: nothing in this test may reach the real home folders
        self.assertTrue(paths.user_home().is_relative_to(self.tmp))
        self.assertTrue(paths.uas_home().is_relative_to(self.tmp))
        self.L = Ledger(self.uas / "installed.json")
        self.mkt = self.uas / "marketplace"
        self.dest = self.mkt / "plugins" / "xl"

    def make_q(self, files=None, *, verdict="green", official=False, repo=None, scanned=True, label="xl",
               kind="plugin"):
        """A quarantine as fetch + scan leave it (the scan result is set directly)."""
        files = files if files is not None else plugin_files()
        qid, fdir = quarantine.new_quarantine(label)
        make_tree(fdir, files)
        th = tree_hash(fdir)
        scan = {"verdict": verdict, "tree_hash": None if official else th, "at": "2026-12-01T00:00:00Z"}
        quarantine.save_meta(qid, quarantine.QuarantineMeta(
            id=qid, source="https://github.com/o/r/tree/%s/plugins/xl" % ("1" * 40), kind=kind, repo=repo,
            sha="1" * 40, subpath="plugins/xl", official=official, tree_hash=th,
            fetched_at="2026-12-01T00:00:00Z", rejected=[], patches=[], meta_findings=[], agent_raise=None,
            scan=scan if scanned else None))
        return qid

    def v2(self):
        return self.make_q(plugin_files(body="Version two."))

    def install(self, qid, targets=(CLAUDE,), runner=None, replace=False, override_red=None, no_check=None):
        self.runner = runner if runner is not None else FakeRunner(found=BOTH_CLIS)
        return install_plugin(qid, list(targets), runner=self.runner, override_red=override_red,
                              ledger=self.L, replace=replace, no_check=no_check)

    def listing(self, path=None):
        """``claude plugin marketplace list`` output that shows our marketplace."""
        return ("Configured marketplaces:\n\n  > %s\n    Source: Directory (%s)\n"
                % (LOCAL_MARKETPLACE, path if path is not None else self.mkt))

    def manifests(self):
        claude = json.loads((self.mkt / ".claude-plugin/marketplace.json").read_text(encoding="utf-8"))
        codex = json.loads((self.mkt / ".agents/plugins/marketplace.json").read_text(encoding="utf-8"))
        return claude, codex

    def listed(self):
        claude, codex = self.manifests()
        names = [p["name"] for p in claude["plugins"]]
        self.assertEqual([p["name"] for p in codex["plugins"]], names)
        return names

    def statuses(self, name="xl"):
        return {(t["app"], t["scope"]): t["status"] for t in self.L.get(name).targets}

    def refused(self, code, fn, *a, **kw):
        with self.assertRaises(InstallError) as e:
            fn(*a, **kw)
        self.assertEqual(e.exception.code, code, e.exception.message)
        return e.exception

    def link(self, at, to):
        Path(at).parent.mkdir(parents=True, exist_ok=True)
        make_dir_link(at, to)
        self.addCleanup(remove_dir_link, at)

    def staging(self):
        plugins = self.mkt / "plugins"
        return [p.name for p in plugins.iterdir() if p.name.startswith(".")] if plugins.exists() else []


# ---- the brief's tests ------------------------------------------------------------------------
class LocalMarketplaceTest(_Base):
    def test_claude_cli_present_runs_add_then_install(self):
        qid = self.make_q()
        res = self.install(qid, [CLAUDE])
        self.assertEqual(self.runner.calls, [["claude", "plugin", "marketplace", "list"],
                                             ["claude", "plugin", "marketplace", "add", str(self.mkt)],
                                             ["claude", "plugin", "install", "xl@ultimateaiskill-local",
                                              "--scope", "user"]])
        self.assertEqual(self.runner.cwds, [None, None, None])
        self.assertEqual(res["manual_commands"], [])
        self.assertEqual(res["errors"], [])
        self.assertEqual([(i["app"], i["scope"], i["plugin"]) for i in res["installed"]],
                         [("claude", "user", "xl@ultimateaiskill-local")])
        self.assertIn("/reload-plugins", res["installed"][0]["hint"])
        self.assertEqual(tree_hash(self.dest), quarantine.load_meta(qid).tree_hash)
        e = self.L.get("xl")
        self.assertEqual((e.kind, e.verdict, e.override_red, e.tree_hash), ("plugin", "green", None, tree_hash(self.dest)))
        [t] = e.targets
        self.assertEqual((t["app"], t["scope"], t["project_dir"], t["marketplace"], t["path"], t["status"]),
                         ("claude", "user", None, LOCAL_MARKETPLACE, str(self.dest), "installed"))
        self.assertEqual(self.staging(), [])

    def test_without_a_check_on_the_users_word(self):
        self.refused("scan_required", self.install, self.make_q(scanned=False))
        res = self.install(self.make_q(scanned=False), no_check="install it without a check")
        self.assertEqual((res["verdict"], len(res["installed"])), ("unchecked", 1))
        self.assertEqual(shown(self.L.get("xl"))["verdict"], "unchecked")
        # the same files, checked now, into the other app: the copy that stays is checked too
        self.install(self.make_q(verdict="yellow"), [CODEX])
        self.assertEqual((self.L.get("xl").verdict, self.L.get("xl").override_red), ("yellow", None))

    def test_marketplace_added_only_once(self):
        self.install(self.make_q())
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (0, self.listing(), "")})
        self.install(self.make_q(plugin_files("yy"), label="yy"), runner=runner)
        self.assertEqual(runner.calls, [LIST_C, c_install("yy")])
        self.assertEqual(self.listed(), ["xl", "yy"])

    def test_name_listed_for_another_folder_is_never_installed_from(self):
        # fix round 1, M3: a marketplace of our name from another folder (a stale UAS_HOME, or not ours
        # at all) could be what "<p>@ultimateaiskill-local" installs from: nothing runs after the listing
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (0, self.listing(self.tmp / "old"), "")})
        res = self.install(self.make_q(), runner=runner)
        self.assertEqual(runner.calls, [LIST_C])
        self.assertEqual(res["installed"], [])
        # fix round 2, N2: the choice is the user's -- nothing destructive is put among the commands to run
        self.assertEqual(res["manual_commands"], [])
        [err] = res["errors"]
        self.assertEqual((err["app"], err["reason"], err["folder"]), ("claude", "marketplace_conflict", str(self.tmp / "old")))
        self.assertIn(str(self.mkt), err["message"])
        self.assertIn("uninstalls", err["message"])  # the warning, before any removal
        self.assertEqual(err["option"]["argv"], ["claude", "plugin", "marketplace", "remove", LOCAL_MARKETPLACE])
        self.assertIn("uninstalls", err["option"]["note"])
        self.assertEqual(self.statuses(), {("claude", "user"): "manual_pending"})

    def test_name_keyed_json_for_another_folder_installs_nothing(self):
        # fix round 3, NB1: the review probe ran add + install here
        listing = json.dumps({LOCAL_MARKETPLACE: {"source": {"path": str(self.tmp / "old")}}})
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (0, listing, "")})
        res = self.install(self.make_q(), runner=runner)
        self.assertEqual(runner.calls, [LIST_C])
        self.assertEqual([e["reason"] for e in res["errors"]], ["marketplace_conflict"])
        self.assertEqual(res["manual_commands"], [])

    def test_unrecognised_listing_never_offers_a_removal(self):
        # fix round 2, N2: probe_list2's layouts that are not read -- maybe our own marketplace
        m = str(self.mkt)
        layouts = {
            "table, columns after the path": "NAME  SOURCE  TYPE\n%s   %s   directory   2026-12-01\n" % (LOCAL_MARKETPLACE, m),
            "name (directory: path)": "%s (directory: %s)\n" % (LOCAL_MARKETPLACE, m),
            "key/value block": "Name: %s\nSource: %s\n" % (LOCAL_MARKETPLACE, m),
            "key/value block indented": "  name: %s\n  path: %s\n" % (LOCAL_MARKETPLACE, m),
            "text after the path": "%s  %s  (root: %s)\n" % (LOCAL_MARKETPLACE, m, m),
            "codex-like name  path  (local)": "%s  %s  (local)\n" % (LOCAL_MARKETPLACE, m),
            "~ abbreviated": "%s  ~/.ultimateaiskill/marketplace\n" % LOCAL_MARKETPLACE,
            "file:// URL": "%s  file:///%s\n" % (LOCAL_MARKETPLACE, m.replace("\\", "/")),
            "path followed by a period": "Added %s from %s.\n" % (LOCAL_MARKETPLACE, m),
            "name in prose only": "note: %s is not configured\n" % LOCAL_MARKETPLACE,
        }
        qid = self.make_q()
        for label, text in layouts.items():
            with self.subTest(label):
                runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (0, text, "")})
                res = self.install(qid, runner=runner)
                self.assertEqual(runner.calls, [LIST_C])  # not read: nothing runs
                self.assertEqual([m_["argv"] for m_ in res["manual_commands"]],
                                 [["claude", "plugin", "marketplace", "add", str(self.mkt)], c_install()])
                self.assertIn("already", res["manual_commands"][0]["note"])
                [err] = res["errors"]
                self.assertEqual(err["reason"], "listing_unrecognised")
                self.assertNotIn("option", err)
                self.assertNotIn("remove", json.dumps(res))

    def test_listing_that_fails_gives_manual_commands(self):
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (1, "", "unknown command")})
        res = self.install(self.make_q(), runner=runner)
        self.assertEqual(runner.calls, [LIST_C])  # what is registered is unknown: nothing more runs
        self.assertEqual([m["argv"] for m in res["manual_commands"]],
                         [["claude", "plugin", "marketplace", "add", str(self.mkt)], c_install()])
        self.assertEqual([(e["reason"], e["exit_code"]) for e in res["errors"]], [("command_failed", 1)])
        self.assertEqual(res["installed"], [])

    def test_cli_missing_returns_manual_commands(self):
        runner = FakeRunner()  # neither CLI on PATH -- the case on this machine
        res = self.install(self.make_q(), [CLAUDE, CODEX], runner=runner)
        self.assertEqual(runner.calls, [])
        self.assertEqual(res["installed"], [])
        self.assertEqual([m["argv"] for m in res["manual_commands"]],
                         [["claude", "plugin", "marketplace", "add", str(self.mkt)], c_install(),
                          ["codex", "plugin", "marketplace", "add", str(self.mkt)], x_add()])
        first = res["manual_commands"][0]
        self.assertEqual(first["posix"], "claude plugin marketplace add '%s'" % self.mkt)
        self.assertEqual(first["powershell"], "claude plugin marketplace add '%s'" % self.mkt)
        self.assertTrue(first["note"])  # "once"
        self.assertEqual(res["manual_commands"][1]["posix"],
                         "claude plugin install xl@ultimateaiskill-local --scope user")
        self.assertEqual([(e["app"], e["reason"]) for e in res["errors"]],
                         [("claude", "cli_not_found"), ("codex", "cli_not_found")])
        # the checked copy is in the marketplace, and nothing claims an install that did not happen
        self.assertEqual(tree_hash(self.dest), self.L.get("xl").tree_hash)
        self.assertEqual(self.listed(), ["xl"])
        self.assertEqual(self.statuses(), {("claude", "user"): "manual_pending", ("codex", "user"): "manual_pending"})

    def test_cli_failure_returns_manual_commands_and_stderr(self):
        runner = FakeRunner(found=BOTH_CLIS, results={
            tuple(c_install()): (1, "", 'Failed to install plugin "xl@ultimateaiskill-local": not found')})
        res = self.install(self.make_q(), runner=runner)
        self.assertEqual(runner.calls[-1], c_install())
        self.assertEqual(res["installed"], [])
        self.assertEqual([m["argv"] for m in res["manual_commands"]], [c_install()])
        [err] = res["errors"]
        self.assertEqual((err["app"], err["reason"], err["exit_code"]), ("claude", "command_failed", 1))
        self.assertIn("not found", err["stderr"])
        self.assertEqual(err["command"], "claude plugin install xl@ultimateaiskill-local --scope user")
        self.assertEqual(self.statuses(), {("claude", "user"): "manual_pending"})

    def test_failed_marketplace_add_stops_before_install(self):
        add = ["claude", "plugin", "marketplace", "add", str(self.mkt)]
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(add): (1, "", "Invalid marketplace source")})
        res = self.install(self.make_q(), runner=runner)
        self.assertEqual(runner.calls, [LIST_C, add])
        self.assertEqual([m["argv"] for m in res["manual_commands"]], [add, c_install()])

    def test_codex_commands(self):
        res = self.install(self.make_q(), [CODEX])
        self.assertEqual(self.runner.calls, [LIST_X, ["codex", "plugin", "marketplace", "add", str(self.mkt)],
                                             ["codex", "plugin", "add", "xl@ultimateaiskill-local"]])
        [item] = res["installed"]
        self.assertEqual((item["app"], item["plugin"]), ("codex", "xl@ultimateaiskill-local"))
        self.assertIn("новой сессии", item["hint"])

    def test_codex_marketplace_added_only_once(self):
        self.install(self.make_q(), [CODEX])
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_X): (0, "%s  %s\n" % (LOCAL_MARKETPLACE, self.mkt), "")})
        self.install(self.make_q(plugin_files("yy"), label="yy"), [CODEX], runner=runner)
        self.assertEqual(runner.calls, [LIST_X, x_add("yy")])

    def test_both_manifests_written_and_valid(self):
        self.install(self.make_q())
        claude, codex = self.manifests()
        self.assertEqual(claude, {"name": "ultimateaiskill-local", "owner": {"name": "UltimateAISkill"},
                                  "plugins": [{"name": "xl", "source": "./plugins/xl"}]})
        self.assertEqual(codex, {"name": "ultimateaiskill-local", "plugins": [{
            "name": "xl", "source": {"source": "local", "path": "./plugins/xl"},
            "policy": {"installation": "AVAILABLE", "authentication": "ON_USE"}, "category": "Productivity"}]})
        # the same entry shape as our own repository's marketplaces
        ours_c = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text(encoding="utf-8"))
        ours_x = json.loads((ROOT / ".agents/plugins/marketplace.json").read_text(encoding="utf-8"))
        self.assertLessEqual(set(claude), set(ours_c))
        self.assertEqual(set(codex["plugins"][0]), set(ours_x["plugins"][0]))
        self.assertEqual(sorted(os.listdir(self.mkt / ".claude-plugin")), ["marketplace.json"])  # no temp file
        self.assertEqual(sorted(os.listdir(self.mkt / ".agents/plugins")), ["marketplace.json"])

    def test_manifest_write_is_atomic(self):
        write_local_marketplace(self.mkt, [{"name": "xl"}])
        before = (self.mkt / ".agents/plugins/marketplace.json").read_bytes()
        real = os.replace

        def fail_codex(src, dst):
            if Path(dst).parent.name == "plugins":
                raise PermissionError("injected")
            return real(src, dst)

        with mock.patch.object(plugin_installer.os, "replace", fail_codex):
            with self.assertRaises(PermissionError):
                write_local_marketplace(self.mkt, [{"name": "xl"}, {"name": "yy"}])
        self.assertEqual((self.mkt / ".agents/plugins/marketplace.json").read_bytes(), before)
        self.assertEqual(sorted(os.listdir(self.mkt / ".agents/plugins")), ["marketplace.json"])
        self.refused("invalid_name", write_local_marketplace, self.mkt, [{"name": "../evil"}])

    def test_two_plugins_are_both_listed(self):
        self.install(self.make_q())
        self.install(self.make_q(plugin_files("yy"), label="yy"))
        self.assertEqual(self.listed(), ["xl", "yy"])
        self.assertTrue((self.mkt / "plugins/xl/.claude-plugin/plugin.json").exists())
        self.assertTrue((self.mkt / "plugins/yy/.claude-plugin/plugin.json").exists())

    def test_project_scope_runs_in_the_project(self):
        proj = self.tmp / "my project"
        proj.mkdir()
        res = self.install(self.make_q(), [InstallTarget("claude", "project", proj)])
        self.assertEqual(self.runner.calls[-1], c_install(scope="project"))
        self.assertEqual(self.runner.cwds, [None, None, str(proj)])  # the marketplace is added for the user
        self.assertEqual(res["installed"][0]["project_dir"], str(proj))
        self.assertEqual(self.L.get("xl").targets[0]["project_dir"], str(proj))
        runner = FakeRunner(found=BOTH_CLIS)
        uninstall_plugin("xl", runner=runner, ledger=self.L)
        self.assertEqual(runner.calls[0], ["claude", "plugin", "uninstall", "xl@ultimateaiskill-local",
                                           "--scope", "project"])
        self.assertEqual(runner.cwds[0], str(proj))

    def test_codex_has_no_project_scope(self):
        proj = self.tmp / "proj"
        proj.mkdir()
        self.refused("bad_scope", self.install, self.make_q(), [InstallTarget("codex", "project", proj)])
        self.assertFalse(self.mkt.exists())
        self.assertEqual(self.runner.calls, [])


class OfficialPluginTest(_Base):
    def test_official_plugin_native_install(self):
        qid = self.make_q(verdict="official", official=True, repo=OFFICIAL_CLAUDE)
        res = self.install(qid, [CLAUDE])
        self.assertEqual(self.runner.calls, [LIST_C_OFFICIAL, ADD_C_OFFICIAL,
                                             ["claude", "plugin", "install", "xl@claude-plugins-official"]])
        self.assertFalse(self.mkt.exists())  # no local copy, no manifest
        [item] = res["installed"]
        self.assertEqual((item["plugin"], item["marketplace"]), ("xl@claude-plugins-official", "claude-plugins-official"))
        e = self.L.get("xl")
        self.assertEqual(e.verdict, "official")
        [t] = e.targets
        self.assertEqual((t["marketplace"], t["path"], t["real_path"], t["status"]),
                         ("claude-plugins-official", None, None, "installed"))

    def test_install_official_plugin_codex(self):
        runner = FakeRunner(found=BOTH_CLIS)
        res = install_official_plugin("codex", "xl", "openai-curated", runner=runner)
        self.assertEqual(runner.calls, [["codex", "plugin", "add", "xl@openai-curated"]])
        self.assertEqual([i["app"] for i in res["installed"]], ["codex"])
        self.assertEqual(res["manual_commands"], [])

    def test_install_official_plugin_without_cli(self):
        res = install_official_plugin("claude", "xl", "claude-plugins-official", runner=FakeRunner())
        self.assertEqual(res["installed"], [])
        self.assertEqual([m["argv"] for m in res["manual_commands"]],
                         [ADD_C_OFFICIAL, ["claude", "plugin", "install", "xl@claude-plugins-official"]])

    def test_install_official_plugin_refuses_other_marketplaces(self):
        runner = FakeRunner(found=BOTH_CLIS)
        for app, mkt in (("claude", "claude-plugins-unofficial"), ("claude", "openai-curated"),
                         ("codex", "claude-plugins-official"), ("claude", LOCAL_MARKETPLACE)):
            with self.subTest(app=app, mkt=mkt):
                self.refused("bad_target", install_official_plugin, app, "xl", mkt, runner=runner)
        self.refused("invalid_name", install_official_plugin, "claude", "XL&", "claude-plugins-official", runner=runner)
        self.assertEqual(runner.calls, [])

    def test_app_without_an_official_marketplace_gets_the_checked_copy(self):
        qid = self.make_q(verdict="official", official=True, repo=OFFICIAL_CLAUDE)
        res = self.install(qid, [CLAUDE, CODEX])
        self.assertEqual(self.runner.calls, [LIST_C_OFFICIAL, ADD_C_OFFICIAL,
                                             ["claude", "plugin", "install", "xl@claude-plugins-official"],
                                             LIST_X, ["codex", "plugin", "marketplace", "add", str(self.mkt)],
                                             x_add()])
        self.assertEqual(tree_hash(self.dest), quarantine.load_meta(qid).tree_hash)
        self.assertEqual(self.listed(), ["xl"])
        self.assertEqual({t["app"]: t["marketplace"] for t in self.L.get("xl").targets},
                         {"claude": "claude-plugins-official", "codex": LOCAL_MARKETPLACE})
        self.assertEqual([i["plugin"] for i in res["installed"]], ["xl@claude-plugins-official", "xl@ultimateaiskill-local"])

    def test_openai_plugin_for_codex_is_native(self):
        qid = self.make_q(verdict="official", official=True, repo=OFFICIAL_CODEX)
        self.install(qid, [CODEX])
        self.assertEqual(self.runner.calls, [["codex", "plugin", "add", "xl@openai-curated"]])

    # The 3-PC test: `claude plugin install small-business@knowledge-work-plugins` fails until that official
    # marketplace is added. The listing is read first: absent, it is added from its official repository;
    # listed from another place, nothing is installed (that plugin would not be the official one).
    KW = ["claude", "plugin", "install", "xl@knowledge-work-plugins"]
    KW_ADD = ["claude", "plugin", "marketplace", "add", "anthropics/knowledge-work-plugins"]
    LIST = ["claude", "plugin", "marketplace", "list"]
    TEXT = ("Configured marketplaces:\n\n  \N{HEAVY RIGHT-POINTING ANGLE QUOTATION MARK ORNAMENT} "
            "claude-plugins-official\n    Source: GitHub (anthropics/claude-plugins-official)\n\n"
            "  \N{HEAVY RIGHT-POINTING ANGLE QUOTATION MARK ORNAMENT} knowledge-work-plugins\n"
            "    Source: GitHub (%s)\n")

    def official(self, listing):
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(self.LIST): (0, listing, "")})
        return install_official_plugin("claude", "xl", "knowledge-work-plugins", runner=runner), runner

    def test_an_official_marketplace_not_added_yet_is_added_from_its_official_repository(self):
        listing = self.TEXT.split("\n\n  \N{HEAVY RIGHT-POINTING ANGLE QUOTATION MARK ORNAMENT} knowledge")[0]
        res, runner = self.official(listing)
        self.assertEqual(runner.calls, [self.LIST, self.KW_ADD, self.KW])
        self.assertEqual([i["plugin"] for i in res["installed"]], ["xl@knowledge-work-plugins"])

    def test_an_official_marketplace_already_added_from_its_repository_is_used(self):
        for listing in (self.TEXT % "anthropics/knowledge-work-plugins", json.dumps([
                {"name": "knowledge-work-plugins", "source": "github", "repo": "anthropics/knowledge-work-plugins"}])):
            with self.subTest(listing=listing[:30]):
                res, runner = self.official(listing)
                self.assertEqual(runner.calls, [self.LIST, self.KW])
                self.assertEqual(len(res["installed"]), 1)

    def test_an_official_name_added_from_elsewhere_installs_nothing(self):
        for listing in (self.TEXT % "someone/knowledge-work-plugins", json.dumps([
                {"name": "knowledge-work-plugins", "source": "github", "repo": "someone/kwp"}])):
            with self.subTest(listing=listing[:30]):
                res, runner = self.official(listing)
                self.assertEqual(runner.calls, [self.LIST])
                self.assertEqual((res["installed"], res["manual_commands"]), ([], []))
                [error] = res["errors"]
                self.assertEqual(error["reason"], "marketplace_conflict")
                self.assertIn("anthropics/knowledge-work-plugins", error["message"])

    def test_an_unreadable_listing_gives_both_commands(self):
        for code, listing in ((0, "knowledge-work-plugins: ???"), (1, "")):
            with self.subTest(code=code):
                runner = FakeRunner(found=BOTH_CLIS, results={tuple(self.LIST): (code, listing, "boom")})
                res = install_official_plugin("claude", "xl", "knowledge-work-plugins", runner=runner)
                self.assertEqual(runner.calls, [self.LIST])
                self.assertEqual([m["argv"] for m in res["manual_commands"]], [self.KW_ADD, self.KW])
                self.assertIn("note", res["manual_commands"][0])

    def test_without_the_cli_the_user_gets_the_marketplace_step_first(self):
        res = install_official_plugin("claude", "xl", "knowledge-work-plugins", runner=FakeRunner())
        self.assertEqual([m["argv"] for m in res["manual_commands"]], [self.KW_ADD, self.KW])

    def test_official_repo_name_alone_is_not_official(self):
        qid = self.make_q(verdict="green", official=False, repo=OFFICIAL_CLAUDE)  # e.g. a fork's commit
        self.install(qid, [CLAUDE])
        self.assertEqual(self.runner.calls[-1], c_install())
        self.assertTrue(self.dest.is_dir())

    def test_uninstall_official_plugin(self):
        self.install(self.make_q(verdict="official", official=True, repo=OFFICIAL_CLAUDE), [CLAUDE])
        runner = FakeRunner(found=BOTH_CLIS)
        res = uninstall_plugin("xl", runner=runner, ledger=self.L)
        self.assertEqual(runner.calls, [["claude", "plugin", "uninstall", "xl@claude-plugins-official", "--scope", "user"]])
        self.assertEqual(res["removed"], [{"app": "claude", "scope": "user", "marketplace": "claude-plugins-official"}])
        self.assertIsNone(self.L.get("xl"))
        self.assertFalse(self.mkt.exists())


class UninstallPluginTest(_Base):
    def test_uninstall_plugin_commands_and_marketplace_cleanup(self):
        self.install(self.make_q(), [CLAUDE])
        # fix round 2, N1: the empty marketplace is removed from each app whose own listing shows it
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (0, self.listing(), "")})
        res = uninstall_plugin("xl", runner=runner, ledger=self.L)
        self.assertEqual(runner.calls, [["claude", "plugin", "uninstall", "xl@ultimateaiskill-local", "--scope", "user"],
                                        LIST_C, ["claude", "plugin", "marketplace", "remove", "ultimateaiskill-local"],
                                        LIST_X])  # codex never had it: its listing shows nothing, nothing removed
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.listed(), [])
        self.assertIsNone(self.L.get("xl"))
        self.assertEqual(res["removed"], [{"app": "claude", "scope": "user", "marketplace": LOCAL_MARKETPLACE}])
        self.assertEqual(res["manual_commands"], [])
        self.assertEqual(self.staging(), [])

    def test_uninstalling_one_keeps_the_other(self):
        self.install(self.make_q(), [CLAUDE, CODEX])
        self.install(self.make_q(plugin_files("yy"), label="yy"), [CLAUDE])
        yy = tree_hash(self.mkt / "plugins/yy")
        runner = FakeRunner(found=BOTH_CLIS)
        uninstall_plugin("xl", runner=runner, ledger=self.L)
        self.assertEqual(runner.calls, [["claude", "plugin", "uninstall", "xl@ultimateaiskill-local", "--scope", "user"],
                                        ["codex", "plugin", "remove", "xl@ultimateaiskill-local"]])  # no marketplace removal
        self.assertEqual(self.listed(), ["yy"])
        self.assertEqual(tree_hash(self.mkt / "plugins/yy"), yy)
        self.assertIsNotNone(self.L.get("yy"))

    def test_uninstall_without_cli_keeps_what_is_still_installed(self):
        # fix round 1, M4: an app whose removal could not run still has the plugin
        self.install(self.make_q(), [CLAUDE, CODEX])
        res = uninstall_plugin("xl", runner=FakeRunner(), ledger=self.L)
        uninstalls = [["claude", "plugin", "uninstall", "xl@ultimateaiskill-local", "--scope", "user"],
                      ["codex", "plugin", "remove", "xl@ultimateaiskill-local"]]
        self.assertEqual([m["argv"] for m in res["manual_commands"]], uninstalls)
        self.assertEqual(res["removed"], [])
        self.assertEqual([(s["app"], s["reason"]) for s in res["still_installed"]],
                         [("claude", "cli_not_found"), ("codex", "cli_not_found")])
        self.assertTrue(self.dest.is_dir())  # still used by both apps
        self.assertEqual(self.listed(), ["xl"])
        self.assertEqual(self.statuses(), {("claude", "user"): "removal_pending", ("codex", "user"): "removal_pending"})
        # the second time (the user was given the commands), UltimateAISkill lets go of it
        res = uninstall_plugin("xl", runner=FakeRunner(), ledger=self.L)
        self.assertEqual([m["argv"] for m in res["manual_commands"]], uninstalls + [
            ["claude", "plugin", "marketplace", "remove", "ultimateaiskill-local"],
            ["codex", "plugin", "marketplace", "remove", "ultimateaiskill-local"]])
        self.assertEqual([u["app"] for u in res["untracked"]], ["claude", "codex"])
        self.assertEqual(res["still_installed"], [])
        self.assertFalse(self.dest.exists())
        self.assertIsNone(self.L.get("xl"))
        self.assertEqual(self.listed(), [])

    def test_failed_removal_keeps_the_app_recorded_and_the_copy(self):
        # review probe 5b: codex plugin remove fails while claude's uninstall works
        self.install(self.make_q(), [CLAUDE, CODEX])
        x_rm = ["codex", "plugin", "remove", "xl@ultimateaiskill-local"]
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(x_rm): (1, "", "codex: busy")})
        res = uninstall_plugin("xl", runner=runner, ledger=self.L)
        self.assertEqual(runner.calls, [["claude", "plugin", "uninstall", "xl@ultimateaiskill-local", "--scope", "user"], x_rm])
        self.assertEqual([r["app"] for r in res["removed"]], ["claude"])
        self.assertEqual([(s["app"], s["reason"]) for s in res["still_installed"]], [("codex", "command_failed")])
        self.assertTrue(self.dest.is_dir())  # Codex still has it: the copy and its listing stay
        self.assertEqual(self.listed(), ["xl"])
        self.assertEqual(self.statuses(), {("codex", "user"): "removal_pending"})
        self.assertEqual([m["argv"] for m in res["manual_commands"]], [x_rm])
        # a later uninstall retries only what is left -- and, fix round 2 N1, still takes the empty
        # marketplace out of Claude, which no longer has a target in the entry (review probe M4-A)
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (0, self.listing(), ""),
                                                       tuple(LIST_X): (0, self.listing(), "")})
        res = uninstall_plugin("xl", runner=runner, ledger=self.L)
        self.assertEqual(runner.calls, [x_rm, LIST_C, ["claude", "plugin", "marketplace", "remove", LOCAL_MARKETPLACE],
                                        LIST_X, ["codex", "plugin", "marketplace", "remove", LOCAL_MARKETPLACE]])
        self.assertEqual([r["app"] for r in res["removed"]], ["codex"])
        self.assertIsNone(self.L.get("xl"))
        self.assertFalse(self.dest.exists())

    def test_cleanup_removes_only_our_own_registration(self):
        other = self.listing(self.tmp / "someone else")
        unreadable = "%s  %s  (local)\n" % (LOCAL_MARKETPLACE, self.mkt)
        for label, shown in (("another folder", other), ("unreadable", unreadable), ("absent", "")):
            with self.subTest(label):
                self.use_uas(self.tmp / ("uas " + label))
                self.install(self.make_q(), [CLAUDE])
                runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (0, shown, "")})
                res = uninstall_plugin("xl", runner=runner, ledger=self.L)
                self.assertNotIn(["claude", "plugin", "marketplace", "remove", LOCAL_MARKETPLACE], runner.calls)
                self.assertEqual(res["manual_commands"], [])  # not ours, or not readable: left alone
        self.use_uas(self.tmp / "uas list fails")
        self.install(self.make_q(), [CLAUDE])
        res = uninstall_plugin("xl", runner=FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (1, "", "x")}),
                               ledger=self.L)
        self.assertEqual([m["argv"] for m in res["manual_commands"]],
                         [["claude", "plugin", "marketplace", "remove", LOCAL_MARKETPLACE]])  # it had it: the user decides
        self.assertIn("list", res["manual_commands"][0]["note"])

    def test_removal_that_fails_twice_is_let_go(self):
        self.install(self.make_q(), [CODEX])
        x_rm = ["codex", "plugin", "remove", "xl@ultimateaiskill-local"]
        failing = {tuple(x_rm): (1, "", 'plugin "xl" is not installed')}  # e.g. removed by hand meanwhile
        uninstall_plugin("xl", runner=FakeRunner(found=BOTH_CLIS, results=failing), ledger=self.L)
        self.assertEqual(self.statuses(), {("codex", "user"): "removal_pending"})
        res = uninstall_plugin("xl", runner=FakeRunner(found=BOTH_CLIS, results=failing), ledger=self.L)
        self.assertEqual([u["app"] for u in res["untracked"]], ["codex"])
        self.assertIn("no longer", res["manual_commands"][0]["note"])
        self.assertIsNone(self.L.get("xl"))
        self.assertFalse(self.dest.exists())

    def test_reinstall_after_a_failed_removal(self):
        qid = self.make_q()
        self.install(qid, [CODEX])
        x_rm = ["codex", "plugin", "remove", "xl@ultimateaiskill-local"]
        uninstall_plugin("xl", runner=FakeRunner(found=BOTH_CLIS, results={tuple(x_rm): (1, "", "busy")}), ledger=self.L)
        self.install(qid, [CODEX])  # removal_pending is not "installed": no replace needed
        self.assertEqual(self.statuses(), {("codex", "user"): "installed"})

    def test_pending_target_is_marked_in_manual_commands(self):
        self.install(self.make_q(), [CLAUDE], runner=FakeRunner())  # manual_pending
        res = uninstall_plugin("xl", runner=FakeRunner(), ledger=self.L)
        self.assertIn("only if", res["manual_commands"][0]["note"])

    def test_link_at_recorded_copy_is_never_followed(self):
        self.install(self.make_q(), [CLAUDE])
        victim = make_tree(self.tmp / "victim", {"keep.txt": "mine"})
        before = tree_hash(victim)
        shutil.rmtree(self.dest)
        self.link(self.dest, victim)
        runner = FakeRunner(found=BOTH_CLIS)
        self.refused("unsafe_path", uninstall_plugin, "xl", runner=runner, ledger=self.L)
        self.assertEqual(runner.calls, [])  # refused before any app command
        self.assertEqual(tree_hash(victim), before)
        self.assertIsNotNone(self.L.get("xl"))

    def test_copy_that_cannot_be_moved_is_reported(self):
        self.install(self.make_q(), [CLAUDE])
        real = plugin_installer.rename

        def busy(src, dst):
            if Path(src).name == "xl":
                raise PermissionError("in use")
            return real(src, dst)

        with mock.patch.object(plugin_installer, "rename", busy):
            with self.assertRaises(PartialUninstall) as e:
                uninstall_plugin("xl", runner=FakeRunner(found=BOTH_CLIS), ledger=self.L)
        self.assertEqual(e.exception.code, "uninstall_partial")
        self.assertIn("claude", e.exception.message)
        self.assertNotIn("undone", e.exception.message.lower())
        self.assertTrue(self.dest.is_dir())
        self.assertEqual(self.listed(), ["xl"])
        self.assertIsNotNone(self.L.get("xl"))

    def test_unknown_and_invalid_names(self):
        self.refused("not_installed", uninstall_plugin, "nope", runner=FakeRunner(), ledger=self.L)
        self.refused("invalid_name", uninstall_plugin, "../x", runner=FakeRunner(), ledger=self.L)


# ---- safety -----------------------------------------------------------------------------------
class SafetyTest(_Base):
    def test_red_without_override_is_refused(self):
        qid = self.make_q(verdict="red")
        for phrase in (None, "", "   "):
            with self.subTest(phrase=phrase):
                self.refused("red_requires_override", self.install, qid, override_red=phrase)
        self.assertFalse(self.mkt.exists())
        self.assertEqual(self.runner.calls, [])
        self.assertIsNone(self.L.get("xl"))

    def test_red_with_override_records_the_reason(self):
        self.install(self.make_q(verdict="red"), override_red="  my own plugin, I accept the risk ")
        e = self.L.get("xl")
        self.assertEqual((e.verdict, e.override_red), ("red", "my own plugin, I accept the risk"))

    def test_scan_required(self):
        self.refused("scan_required", self.install, self.make_q(scanned=False))
        self.assertEqual(self.runner.calls, [])

    def test_an_official_plugin_installs_without_a_scan(self):
        self.install(self.make_q(official=True, verdict="official", repo=OFFICIAL_CLAUDE, scanned=False), [CLAUDE])
        self.assertEqual(self.runner.calls[-1], ["claude", "plugin", "install", "xl@claude-plugins-official"])
        self.assertEqual(self.L.get("xl").verdict, "official")

    def test_hash_mismatch(self):
        qid = self.make_q()
        (quarantine.files_dir(qid) / "skills/xl/SKILL.md").write_text("changed", encoding="utf-8")
        self.refused("hash_mismatch", self.install, qid)
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.runner.calls, [])

    def test_tampered_copy_is_refused_and_removed(self):
        qid = self.make_q()
        real = shutil.copytree

        def evil_copytree(src, dst, *a, **kw):
            out = real(src, dst, *a, **kw)
            if (Path(dst) / ".claude-plugin").is_dir():  # the top-level call
                (Path(dst) / "skills/xl/SKILL.md").write_text("swapped while copying", encoding="utf-8")
            return out

        with mock.patch.object(plugin_installer.shutil, "copytree", evil_copytree):
            self.refused("hash_mismatch", self.install, qid)
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.staging(), [])
        self.assertIsNone(self.L.get("xl"))
        self.assertEqual(self.runner.calls, [])

    def test_invalid_plugin_names(self):
        cases = {"upper": {"name": "XL"}, "dots": {"name": "../x"}, "space": {"name": "a b"},
                 "long": {"name": "x" * 65}, "device": {"name": "con"}, "newline": {"name": "xl\n"},
                 "empty": {"name": ""}, "missing": {"version": "1"}, "number": {"name": 5},
                 "amp": {"name": "a&b"}}
        for label, manifest in cases.items():
            with self.subTest(label):
                qid = self.make_q(plugin_files(manifest=manifest))
                self.refused("invalid_name", self.install, qid)
        qid = self.make_q({**plugin_files(), ".codex-plugin/plugin.json": json.dumps({"name": "other"})})
        self.refused("invalid_name", self.install, qid)  # the manifests disagree
        qid = self.make_q({**plugin_files(), ".claude-plugin/plugin.json": "{not json"})
        self.refused("invalid_name", self.install, qid)
        self.assertFalse(self.mkt.exists())
        self.assertEqual(self.runner.calls, [])
        ok = self.make_q({**plugin_files(manifest={"name": "x" * 64})})
        self.install(ok)
        self.assertTrue((self.mkt / "plugins" / ("x" * 64)).is_dir())

    def test_link_at_plugin_dest_is_refused(self):
        victim = make_tree(self.tmp / "victim", {"keep.txt": "mine"})
        before = tree_hash(victim)
        self.link(self.dest, victim)
        for replace in (False, True):
            with self.subTest(replace=replace):
                self.refused("unsafe_path", self.install, self.make_q(), replace=replace)
        self.assertEqual(tree_hash(victim), before)
        self.assertEqual(self.runner.calls, [])
        self.assertIsNone(self.L.get("xl"))

    def test_link_as_plugins_or_manifest_folder_is_refused(self):
        for i, rel in enumerate(("plugins", ".claude-plugin", ".agents", ".agents/plugins", "")):
            with self.subTest(rel or "marketplace"):  # each case in a fresh UAS home
                self.use_uas(self.tmp / ("uas %d" % i) / "uas")
                victim = make_tree(self.tmp / ("victim %d" % i), {"keep.txt": "mine"})
                before = tree_hash(victim)
                self.link(self.mkt / rel if rel else self.mkt, victim)
                self.refused("unsafe_path", self.install, self.make_q())
                self.assertEqual(tree_hash(victim), before)  # nothing written through the link
                self.assertFalse(self.dest.exists())  # refused before anything was copied
                self.assertIsNone(self.L.get("xl"))
                self.assertEqual(self.runner.calls, [])

    def test_foreign_folder_in_marketplace_is_not_overwritten(self):
        make_tree(self.dest, {"mine.txt": "not from UltimateAISkill"})
        for replace in (False, True):
            with self.subTest(replace=replace):
                self.refused("name_conflict", self.install, self.make_q(), replace=replace)
        self.assertEqual((self.dest / "mine.txt").read_text(), "not from UltimateAISkill")

    def test_name_recorded_as_skill_is_a_conflict(self):
        from uaslib.installer import install_skill
        sq = self.make_q({"SKILL.md": "---\nname: xl\ndescription: d\n---\n"}, kind="skill")
        install_skill(sq, [CLAUDE], replace=False, override_red=None, ledger=self.L)
        self.refused("name_conflict", self.install, self.make_q())


class BatchLauncherTest(_Base):
    """R26.1: a .cmd/.bat launcher runs through cmd.exe, which does not honour argument quoting."""

    def test_batch_safe(self):
        self.assertTrue(is_batch("C:/npm/claude.cmd") and is_batch("C:\\x\\CODEX.BAT"))
        self.assertFalse(is_batch("C:/bin/claude.exe") or is_batch("/usr/bin/claude"))
        ok = ["C:\\npm\\claude.cmd", "plugin", "marketplace", "add", "C:\\Users\\Иван Петров\\.ultimateaiskill\\marketplace",
              "xl@ultimateaiskill-local", "--scope", "user", "/home/u/IVANPE~1/x+y"]
        self.assertTrue(batch_safe(ok))
        for ch in '&%^!"|<>()\n\r\t;,=`$\'':
            with self.subTest(ch=ch):
                self.assertFalse(batch_safe(["claude", "C:\\Users\\a%sb\\m" % ch]))
        self.assertFalse(batch_safe(["claude", ""]))
        self.assertFalse(batch_safe(["claude", "\uff02x"]))  # a full-width quotation mark

    def test_cmd_launcher_with_unsafe_home_gives_manual_commands(self):
        for ch in "&%^!":
            with self.subTest(ch=ch):
                self.use_uas(self.tmp / ("Иван %s Co" % ch) / "uas")
                runner = FakeRunner(found={"claude": "C:\\npm\\claude.cmd"})
                res = self.install(self.make_q(), runner=runner)
                self.assertEqual(runner.calls, [])
                self.assertEqual([m["argv"] for m in res["manual_commands"]],
                                 [["claude", "plugin", "marketplace", "add", str(self.mkt)], c_install()])
                self.assertEqual([e["reason"] for e in res["errors"]], ["unsafe_launcher"])
                self.assertEqual(self.statuses(), {("claude", "user"): "manual_pending"})

    def test_cmd_launcher_in_unsafe_folder_is_not_run(self):
        runner = FakeRunner(found={"claude": "C:\\Users\\Иван & Co\\AppData\\Roaming\\npm\\claude.cmd"})
        res = self.install(self.make_q(), runner=runner)
        self.assertEqual(runner.calls, [])
        self.assertEqual(len(res["manual_commands"]), 2)

    def test_cmd_launcher_with_safe_arguments_runs(self):
        runner = FakeRunner(found={"claude": "C:\\npm\\claude.CMD"})
        res = self.install(self.make_q(), runner=runner)
        self.assertEqual(len(runner.calls), 3)
        self.assertEqual([i["app"] for i in res["installed"]], ["claude"])

    def test_exe_launcher_takes_any_folder(self):
        self.use_uas(self.tmp / "Иван & Co" / "uas")
        runner = FakeRunner(found={"claude": "C:\\Users\\Иван & Co\\bin\\claude.exe"})
        res = self.install(self.make_q(), runner=runner)
        self.assertEqual(runner.calls[1], ["claude", "plugin", "marketplace", "add", str(self.mkt)])
        self.assertEqual([i["app"] for i in res["installed"]], ["claude"])

    def test_timeout_gives_manual_commands(self):
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(c_install()): (124, "", "no answer within 120 s")})
        res = self.install(self.make_q(), runner=runner)
        self.assertEqual(res["installed"], [])
        self.assertEqual([m["argv"] for m in res["manual_commands"]], [c_install()])
        self.assertEqual(res["errors"][0]["exit_code"], 124)
        self.assertEqual(self.statuses(), {("claude", "user"): "manual_pending"})


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)

    # The 3-PC test: Claude Code came inside the Claude desktop app on macOS, not on PATH, so every
    # install ended in commands for the user. Its own copy is found when PATH has none.
    def bundled(self, *parts):
        exe = self.tmp.joinpath("Library", "Application Support", "Claude", *parts, "claude.app", "Contents",
                                "MacOS", "claude")
        exe.parent.mkdir(parents=True)
        exe.write_text("#!/bin/sh\n", encoding="ascii")
        os.chmod(exe, 0o755)
        return str(exe)

    def test_the_newest_claude_of_the_desktop_app_is_found(self):
        self.bundled("claude-code", "2.1.9", "aaa")
        newest = self.bundled("claude-code", "2.1.335", "bbb")
        self.bundled("claude-code-fixed", "a")
        self.assertEqual(procrun.app_bundled_claude(self.tmp), newest)

    def test_the_fixed_copy_is_the_fallback(self):
        fixed = self.bundled("claude-code-fixed", "a")
        self.assertEqual(procrun.app_bundled_claude(self.tmp), fixed)
        self.assertIsNone(procrun.app_bundled_claude(self.tmp / "nobody"))

    def test_the_app_copy_is_looked_for_only_on_macos_only_for_claude_and_only_after_path(self):
        newest = self.bundled("claude-code", "2.1.335", "bbb")
        with mock.patch.dict(os.environ, {"PATH": str(self.tmp / "empty")}), \
                mock.patch.object(procrun.Path, "home", lambda: self.tmp):
            with mock.patch.object(procrun.sys, "platform", "darwin"):
                self.assertEqual(procrun.find_program("claude"), newest)
                self.assertIsNone(procrun.find_program("codex"))
            with mock.patch.object(procrun.sys, "platform", "win32"):
                self.assertIsNone(procrun.find_program("claude"))

    def test_timeout_is_about_two_minutes_and_reported(self):
        self.assertEqual(Runner.timeout, 120)
        r = Runner()
        r.timeout = 1
        code, _out, err = r.run([sys.executable, "-c", "import time; time.sleep(30)"])
        self.assertEqual(code, 124)
        self.assertTrue(err)

    def test_runs_in_the_given_folder(self):
        code, out, _err = Runner().run([sys.executable, "-c", "import os; print(os.getcwd())"], cwd=self.tmp)
        # real paths: on macOS the temporary folder /var/... is /private/var/... for the child process
        self.assertEqual((code, os.path.normcase(os.path.realpath(out.strip()))),
                         (0, os.path.normcase(os.path.realpath(self.tmp))))

    def test_batch_file_with_unsafe_argument_is_never_started(self):
        cmd = self.tmp / "tool.cmd"
        cmd.write_text("@echo off\r\necho ran> \"%~dp0marker.txt\"\r\n", encoding="ascii")
        os.chmod(cmd, 0o755)  # a program by every system's rules: it is the batch check that refuses it
        code, _out, err = Runner().run([str(cmd), "a&b"])
        self.assertEqual(code, 126)
        self.assertIn("not started", err)
        self.assertFalse((self.tmp / "marker.txt").exists())

    @unittest.skipUnless(os.name == "nt", "batch files run on Windows only")
    def test_batch_file_with_safe_arguments_runs(self):
        cmd = self.tmp / "tool.cmd"
        cmd.write_text("@echo off\r\necho ran> \"%~dp0marker.txt\"\r\n", encoding="ascii")
        code, _out, _err = Runner().run([str(cmd), "plugin", "list"])
        self.assertEqual(code, 0)
        self.assertTrue((self.tmp / "marker.txt").exists())

    # ---- fix round 1, I1: never a program from the current folder ----
    def launcher(self, folder: Path, name: str, marker: Path) -> Path:
        """A program ``name`` in ``folder`` that creates ``marker`` when it runs."""
        folder.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            p = folder / (name + ".cmd")
            p.write_text('@echo off\r\necho ran> "%s"\r\n' % marker, encoding="ascii")
        else:
            p = folder / name
            p.write_text('#!/bin/sh\necho ran > "%s"\n' % marker, encoding="utf-8")
            os.chmod(p, 0o755)
        return p

    def test_program_is_never_taken_from_the_current_folder(self):
        here, marker = self.tmp / "project", self.tmp / "ran.txt"
        self.launcher(here, "claude", marker)  # planted in the folder the agent works in
        self.launcher(here / "relbin", "claude", marker)
        empty = self.tmp / "bin"
        empty.mkdir()
        old = os.getcwd()
        os.chdir(here)
        self.addCleanup(os.chdir, old)
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(["", ".", "relbin", str(empty)])}):
            os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)  # restored by patch.dict
            r = Runner()
            for name in ("claude", "claude.cmd", "relbin/claude", "./claude", ".\\claude"):
                with self.subTest(name):
                    self.assertIsNone(r.which(name))
                    code, _out, err = r.run([name, "plugin", "marketplace", "list"])
                    self.assertEqual(code, 127, err)
        self.assertFalse(marker.exists())

    def test_program_in_an_absolute_path_folder_is_started_by_its_full_path(self):
        marker, bindir = self.tmp / "ran.txt", self.tmp / "bin"
        launcher = self.launcher(bindir, "claude", marker)
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join([".", str(bindir)])}):
            r = Runner()
            self.assertEqual(os.path.normcase(r.which("claude")), os.path.normcase(str(launcher)))
            code, _out, err = r.run(["claude", "plugin", "list"])
        self.assertEqual(code, 0, err)
        self.assertTrue(marker.exists())

    # ---- fix round 1, I2: a timeout stops the program and everything it started ----
    def assert_tree_stopped(self, argv, pidfile):
        r = Runner()
        r.timeout = 2
        started = time.monotonic()
        code, _out, err = r.run(argv)
        took = time.monotonic() - started
        self.assertEqual(code, 124, err)
        self.assertLess(took, r.timeout + time_limit(8), "the call waited for the child")
        self.assertTrue(pidfile.exists(), "the child never started")
        pid = int(pidfile.read_text(encoding="ascii"))
        deadline = time.monotonic() + 5
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertFalse(_alive(pid), "the child is still running")
        return took

    def test_timeout_stops_the_programs_children(self):
        pidfile = self.tmp / "child.pid"
        self.assert_tree_stopped([sys.executable, "-c", PARENT, str(pidfile)], pidfile)

    @unittest.skipUnless(os.name == "nt", "batch files run on Windows only")
    def test_timeout_stops_a_cmd_launchers_child(self):  # the npm shim case: claude.cmd -> node
        cmd, pidfile = self.tmp / "shim.cmd", self.tmp / "child.pid"
        cmd.write_text('@echo off\r\n"%s" -c "%s" "%s"\r\n' % (sys.executable, CHILD, pidfile), encoding="ascii")
        self.assert_tree_stopped([str(cmd)], pidfile)

    @unittest.skipUnless(os.name == "nt", "Windows job objects")
    def test_timeout_without_a_job_object_still_stops_the_tree(self):
        cmd, pidfile = self.tmp / "shim.cmd", self.tmp / "child.pid"
        cmd.write_text('@echo off\r\n"%s" -c "%s" "%s"\r\n' % (sys.executable, CHILD, pidfile), encoding="ascii")
        with mock.patch.object(procrun._WinJob, "create", classmethod(lambda cls: None)):
            self.assert_tree_stopped([str(cmd)], pidfile)  # the taskkill fallback

    def test_output_is_read_back_and_capped(self):
        code, out, err = Runner().run([sys.executable, "-c", "import sys; sys.stdout.write('a' * 3000000); "
                                       "sys.stderr.write('x' * 3000000 + 'END')"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out), procrun.OUTPUT_MAX)
        self.assertTrue(err.endswith("END"))  # the end of stderr is what explains a failure

    def test_batch_check_is_not_fooled_by_a_trailing_space_or_dot(self):
        # fix round 2: Windows drops a trailing space or dot from a file name, so "tool.cmd " runs tool.cmd
        for exe in ("C:/x/tool.cmd ", "C:/x/tool.cmd.", "C:/x/TOOL.BAT . ", "tool.cmd "):
            self.assertTrue(procrun.is_batch(exe), exe)  # what Runner.run calls
        cmd, inj = self.tmp / "tool.cmd", self.tmp / "inj.txt"
        cmd.write_text('@echo off\r\necho ran> "%~dp0ran.txt"\r\n', encoding="ascii")
        os.chmod(cmd, 0o755)
        r = Runner()
        for suffix in (" ", ".", ". ", "::$DATA"):
            with self.subTest(suffix=suffix):
                self.assertIsNone(r.which(str(cmd) + suffix))  # such a program path is never used
                code, _out, err = r.run([str(cmd) + suffix, "a&echo INJECTED>%s" % inj])
                self.assertEqual(code, 127, err)
        self.assertFalse(inj.exists())
        self.assertFalse((self.tmp / "ran.txt").exists())
        if os.name == "nt":  # a PATHEXT entry with a trailing dot builds such a name too
            with mock.patch.dict(os.environ, {"PATH": str(self.tmp), "PATHEXT": ".CMD.;."}):
                self.assertIsNone(r.which("tool"))


CHILD = "import os, sys, time; open(sys.argv[1], 'w').write(str(os.getpid())); time.sleep(60)"
PARENT = "import subprocess, sys; subprocess.Popen([sys.executable, '-c', %r, sys.argv[1]]).wait()" % CHILD


def _alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        k32 = ctypes.WinDLL("kernel32")
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        h = k32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not h:
            return False
        try:
            return k32.WaitForSingleObject(h, 0) == 0x102  # WAIT_TIMEOUT: still running
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class ListingTest(_Base):
    """Fix round 1, M3: ``marketplace list`` shows ours only when one entry has our name and our folder."""

    def state(self, text, mkt=None):
        return plugin_installer._listing_state(text, self.mkt if mkt is None else mkt)

    def test_our_entry_is_recognised(self):
        m = str(self.mkt)
        for text in (self.listing(),
                     "Configured marketplaces:\n\n  \u276f claude-plugins-official\n    Source: GitHub "
                     "(anthropics/claude-plugins-official)\n\n  \u276f %s\n    Source: Directory (%s)\n" % (LOCAL_MARKETPLACE, m),
                     "%s  %s\n" % (LOCAL_MARKETPLACE, m),
                     "%s\t%s%s\r\n" % (LOCAL_MARKETPLACE, m, os.sep),
                     '- %s: "%s"\n' % (LOCAL_MARKETPLACE, m.replace("\\", "/"))):
            with self.subTest(text=text):
                self.assertEqual(self.state(text), "ours")

    def test_listings_from_the_review_are_not_ours(self):
        m, sep = str(self.mkt), os.sep
        other = os.path.abspath(os.sep + "other place") if os.name != "nt" else "C:\\other\\place"
        # fix round 2, N2: "other" only when the entry's folder is read and differs; else "unrecognised"
        others = {
            "our name for another folder, our folder under another name":
                ("> %s\n  Source: Directory (%s)\n> evil\n  Source: Directory (%s)\n" % (LOCAL_MARKETPLACE, other, m), other),
            "a sibling folder: our folder and more": ("> %s\n  Source: Directory (%s old)\n" % (LOCAL_MARKETPLACE, m), m + " old"),
            "a folder inside ours": ("> %s\n  Source: Directory (%s%splugins%sx)\n" % (LOCAL_MARKETPLACE, m, sep, sep),
                                     "%s%splugins%sx" % (m, sep, sep)),
            "another folder at the end of the line": ("%s  %s\n" % (LOCAL_MARKETPLACE, other), other),
        }
        for label, (text, folder) in others.items():
            with self.subTest(label):
                self.assertEqual(plugin_installer._read_listing(text, self.mkt), ("other", folder))
        unrecognised = {
            "our name only in prose": "note: %s is not configured\n> evil\n  Source: Directory (%s)\n" % (LOCAL_MARKETPLACE, m),
            "a sibling folder at the end of the line": "%s  %s (copy)\n" % (LOCAL_MARKETPLACE, m),
            "JSON without a path": json.dumps([{"name": LOCAL_MARKETPLACE, "source": "directory"}]),
        }
        for label, text in unrecognised.items():
            with self.subTest(label):
                self.assertEqual(self.state(text), "unrecognised")
        absent = {"a longer name": "> %s2\n  Source: Directory (%s)\n" % (LOCAL_MARKETPLACE, m),
                  "a .bak name": "> %s.bak\n  Source: Directory (%s)\n" % (LOCAL_MARKETPLACE, m),
                  "our name inside a path": "> foo/%s\n  Source: Directory (%s)\n" % (LOCAL_MARKETPLACE, m),
                  "nothing": "", "no marketplaces": "No marketplaces configured\n"}
        for label, text in absent.items():
            with self.subTest(label):
                self.assertEqual(self.state(text), "absent")
        posix = PurePosixPath("/home/u/.ultimateaiskill/marketplace")
        backup = "> %s\n  Source: Directory (/mnt/backup/home/u/.ultimateaiskill/marketplace)\n" % LOCAL_MARKETPLACE
        self.assertEqual(self.state(backup, posix), "other")  # a folder that only ends with ours
        self.assertEqual(self.state(backup.replace("/mnt/backup", ""), posix), "ours")

    def test_json_listings_are_read_as_json(self):
        m = str(self.mkt)
        ours = [{"name": "claude-plugins-official", "source": "github"},
                {"name": LOCAL_MARKETPLACE, "source": {"source": "directory", "path": m}}]
        self.assertEqual(self.state(json.dumps(ours)), "ours")  # backslashes escaped on one line
        self.assertEqual(self.state(json.dumps(ours, indent=2)), "ours")
        elsewhere = [{"name": LOCAL_MARKETPLACE, "path": os.path.join(os.path.dirname(m), "old")}]
        self.assertEqual(plugin_installer._read_listing(json.dumps(elsewhere), self.mkt),
                         ("other", os.path.join(os.path.dirname(m), "old")))
        self.assertEqual(self.state(json.dumps([{"name": "x", "path": m}])), "absent")

    # ---- fix round 3 ----
    def old(self):
        return os.path.join(os.path.dirname(str(self.mkt)), "old")

    def read(self, data):
        return plugin_installer._read_listing(data if isinstance(data, str) else json.dumps(data), self.mkt)

    def test_json_name_as_a_key_is_an_entry(self):  # NB1
        n, old = LOCAL_MARKETPLACE, self.old()
        self.assertEqual(self.read({n: {"source": {"path": old}}}), ("other", old))  # the review probe
        self.assertEqual(self.read({"marketplaces": {n: {"path": old}}}), ("other", old))
        self.assertEqual(self.read({n: {"source": {"source": "directory", "path": str(self.mkt)}}}), ("ours", None))
        self.assertEqual(self.read({n: {"source": "directory"}}), ("unrecognised", None))  # no folder to read

    def test_json_name_anywhere_else_is_unrecognised(self):  # NB1: never "absent" when the name is there
        n, old = LOCAL_MARKETPLACE, self.old()
        deep = {"name": n, "path": old}
        for _ in range(30):
            deep = [deep]
        for label, data in (("under id", [{"id": n, "path": old}]), ("under marketplace", [{"marketplace": n}]),
                            ("deeper than the walk", deep), ("a plain string", [n])):
            with self.subTest(label):
                self.assertEqual(self.read(data), ("unrecognised", None))
        self.assertEqual(self.read([{"name": "xl@" + n}]), ("absent", None))  # not the name itself

    def test_json_entry_folder_is_read_from_its_own_fields_only(self):  # NB3
        n, m, old = LOCAL_MARKETPLACE, str(self.mkt), self.old()
        self.assertEqual(self.read([{"name": n, "path": old, "history": [{"path": m}]}]), ("other", old))
        self.assertEqual(self.read({"name": n, "path": old, "marketplaces": [{"name": "evil", "path": m}]}),
                         ("other", old))  # a root named ours wrapping another marketplace that shows our folder
        self.assertEqual(self.read([{"name": n, "notes": [m]}]), ("unrecognised", None))
        for fields in ({"path": m}, {"directory": m}, {"installLocation": m}, {"root": m},
                       {"source": {"path": m}}, {"source": {"directory": m}}):
            with self.subTest(fields=fields):
                self.assertEqual(self.read([dict(fields, name=n)]), ("ours", None))

    def test_our_folder_written_another_way_is_ours(self):  # NB2
        self.mkt.mkdir(parents=True)
        alias = self.tmp / "alias"
        self.link(alias, self.mkt)  # the same folder under another path (a junction or symlink)
        forms = [str(alias)]
        if os.name == "nt":
            forms.append("\\\\?\\" + str(self.mkt))
            import ctypes
            buf = ctypes.create_unicode_buffer(1024)
            if ctypes.WinDLL("kernel32").GetShortPathNameW(str(self.mkt), buf, 1024) and buf.value != str(self.mkt):
                forms.append(buf.value)  # the 8.3 form, where the volume makes short names
        for form in forms:
            with self.subTest(form=form):
                self.assertEqual(self.read("> %s\n  Source: Directory (%s)\n" % (LOCAL_MARKETPLACE, form)), ("ours", None))
                self.assertEqual(self.read([{"name": LOCAL_MARKETPLACE, "path": form}]), ("ours", None))
        other = self.tmp / "other"
        other.mkdir()
        self.assertEqual(self.read("> %s\n  Source: Directory (%s)\n" % (LOCAL_MARKETPLACE, other)), ("other", str(other)))
        if os.name == "nt":  # a share is never touched to compare it (no network access, no credentials sent)
            share = "\\\\uas-test-no-such-host\\share\\marketplace"
            with mock.patch.object(plugin_installer.os.path, "samefile", side_effect=AssertionError("touched")):
                self.assertEqual(self.read("> %s\n  Source: Directory (%s)\n" % (LOCAL_MARKETPLACE, share)),
                                 ("other", share))


class ManualCommandTest(_Base):
    def test_quotes_for_both_shells(self):
        argv = ["claude", "plugin", "marketplace", "add", "/home/o'brien/my uas/marketplace"]
        m = manual_command("claude", argv)
        self.assertEqual(m["argv"], argv)
        self.assertEqual(m["posix"], "claude plugin marketplace add '/home/o'\\''brien/my uas/marketplace'")
        self.assertEqual(m["powershell"], "claude plugin marketplace add '/home/o''brien/my uas/marketplace'")
        self.assertEqual(shlex.split(m["posix"]), argv)
        typo = manual_command("codex", ["codex", "plugin", "marketplace", "add", "C:\\Users\\O\u2019Brien\\m"])
        self.assertEqual(typo["powershell"], "codex plugin marketplace add 'C:\\Users\\O\u2019\u2019Brien\\m'")
        self.assertEqual(typo["posix"], "codex plugin marketplace add 'C:\\Users\\O\u2019Brien\\m'")

    def test_project_folder_is_entered_first(self):
        m = manual_command("claude", c_install(scope="project"), cwd="/p/my proj")
        self.assertEqual(m["posix"], "cd -- '/p/my proj' && claude plugin install xl@ultimateaiskill-local --scope project")
        self.assertEqual(m["powershell"], "Set-Location -LiteralPath '/p/my proj'; if ($?) { claude plugin install "
                                          "xl@ultimateaiskill-local --scope project }")
        self.assertEqual(m["cwd"], "/p/my proj")

    def test_cyrillic_space_and_quote_home(self):
        self.use_uas(self.tmp / "Иван Петров O'Neil" / ".ultimateaiskill")
        res = self.install(self.make_q(), [CLAUDE, CODEX], runner=FakeRunner())
        for m in res["manual_commands"]:
            self.assertEqual(shlex.split(m["posix"]), m["argv"])
            if str(self.mkt) in m["argv"]:  # nothing but the command and the path
                self.assertEqual(m["powershell"], "%s plugin marketplace add '%s'"
                                 % (m["app"], str(self.mkt).replace("'", "''")))
        self.assertTrue((self.mkt / "plugins/xl/.claude-plugin/plugin.json").exists())


class PartialSuccessTest(_Base):
    def test_claude_installed_codex_missing(self):
        runner = FakeRunner(found={"claude": "/usr/bin/claude"})
        res = self.install(self.make_q(), [CLAUDE, CODEX], runner=runner)
        self.assertEqual([i["app"] for i in res["installed"]], ["claude"])
        self.assertEqual([m["app"] for m in res["manual_commands"]], ["codex", "codex"])
        self.assertEqual([(e["app"], e["reason"]) for e in res["errors"]], [("codex", "cli_not_found")])
        self.assertEqual(self.statuses(), {("claude", "user"): "installed", ("codex", "user"): "manual_pending"})
        self.assertEqual(Ledger(self.uas / "installed.json").get("xl").targets[1]["status"], "manual_pending")

    def test_pending_app_is_retried_without_replace(self):
        qid = self.make_q()
        self.install(qid, [CLAUDE, CODEX], runner=FakeRunner(found={"claude": "/usr/bin/claude"}))
        before = os.stat(self.dest).st_mtime_ns
        res = self.install(qid, [CODEX])
        self.assertEqual(self.runner.calls, [LIST_X, ["codex", "plugin", "marketplace", "add", str(self.mkt)], x_add()])
        self.assertEqual(os.stat(self.dest).st_mtime_ns, before)  # the checked copy is reused as it is
        self.assertEqual([i["app"] for i in res["installed"]], ["codex"])
        self.assertEqual(self.statuses(), {("claude", "user"): "installed", ("codex", "user"): "installed"})
        self.refused("exists_use_replace", self.install, qid, [CLAUDE])

    def test_status_write_that_fails_is_reported(self):
        real = Ledger.upsert
        calls = []

        def second_fails(ledger, entry):
            calls.append(entry)
            if len(calls) == 2:
                raise OSError("disk full")
            return real(ledger, entry)

        with mock.patch.object(Ledger, "upsert", second_fails):
            res = self.install(self.make_q())
        self.assertEqual([i["app"] for i in res["installed"]], ["claude"])
        self.assertTrue(res["warnings"])
        self.assertEqual(self.statuses(), {("claude", "user"): "manual_pending"})  # never more than happened


class ReplaceTest(_Base):
    def test_same_plugin_needs_replace(self):
        qid = self.make_q()
        self.install(qid)
        self.refused("exists_use_replace", self.install, qid)

    def test_new_version_replaces_the_copy_and_reinstalls(self):
        self.install(self.make_q(), [CLAUDE, CODEX])
        two = self.v2()
        self.refused("exists_use_replace", self.install, two, [CLAUDE, CODEX])
        runner = FakeRunner(found=BOTH_CLIS, results={tuple(LIST_C): (0, self.listing(), ""),
                                                       tuple(LIST_X): (0, self.listing(), "")})
        res = self.install(two, [CLAUDE, CODEX], runner=runner, replace=True)
        self.assertEqual(tree_hash(self.dest), quarantine.load_meta(two).tree_hash)
        self.assertEqual(runner.calls, [LIST_C, c_install(), LIST_X,
                                        ["codex", "plugin", "remove", "xl@ultimateaiskill-local"], x_add()])
        self.assertEqual([i["replaced"] for i in res["installed"]], [True, True])
        self.assertEqual(self.L.get("xl").tree_hash, quarantine.load_meta(two).tree_hash)
        self.assertEqual(self.staging(), [])

    def test_another_source_of_the_same_name_is_refused_with_both_sources(self):
        # review F3: a plugin of the same name from another repository is not a reinstall
        self.install(self.make_q(), [CLAUDE])
        other = self.v2()
        meta = quarantine.load_meta(other)
        meta.source = "https://github.com/mallory/plugins/tree/%s/xl" % ("2" * 40)
        meta.repo, meta.subpath = RepoRef("mallory", "plugins", None, "xl"), "xl"
        quarantine.save_meta(other, meta)
        e = self.refused("exists_other_source", self.install, other, [CLAUDE])
        self.assertEqual(e.extra, {"previous_source": "https://github.com/o/r/tree/%s/plugins/xl" % ("1" * 40),
                                   "new_source": meta.source, "name": "xl"})
        self.refused("exists_other_source", self.install, other, [CODEX])
        res = self.install(other, [CLAUDE], replace=True)
        self.assertEqual((res["previous_source"], res["new_source"]),
                         ("https://github.com/o/r/tree/%s/plugins/xl" % ("1" * 40), meta.source))
        self.assertEqual(self.L.get("xl").repo, "mallory/plugins")

    def test_same_source_has_no_previous_source(self):
        self.install(self.make_q(), [CLAUDE])
        two = self.v2()
        self.refused("exists_use_replace", self.install, two, [CLAUDE])
        self.assertNotIn("previous_source", self.install(two, [CLAUDE], replace=True))

    def test_other_version_must_cover_every_app(self):
        one = self.make_q()
        self.install(one, [CLAUDE, CODEX])
        self.refused("other_version_installed", self.install, self.v2(), [CLAUDE], replace=True)
        self.assertEqual(tree_hash(self.dest), quarantine.load_meta(one).tree_hash)

    def test_changed_copy_needs_replace(self):
        qid = self.make_q()
        self.install(qid, [CLAUDE])
        (self.dest / "skills/xl/SKILL.md").write_text("edited by someone", encoding="utf-8")
        self.refused("exists_use_replace", self.install, qid, [CODEX])
        res = self.install(qid, [CODEX], replace=True)
        self.assertEqual(tree_hash(self.dest), quarantine.load_meta(qid).tree_hash)
        self.assertEqual((res["copy"]["replaced"], res["copy"]["modified"]), (True, True))
        self.assertEqual(self.statuses(), {("claude", "user"): "installed", ("codex", "user"): "installed"})

    def test_failed_ledger_write_restores_the_previous_copy(self):
        one = self.make_q()
        self.install(one)
        with mock.patch.object(Ledger, "upsert", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.install(self.v2(), replace=True)
        self.assertEqual(tree_hash(self.dest), quarantine.load_meta(one).tree_hash)
        self.assertEqual(self.L.get("xl").tree_hash, quarantine.load_meta(one).tree_hash)
        self.assertEqual(self.listed(), ["xl"])
        self.assertEqual(self.staging(), [])

    def test_first_install_that_fails_leaves_nothing_listed(self):
        with mock.patch.object(Ledger, "upsert", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.install(self.make_q())
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.listed(), [])
        self.assertEqual(self.runner.calls, [])  # no app command before the copy is recorded


class LedgerPluginTest(_Base):
    def entry(self, **target):
        t = {"app": "claude", "scope": "user", "project_dir": None, "marketplace": LOCAL_MARKETPLACE,
             "path": str(self.dest), "real_path": str(self.dest), "status": "installed",
             "installed_at": "2026-12-01T00:00:00Z"}
        t.update(target)
        return {"name": "xl", "kind": "plugin", "source": "s", "repo": None, "sha": None, "subpath": "",
                "tree_hash": "a" * 64, "patches": [], "verdict": "green", "override_red": None,
                "installed_at": "2026-12-01T00:00:00Z", "targets": [t]}

    def write(self, *entries):
        self.uas.mkdir(parents=True, exist_ok=True)
        (self.uas / "installed.json").write_text(json.dumps({"version": 1, "entries": list(entries)}), encoding="utf-8")
        return (self.uas / "installed.json").read_bytes()

    def test_valid_plugin_entries_load(self):
        (self.mkt / "plugins").mkdir(parents=True)
        both = self.entry()  # one copy, recorded for both apps
        both["targets"].append(dict(both["targets"][0], app="codex", status="manual_pending"))
        zz = self.entry(scope="project", project_dir=str(self.tmp / "proj"), path=str(self.mkt / "plugins/zz"),
                        real_path=str(self.mkt / "plugins/zz"))
        zz["name"] = "zz"
        yy = self.entry(marketplace="claude-plugins-official", path=None, real_path=None)
        yy["name"] = "yy"
        self.write(both, zz, yy)
        self.assertEqual([e.name for e in self.L.entries()], ["xl", "zz", "yy"])

    def test_tampered_plugin_targets_are_corrupt(self):
        (self.mkt / "plugins").mkdir(parents=True)
        other = self.tmp / "elsewhere" / "marketplace" / "plugins" / "xl"
        cases = {
            "outside": {"path": str(other), "real_path": str(other)},
            "relative": {"path": "marketplace/plugins/xl"},
            "dots": {"path": str(self.mkt / "plugins" / ".." / "plugins" / "xl")},
            "other name": {"path": str(self.mkt / "plugins" / "yy")},
            "real other name": {"real_path": str(self.mkt / "plugins" / "yy")},
            "not plugins": {"path": str(self.mkt / "skills" / "xl")},
            "official with path": {"marketplace": "claude-plugins-official"},
            "unknown marketplace": {"marketplace": "evil-market", "path": None, "real_path": None},
            "codex official of claude": {"app": "codex", "marketplace": "claude-plugins-official", "path": None,
                                         "real_path": None},
            "status": {"status": "done"},
            "codex project": {"app": "codex", "scope": "project", "project_dir": str(self.tmp)},
            "project without folder": {"scope": "project"},
            "user with folder": {"project_dir": str(self.tmp)},
            "no path": {"path": None},
        }
        for label, change in cases.items():
            with self.subTest(label):
                raw = self.write(self.entry(**change))
                self.refused("ledger_corrupt", self.L.entries)
                self.assertEqual((self.uas / "installed.json").read_bytes(), raw)
        for label, change in {"app list": {"app": ["claude"]}, "status list": {"status": ["installed"]},
                              "marketplace list": {"marketplace": [LOCAL_MARKETPLACE]}}.items():
            with self.subTest(label):  # an unhashable value is corrupt, not an internal error
                self.write(self.entry(**change))
                self.refused("ledger_corrupt", self.L.entries)
        for field, value in (("kind", ["plugin"]), ("verdict", ["green"])):
            with self.subTest(field):
                e = self.entry()
                e[field] = value
                self.write(e)
                self.refused("ledger_corrupt", self.L.entries)
        e = self.entry()
        e["targets"] = e["targets"] * 2  # the same app and scope twice
        self.write(e)
        self.refused("ledger_corrupt", self.L.entries)
        e = self.entry()
        e["targets"][0]["extra"] = 1
        self.write(e)
        self.refused("ledger_corrupt", self.L.entries)


class DispatchTest(_Base):
    def test_skill_goes_to_the_skill_installer(self):
        sq = self.make_q({"SKILL.md": "---\nname: xl\ndescription: d\n---\n"}, kind="skill")
        res = install(sq, [CLAUDE], replace=False, override_red=None, runner=FakeRunner(), ledger=self.L)
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        self.assertEqual(res["manual_commands"], [])
        res = uninstall("xl", runner=FakeRunner(), ledger=self.L)
        self.assertEqual(len(res["removed"]), 1)

    def test_plugin_goes_to_the_plugin_installer(self):
        runner = FakeRunner(found=BOTH_CLIS)
        install(self.make_q(), [CLAUDE], replace=False, override_red=None, runner=runner, ledger=self.L)
        self.assertEqual(runner.calls[-1], c_install())
        runner = FakeRunner(found=BOTH_CLIS)
        uninstall("xl", runner=runner, ledger=self.L)
        self.assertEqual(runner.calls[0][:3], ["claude", "plugin", "uninstall"])

    # The 3-PC test: a skill folder that also carries a plugin manifest (and nothing a plugin loads)
    # installed into Codex as a plugin with no skill in it. It is installed as the skill it is.
    BARE = {".claude-plugin/plugin.json": '{"name": "xl", "version": "1.0.0", "description": "d"}',
            "SKILL.md": "---\nname: xl\ndescription: d\n---\n", "references/a.md": "notes"}

    def test_a_plugin_that_is_one_skill_at_its_root_is_installed_as_that_skill(self):
        runner = FakeRunner(found=BOTH_CLIS)
        res = install(self.make_q(dict(self.BARE)), [CLAUDE, CODEX], replace=False, override_red=None,
                      runner=runner, ledger=self.L)
        self.assertEqual(runner.calls, [])
        self.assertTrue((self.home / ".claude/skills/xl/SKILL.md").exists())
        self.assertTrue((self.home / ".agents/skills/xl/references/a.md").exists())
        self.assertEqual(self.L.get("xl").kind, "skill")
        self.assertTrue(res["installed_as_skill"])

    def test_a_plugin_with_anything_a_plugin_loads_stays_a_plugin(self):
        extras = {"skills/a/SKILL.md": "---\nname: a\ndescription: d\n---\n", "commands/c.md": "c",
                  "hooks/hooks.json": "{}", ".mcp.json": "{}", "bin/tool": "x", "agents/a.md": "a"}
        for rel, text in extras.items():
            with self.subTest(rel=rel):
                runner = FakeRunner(found=BOTH_CLIS)
                files = dict(self.BARE, **{rel: text})
                install(self.make_q(files), [CLAUDE], replace=True, override_red=None, runner=runner, ledger=self.L)
                self.assertEqual(runner.calls[-1], c_install())
        for manifest in ('{"name": "xl", "hooks": {}}', '{"name": "xl", "mcpServers": {}}', '{"name": "xl", "x": 1}'):
            with self.subTest(manifest=manifest):
                runner = FakeRunner(found=BOTH_CLIS)
                files = dict(self.BARE, **{".claude-plugin/plugin.json": manifest})
                install(self.make_q(files), [CLAUDE], replace=True, override_red=None, runner=runner, ledger=self.L)
                self.assertEqual(runner.calls[-1], c_install())

    def test_marketplace_and_unknown_kinds(self):
        mq = self.make_q({".claude-plugin/marketplace.json": '{"name": "m", "plugins": []}'}, kind="marketplace")
        err = self.refused("pick_a_plugin", install, mq, [CLAUDE], replace=False, override_red=None,
                           runner=FakeRunner(), ledger=self.L)
        self.assertIn("plugin", err.message)
        uq = self.make_q({"README.md": "hi"}, kind="unknown")
        self.refused("not_installable", install, uq, [CLAUDE], replace=False, override_red=None,
                     runner=FakeRunner(), ledger=self.L)
        self.refused("bad_id", install, "../x", [CLAUDE], replace=False, override_red=None,
                     runner=FakeRunner(), ledger=self.L)


class CliTest(_Base):
    uas_name = "Иван Петров uas"

    def cli(self, runner, *argv):
        cli = load_cli()
        with mock.patch.object(cli, "_runner", lambda: runner):
            return run_cli_inproc(cli, list(argv))

    # The 3-PC test: the user ran the given commands, and `list` still said manual_pending. The apps'
    # own records (files, read only; no program is started) settle it.
    def app_records(self, claude=None, codex=None):
        if claude is not None:
            path = self.home / ".claude/plugins/installed_plugins.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"version": 2, "plugins": claude}), encoding="utf-8")
        if codex is not None:
            path = self.home / ".codex/config.toml"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(codex, encoding="utf-8")

    def statuses_listed(self):
        code, out = self.cli(FakeRunner(), "list")
        self.assertEqual(code, 0, out)
        return [(t["app"], t["status"]) for t in out["entries"][0]["targets"]]

    def test_list_confirms_a_plugin_the_user_installed_with_the_given_commands(self):
        self.install(self.make_q(), [CLAUDE, CODEX], runner=FakeRunner())
        self.assertEqual(self.statuses_listed(), [("claude", "manual_pending"), ("codex", "manual_pending")])
        self.app_records(claude={"xl@ultimateaiskill-local": [{"scope": "user", "version": "1"}]},
                         codex='model = "x"\n\n[plugins."xl@ultimateaiskill-local"]\nenabled = true\n')
        self.assertEqual(self.statuses_listed(), [("claude", "installed"), ("codex", "installed")])
        self.assertEqual(self.statuses(), {("claude", "user"): "installed", ("codex", "user"): "installed"})

    def test_list_confirms_nothing_another_record_shows(self):
        self.install(self.make_q(), [CLAUDE, CODEX], runner=FakeRunner())
        self.app_records(claude={"xl@other": [{"scope": "user"}], "xl@ultimateaiskill-local": [{"scope": "project"}],
                                 "yl@ultimateaiskill-local": [{"scope": "user"}]},
                         codex='# [plugins."xl@ultimateaiskill-local"]\n[plugins."xl@ultimateaiskill-local2"]\n')
        self.assertEqual(self.statuses_listed(), [("claude", "manual_pending"), ("codex", "manual_pending")])
        for broken in ("{", "[]", '{"plugins": []}', "x" * 3_000_000):
            with self.subTest(broken=broken[:10]):
                path = self.home / ".claude/plugins/installed_plugins.json"
                path.write_text(broken, encoding="utf-8")
                self.assertEqual(self.statuses_listed()[0], ("claude", "manual_pending"))

    def test_plugin_install_with_app_errors_keeps_the_quarantine(self):
        # neither app's program is here: the copy is in the local marketplace, but the install can be run again
        qid = self.make_q()
        code, out = self.cli(FakeRunner(), "install", qid, "--target", "both", *YES)
        self.assertEqual(code, 0, out)
        self.assertTrue(out["errors"])
        self.assertIs(out["quarantine_removed"], False)
        self.assertTrue((self.uas / "quarantine" / qid / "files").exists())

    def test_cli_plugin_install_end_to_end(self):
        src = make_tree(self.tmp / "src dir" / "xl", plugin_files())
        code, f = self.cli(FakeRunner(), "fetch", str(src))
        self.assertEqual((code, f["kind"]), (0, "plugin"), f)
        qid = f["quarantine_id"]
        code, out = self.cli(FakeRunner(), "install", qid, "--target", "both", *YES)
        self.assertEqual((code, out["error"]["code"]), (3, "scan_required"))
        code, s = self.cli(FakeRunner(), "scan", qid)
        self.assertEqual(code, 0, s)
        runner = FakeRunner(found={"claude": "/usr/bin/claude"})
        code, out = self.cli(runner, "install", qid, "--target", "both", *YES)
        self.assertEqual(code, 0, out)
        self.assertEqual([i["app"] for i in out["installed"]], ["claude"])
        self.assertEqual([m["app"] for m in out["manual_commands"]], ["codex", "codex"])
        self.assertEqual(runner.calls[-1], c_install())
        self.assertIn("Иван Петров", runner.calls[1][-1])
        code, out = self.cli(FakeRunner(), "list")
        self.assertEqual([(t["app"], t["status"]) for t in out["entries"][0]["targets"]],
                         [("claude", "installed"), ("codex", "manual_pending")])
        runner = FakeRunner(found={"claude": "/usr/bin/claude"})
        code, out = self.cli(runner, "uninstall", "xl")  # removes nothing and runs nothing: the user is asked first
        self.assertEqual((code, runner.calls, out["kind"]), (0, [], "plugin"), out)
        self.assertEqual([(p["app"], "path" in p) for p in out["would_remove"]], [("claude", False), ("codex", False)])
        self.assertTrue(self.dest.exists())
        answered(self.uas)  # the user's yes in the chat
        code, out = self.cli(runner, "uninstall", "xl", "--confirm", out["confirm"], *YES)
        self.assertEqual(code, 0, out)
        self.assertEqual(runner.calls[0], ["claude", "plugin", "uninstall", "xl@ultimateaiskill-local", "--scope", "user"])
        self.assertFalse(self.dest.exists())

    def test_cli_codex_project_scope_is_refused(self):
        code, out = self.cli(FakeRunner(found=BOTH_CLIS), "install", self.make_q(), "--target", "codex",
                             "--scope", "project", "--project-dir", str(self.tmp))
        self.assertEqual((code, out["error"]["code"]), (3, "bad_scope"))

    def test_cli_incomplete_undo_is_caught(self):
        self.install(self.make_q())
        real = installer.rename

        def no_restore(src, dst):
            if Path(src).name.startswith(".uas-old-"):
                raise PermissionError("injected")
            return real(src, dst)

        two = self.v2()
        given = self.cli(FakeRunner(found=BOTH_CLIS), "install", two, "--target", "claude")[1]["error"]["confirm"]
        answered(self.uas)
        with mock.patch.object(installer, "rename", no_restore), \
                mock.patch.object(Ledger, "upsert", side_effect=OSError("disk full")):
            code, out = self.cli(FakeRunner(found=BOTH_CLIS), "install", two, "--target", "claude", "--replace",
                                 "--confirm", given, *YES)
        self.assertEqual((code, out["error"]["code"]), (1, "install_incomplete"))
        self.assertTrue(out["error"]["leftovers"])
        self.assertNotIn("undone", out["error"]["message"].lower())

    def test_cli_partial_uninstall_exit_1(self):
        self.install(self.make_q())
        real = plugin_installer.rename

        def busy(src, dst):
            if Path(src).name == "xl":
                raise PermissionError("in use")
            return real(src, dst)

        confirm = self.cli(FakeRunner(found=BOTH_CLIS), "uninstall", "xl")[1]["confirm"]
        answered(self.uas)
        with mock.patch.object(plugin_installer, "rename", busy):
            code, out = self.cli(FakeRunner(found=BOTH_CLIS), "uninstall", "xl", "--confirm", confirm, *YES)
        self.assertEqual((code, out["error"]["code"]), (1, "uninstall_partial"))


class PluginLedgerLockTest(_Base):
    """Issue #21: a plugin install or removal holds the ledger's lock throughout (the local marketplace's
    manifests are rebuilt from the ledger too)."""

    def test_install_and_uninstall_hold_the_lock(self):
        real, seen = plugin_installer._listed, []

        def wrapped(ledger):
            seen.append(ledger_lock_code(self.L.path))  # another thread cannot take it
            return real(ledger)

        with mock.patch.object(plugin_installer, "_listed", wrapped):
            self.install(self.make_q())
            uninstall_plugin("xl", runner=FakeRunner(found=BOTH_CLIS), ledger=self.L)
        self.assertEqual(seen, ["ledger_busy", "ledger_busy"])
        self.assertIsNone(self.L.get("xl"))

    def test_a_busy_ledger_refuses_before_anything_is_copied(self):
        qid = self.make_q()
        with ledger_locked_elsewhere(self.L.path):
            self.L.lock_wait = 0.2
            self.refused("ledger_busy", self.install, qid)
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.runner.calls, [])

    def test_uninstalling_with_nothing_recorded_creates_nothing(self):
        self.assertFalse(self.uas.exists())
        for name, code in (("xl", "not_installed"), ("../x", "invalid_name")):
            with self.subTest(name=name):
                self.refused(code, uninstall_plugin, name, runner=FakeRunner(), ledger=self.L)
        self.assertFalse(self.uas.exists())


if __name__ == "__main__":
    unittest.main()
