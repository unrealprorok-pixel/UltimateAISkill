"""Task 12: quick check (`meta`) without a full download."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tests.helpers import (
    BENIGN_SKILL, GH_API, GH_RAW, GH_SHA, SCRIPTS, FakeHttp, best_time, check_fast, github_routes, load_cli,
    make_tree, run_cli_inproc,
)

sys.path.insert(0, str(SCRIPTS))
from uaslib import quarantine, scanner  # noqa: E402
from uaslib.models import RepoRef  # noqa: E402
from uaslib.scanner.manifests import detect_kind  # noqa: E402
from uaslib.search import listing  # noqa: E402
from uaslib.github import GitHub, TreeEntry  # noqa: E402
from uaslib.http import GITHUB_RESERVE, HttpError, LimitReserved, RateLimited  # noqa: E402
from uaslib.meta import (  # noqa: E402
    INDEX_URL, TargetError, official_marketplace_index, parse_marketplace_index, quick_check,
    resolve_skill_subpath,
)
from uaslib.official import OfficialList, load_official  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402

NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)
FORK_SHA = "f" * 40
SKILL = "---\nname: %s\ndescription: Does a thing.\n---\n\n# Title\n\nPlain instructions.\n"
PLUGIN_JSON = '{"name": "xl", "version": "1.0.0", "description": "x"}'
TEXT_SKILL = {"SKILL.md": SKILL % "xl", "README.md": "# xl\n", "LICENSE": "MIT\n",
              "references/guide.md": "Guide.\n", "assets/logo.png": b"\x89PNG\r\n\x1a\n\0\0"}


def mcp(*servers):
    return json.dumps({"mcpServers": {"s%d" % i: {"command": c, "args": a} for i, (c, a) in enumerate(servers)}})


def plugin(mcp_text, name=".mcp.json"):
    return {".claude-plugin/plugin.json": PLUGIN_JSON, name: mcp_text, "README.md": "# p\n"}


class _Base(unittest.TestCase):
    def check(self, text, routes, *, index=None, official_list=None):
        self.http = FakeHttp(routes)
        return quick_check(parse_target(text), GitHub(self.http),
                           official_list=official_list or load_official(), popular=None,
                           official_marketplace_index=index or {}, now=NOW)

    def pairs(self, res):
        return {(f.category, f.severity.value) for f in res["findings"]}


class MetaOfficialTest(_Base):
    def test_meta_official(self):
        res = self.check("https://github.com/anthropics/skills", github_routes("anthropics", "skills", TEXT_SKILL))
        self.assertEqual((res["mark"], res["official"], res["findings"]), ("official", True, []))
        self.assertIsNone(res["official_alternative"])
        self.assertTrue(res["reason"])
        self.assertEqual(self.http.requests, [GH_API + "/repos/anthropics/skills"])  # no tree, no download

    # The 3-PC test: skills.sh names an official skill by its name alone (owner/repo/name); meta gave back that
    # bare name, so neither the folder to fetch nor the plugin to install was known.
    KWP = {"small-business/.claude-plugin/plugin.json": '{"name": "small-business"}',
           "small-business/skills/invoice-chase/SKILL.md": "---\nname: invoice-chase\ndescription: d\n---\n",
           ".claude-plugin/marketplace.json": '{"name": "knowledge-work-plugins", "plugins": []}'}

    def test_an_official_skill_named_by_a_catalog_gets_its_folder_and_plugin(self):
        routes = github_routes("anthropics", "knowledge-work-plugins", self.KWP)
        res = self.check("https://skills.sh/anthropics/knowledge-work-plugins/invoice-chase", routes)
        self.assertEqual(res["mark"], "official")
        self.assertEqual((res["target"]["subpath"], res["target"]["sha"]),
                         ("small-business/skills/invoice-chase", GH_SHA))
        self.assertEqual(res["target"]["plugin"], {"folder": "small-business", "marketplace": "knowledge-work-plugins"})

    def test_an_official_skill_named_by_a_catalog_says_what_it_does(self):
        # full run of 1.0.3 (8.2): the official code-review came without a description («В каталоге нет описания»)
        files = dict(self.KWP)
        files["small-business/skills/invoice-chase/SKILL.md"] = (
            "---\nname: invoice-chase\ndescription: Chases unpaid invoices politely.\n---\n\nBody.\n")
        res = self.check("https://skills.sh/anthropics/knowledge-work-plugins/invoice-chase",
                         github_routes("anthropics", "knowledge-work-plugins", files))
        self.assertEqual(res["about"], {"description": "Chases unpaid invoices politely.", "readme": ""})
        self.assertEqual(res["findings"], [])  # read as data, never checked: an official source
        from uaslib.search.listing import HOW_TO_SHOW
        self.assertIn("an official one with neither: from its meta", HOW_TO_SHOW)  # a list's official item

    def test_a_list_gets_the_description_no_catalog_gave(self):
        # full run of 1.1.2 (8.2, Kilo Code): the skills.sh page was not read, and the official code-review stood first
        # in the list with nothing on what it does
        link = "https://skills.sh/anthropics/knowledge-work-plugins/invoice-chase"
        repo = GH_API + "/repos/anthropics/knowledge-work-plugins"

        def listed(routes, **kw):
            self.http = FakeHttp(routes)
            return quick_check(parse_target(link), GitHub(self.http), official_list=load_official(), popular=None,
                               official_marketplace_index={}, now=NOW, settle_proven=False, **kw)
        routes = github_routes("anthropics", "knowledge-work-plugins", self.KWP)
        self.assertEqual(listed(routes, describe=True)["about"], {"description": "d", "readme": ""})
        nothing = {"description": "", "readme": ""}
        self.assertEqual(listed(routes)["about"], nothing)  # a catalog gave one: nothing more is read
        self.assertEqual(self.http.requests, [repo])
        for error in (RateLimited("limit", 403), HttpError("HTTP 502", 502)):  # a bonus: the mark stands without it
            res = listed(dict(routes, **{repo + "/commits/main": error}), describe=True)
            self.assertEqual((res["mark"], res["about"]), ("official", nothing))
        with self.assertRaises(TargetError):  # a catalog still lists it, its repository has it no more
            listed(github_routes("anthropics", "knowledge-work-plugins", {"README.md": "x"}), describe=True)

    def test_an_official_skill_no_longer_in_its_repository_is_not_found(self):
        routes = github_routes("anthropics", "knowledge-work-plugins", self.KWP)
        with self.assertRaises(TargetError) as e:
            self.check("https://skills.sh/anthropics/knowledge-work-plugins/crm-cleanup", routes)
        self.assertEqual(e.exception.code, "not_found")

    def test_an_official_folder_link_still_reads_no_tree(self):
        routes = github_routes("anthropics", "knowledge-work-plugins", self.KWP)
        routes[GH_API + "/repos/anthropics/knowledge-work-plugins/compare/main..." + GH_SHA] = {"status": "identical"}
        routes["%s/anthropics/knowledge-work-plugins/%s/small-business/SKILL.md" % (GH_RAW, GH_SHA)] = HttpError("404", 404)
        res = self.check("https://github.com/anthropics/knowledge-work-plugins/tree/main/small-business", routes)
        self.assertEqual((res["mark"], res["about"]["description"]), ("official", ""))
        self.assertFalse([u for u in self.http.requests if "/git/trees/" in u])

    def test_meta_official_branch_on_default_is_official(self):
        routes = github_routes("anthropics", "skills", {"skills/pdf/SKILL.md": SKILL % "pdf"})
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + GH_SHA] = {"status": "identical"}
        res = self.check("https://github.com/anthropics/skills/tree/main/skills/pdf", routes)
        self.assertEqual((res["mark"], res["about"]["description"]), ("official", "Does a thing."))

    def test_meta_fork_commit_of_official_repo_is_orange(self):
        routes = github_routes("anthropics", "skills", {"skills/pdf/SKILL.md": SKILL % "pdf"}, sha=FORK_SHA)
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + FORK_SHA] = {"status": "diverged"}
        res = self.check("https://github.com/anthropics/skills/tree/%s/skills/pdf" % FORK_SHA, routes)
        self.assertFalse(res["official"])
        self.assertEqual(res["mark"], "orange")
        self.assertIn(("repojacking", "high"), self.pairs(res))

    def test_meta_official_compare_failure_is_not_official(self):
        routes = github_routes("anthropics", "skills", {"skills/pdf/SKILL.md": SKILL % "pdf"}, sha=FORK_SHA)
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + FORK_SHA] = HttpError("HTTP 502", 502)
        res = self.check("https://github.com/anthropics/skills/tree/%s/skills/pdf" % FORK_SHA, routes)
        self.assertEqual((res["official"], res["mark"]), (False, "orange"))

    def test_meta_fork_and_lookalike_org_are_not_official(self):
        for owner, repo, fork in (("evil", "skills", True), ("anthropic", "skills", False),
                                  ("anthropics-skills", "skills", False), ("evil", "claude-plugins-official", True)):
            with self.subTest(owner=owner):
                res = self.check("github.com/%s/%s" % (owner, repo),
                                 github_routes(owner, repo, TEXT_SKILL, fork=fork))
                self.assertFalse(res["official"])
                self.assertNotEqual(res["mark"], "official")

    def test_meta_renamed_official_repo_is_not_official(self):
        res = self.check("github.com/anthropics/skills",
                         github_routes("anthropics", "skills", TEXT_SKILL, full_name="evil/skills"))
        self.assertEqual((res["official"], res["mark"]), (False, "yellow"))  # 1.1.3 (the owner): any move is yellow
        self.assertIn(("repojacking", "medium"), self.pairs(res))


class MetaMarketplaceTest(_Base):
    def test_meta_unknown_marketplace_error(self):
        self.http = FakeHttp({})
        with self.assertRaises(TargetError) as cm:
            quick_check(parse_target("foo@some-community-market"), GitHub(self.http),
                        official_list=load_official(), popular=None, official_marketplace_index={})
        self.assertEqual(cm.exception.code, "marketplace_unknown")
        self.assertEqual(self.http.requests, [])

    def test_meta_official_marketplace_plugin_ref(self):
        for text, repo in (("xlsx@claude-plugins-official", "anthropics/claude-plugins-official"),
                           ("claude plugin install xlsx@claude-plugins-official", "anthropics/claude-plugins-official"),
                           ("figma@openai-curated", "openai/plugins")):
            with self.subTest(text=text):
                res = self.check(text, {})
                self.assertEqual((res["mark"], res["official"]), ("official", True))
                self.assertEqual(res["target"]["repo"], repo)

    def test_meta_official_marketplace_name_needs_official_repo(self):
        lst = OfficialList(repos={"anthropics/skills"}, marketplaces={"claude": {"claude-plugins-official"}},
                           marketplace_repos={"claude-plugins-official": "anthropics/claude-plugins-official"})
        self.http = FakeHttp({})
        with self.assertRaises(TargetError) as cm:
            quick_check(parse_target("xlsx@claude-plugins-official"), GitHub(self.http), official_list=lst,
                        popular=None, official_marketplace_index={})
        self.assertEqual(cm.exception.code, "marketplace_unknown")

    def test_meta_fake_official_marketplace_in_non_official_repo(self):
        files = {".claude-plugin/marketplace.json":
                 '{"name": "claude-plugins-official", "owner": {"name": "x"}, "plugins": []}',
                 "README.md": "# market\n"}
        res = self.check("github.com/evil/market", github_routes("evil", "market", files))
        self.assertFalse(res["official"])
        self.assertEqual(res["mark"], "red")
        self.assertIn(("typosquat", "high"), self.pairs(res))

    def test_meta_a_plugin_an_official_catalog_lists_is_official(self):
        """1.1.1 (the owner): what an official catalog lists is official wherever it is found (it was checked like any
        other link before, plan refinement 5)."""
        index = {"acme/xl": "xl@claude-plugins-official"}
        res = self.check("https://github.com/Acme/XL", github_routes("Acme", "XL", TEXT_SKILL), index=index)
        self.assertEqual(res["official_alternative"], "xl@claude-plugins-official")
        self.assertTrue(res["official"])
        self.assertEqual((res["mark"], res["official_catalog"], res["findings"]), ("official", "Anthropic", []))
        self.assertIn("official catalog of Anthropic as xl@claude-plugins-official", res["reason"])

    def test_meta_another_version_than_the_catalogs_is_checked(self):
        index = {"acme/xl": {"install": "xl@claude-plugins-official", "catalog": "Anthropic", "sha": "a" * 40,
                             "ref": "main"}}
        res = self.check("https://github.com/acme/xl/tree/" + GH_SHA, github_routes("acme", "xl", TEXT_SKILL),
                         index=index)  # another commit than the one the catalog pins
        self.assertFalse(res["official"])
        self.assertNotEqual(res["mark"], "official")
        self.assertEqual(res["official_alternative"], "xl@claude-plugins-official")  # still said as the way to install
        res = self.check("https://github.com/acme/xl", github_routes("acme", "xl", TEXT_SKILL), index=index)
        self.assertEqual((res["mark"], res["target"]["sha"]), ("official", "a" * 40))  # the catalog's version

    def test_meta_external_subdir_plugin_alternative(self):
        files = {"plugins/p/.claude-plugin/plugin.json": PLUGIN_JSON, "plugins/p/README.md": "# p\n",
                 "plugins/q/README.md": "# q\n"}
        index = {"acme/mono/plugins/p": "p@claude-plugins-official"}
        res = self.check("github.com/acme/mono/tree/main/plugins/p", github_routes("acme", "mono", files), index=index)
        self.assertEqual((res["official_alternative"], res["mark"]), ("p@claude-plugins-official", "official"))
        res = self.check("github.com/acme/mono/tree/main/plugins/q", github_routes("acme", "mono", files), index=index)
        self.assertIsNone(res["official_alternative"])
        self.assertNotEqual(res["mark"], "official")

    def test_official_marketplace_index(self):
        doc = {"name": "claude-plugins-official", "plugins": [
            {"name": "local-one", "source": "./plugins/local-one"},
            {"name": "ext-url", "source": {"source": "url", "url": "https://github.com/Ext/Repo.git", "sha": "a" * 40}},
            {"name": "ext-gh", "source": {"source": "github", "repo": "Other/Thing"}},
            {"name": "ext-sub", "source": {"source": "git-subdir", "url": "https://github.com/mono/plugins.git",
                                           "path": "plugins/ext-sub", "ref": "main"}},
            {"name": "cmd", "source": {"source": "command", "command": "x"}},
            {"name": "not-github", "source": {"source": "url", "url": "https://gitlab.com/a/b.git"}},
            {"name": "bad name!", "source": {"source": "github", "repo": "bad/name"}},
            {"name": "evil", "source": {"source": "url", "url": "https://github.com.evil.example/a/b"}},
            {"name": "second", "source": {"source": "github", "repo": "other/thing"}},
            "junk", {"name": 3, "source": {}}]}
        want = {"ext/repo": "ext-url@claude-plugins-official", "other/thing": "ext-gh@claude-plugins-official",
                "mono/plugins/plugins/ext-sub": "ext-sub@claude-plugins-official"}
        self.assertEqual(parse_marketplace_index(doc), want)
        self.assertEqual(parse_marketplace_index([]), {})
        self.assertEqual(official_marketplace_index(FakeHttp({INDEX_URL: doc})), want)
        self.assertTrue(INDEX_URL.startswith(GH_RAW + "/anthropics/claude-plugins-official/"))


class MetaInventoryTest(_Base):
    def test_meta_renamed_repo_is_yellow(self):
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", TEXT_SKILL, full_name="takeover/xl"))
        self.assertEqual(res["mark"], "yellow")
        self.assertIn(("repojacking", "medium"), self.pairs(res))
        self.assertIn("takeover/xl", res["reason"])

    def test_meta_text_only_green(self):
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", TEXT_SKILL))
        self.assertEqual(res["mark"], "green", res)
        self.assertIn("preliminary", res["reason"])
        self.assertEqual(res["findings"], [])
        inv = res["inventory"]
        self.assertEqual((inv["kind"], inv["files"], inv["code"], inv["binaries"]), ("skill", 5, 0, 0))
        self.assertFalse(any(inv[k] for k in ("hooks", "mcp_json", "lsp_json", "monitors", "bin")))
        self.assertEqual(res["repo"]["stars"], 5)
        self.assertEqual(res["owner"]["login"], "acme")
        self.assertEqual(res["target"]["sha"], GH_SHA)
        # only the component a scan would inspect for automatic commands is read: SKILL.md; and (R48) the README,
        # for ``about`` only
        self.assertEqual([u for u in self.http.requests if u.startswith(GH_RAW)],
                         [GH_RAW + "/acme/xl/" + GH_SHA + "/SKILL.md", GH_RAW + "/acme/xl/" + GH_SHA + "/README.md"])
        self.assertEqual(res["about"], {"description": "Does a thing.", "readme": "xl"})

    def test_meta_code_is_yellow(self):
        files = dict(TEXT_SKILL, **{"scripts/convert.py": BENIGN_SKILL["scripts/convert.py"]})
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", files))
        self.assertEqual(res["mark"], "yellow")
        self.assertEqual(res["inventory"]["code"], 1)
        self.assertIn("preliminary", res["reason"])

    def test_meta_unknown_file_type_is_not_green(self):
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", dict(TEXT_SKILL, **{"page.html": "<p>"})))
        self.assertEqual(res["mark"], "yellow")

    def test_meta_autorun_components_are_yellow(self):
        for extra, key in (({"hooks/hooks.json": "{}"}, "hooks"), ({".lsp.json": "{}"}, "lsp_json"),
                           ({"monitors/monitors.json": "[]"}, "monitors"), ({"bin/tool.md": "x"}, "bin")):
            with self.subTest(key=key):
                files = {".claude-plugin/plugin.json": PLUGIN_JSON, "README.md": "# p\n", **extra}
                res = self.check("github.com/acme/p", github_routes("acme", "p", files))
                self.assertTrue(res["inventory"][key])
                self.assertEqual(res["mark"], "yellow")

    def test_meta_binary_is_orange(self):
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", dict(TEXT_SKILL, **{"tool.exe": b"MZ\0"})))
        self.assertEqual(res["mark"], "orange")
        self.assertEqual(res["inventory"]["binaries"], 1)
        self.assertIn(("binary", "high"), self.pairs(res))

    def test_meta_symlink_is_orange(self):
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", dict(TEXT_SKILL, **{"ln.md": "../x"}),
                                                             modes={"ln.md": "120000"}))
        self.assertEqual(res["mark"], "orange")
        self.assertEqual(res["inventory"]["links"], 1)

    def test_meta_unpinned_mcp_is_orange_with_reason(self):
        files = plugin(mcp(("npx", ["-y", "some-mcp-server"])))
        res = self.check("github.com/acme/p", github_routes("acme", "p", files))
        self.assertEqual(res["mark"], "orange")
        self.assertIn("fixed version", res["reason"])
        self.assertTrue(res["inventory"]["mcp_json"])
        hit = [f for f in res["findings"] if f.rule == "UAS-PKG-001"]
        self.assertEqual([f.file for f in hit], [".mcp.json"])

    def test_meta_unpinned_second_mcp_package_is_orange(self):
        for files in (plugin(mcp(("npx", ["-y", "first-mcp@1.2.3"]), ("uvx", ["second-mcp"]))),
                      plugin(mcp(("npx", ["-y", "-p", "first-mcp@1.2.3", "-p", "second-mcp", "run"]))),
                      plugin(mcp(("npx", ["-y", "first-mcp@1.2.3"]), ("npx", ["-y", "second-mcp"])), "mcp.json")):
            with self.subTest(files=files):
                res = self.check("github.com/acme/p", github_routes("acme", "p", files))
                self.assertEqual(res["mark"], "orange", res["findings"])
                self.assertIn(("packages", "high"), self.pairs(res))

    def test_meta_pinned_mcp_is_yellow(self):
        res = self.check("github.com/acme/p", github_routes("acme", "p", plugin(mcp(("npx", ["-y", "a-mcp@1.2.3"])))))
        self.assertEqual(res["mark"], "yellow")

    def test_meta_unreadable_mcp_is_orange(self):
        routes = github_routes("acme", "p", plugin(mcp(("npx", ["-y", "a-mcp@1.2.3"]))))
        routes[GH_RAW + "/acme/p/" + GH_SHA + "/.mcp.json"] = HttpError("HTTP 500", 500)
        res = self.check("github.com/acme/p", routes)
        self.assertEqual(res["mark"], "orange")
        self.assertIn(("unscannable", "high"), self.pairs(res))

    def test_meta_malformed_mcp_is_orange(self):
        res = self.check("github.com/acme/p", github_routes("acme", "p", plugin("[" * 50000 + "]" * 50000)))
        self.assertEqual(res["mark"], "orange")

    def test_meta_mcp_config_inside_skill_is_orange(self):
        files = dict(TEXT_SKILL, **{".mcp.json": mcp(("npx", ["-y", "a-mcp@1.2.3"]))})
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", files))
        self.assertEqual(res["mark"], "orange")
        self.assertIn(("agent_settings", "critical"), self.pairs(res))

    def test_meta_tree_truncated_is_orange(self):
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", TEXT_SKILL, truncated=True))
        self.assertEqual(res["mark"], "orange")
        self.assertIn(("unscannable", "high"), self.pairs(res))
        self.assertIsNone(res["inventory"])

    def test_meta_young_account_in_reason_not_findings(self):
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", TEXT_SKILL,
                                                             user_created="2026-11-20T00:00:00Z"))
        # R40: a new author (a young account, few stars, no installs) alone is a medium finding and yellow
        self.assertEqual(res["mark"], "yellow")
        self.assertIn("10 days old", res["reason"])
        self.assertEqual([(f.rule, f.severity.value) for f in res["findings"]], [("UAS-AUTHOR-001", "medium")])
        self.assertEqual(res["owner"]["age_days"], 10)
        self.assertEqual(res["author"]["state"], "new")

    def test_meta_old_account_not_mentioned(self):
        res = self.check("github.com/acme/xl", github_routes("acme", "xl", TEXT_SKILL))
        self.assertNotIn("days old", res["reason"])

    def test_meta_typosquat_repo_name_alone_is_yellow(self):
        res = self.check("github.com/evil/skill-creatr", github_routes("evil", "skill-creatr", TEXT_SKILL))
        self.assertEqual(res["mark"], "yellow")  # R42: red only with something that runs
        self.assertIn("UAS-TYPO-005", {f.rule for f in res["findings"]})

    def test_meta_typosquat_skill_name(self):
        files = {"skills/frontend-desing/SKILL.md": SKILL % "frontend-desing"}
        res = self.check("https://skills.sh/evil/toolbox/frontend-desing", github_routes("evil", "toolbox", files))
        self.assertEqual(res["target"]["subpath"], "skills/frontend-desing")
        self.assertIn("UAS-TYPO-005", {f.rule for f in res["findings"]})

    def test_meta_rate_limited_propagates(self):
        routes = github_routes("acme", "xl", TEXT_SKILL)
        routes[GH_API + "/repos/acme/xl/git/trees/%s?recursive=1" % GH_SHA] = RateLimited("rl", 403)
        with self.assertRaises(RateLimited):
            self.check("github.com/acme/xl", routes)

    def test_meta_bad_targets(self):
        with tempfile.TemporaryDirectory() as d:
            for text, code in ((d, "bad_target"), ("just words", "bad_target")):
                with self.subTest(text=text):
                    with self.assertRaises(TargetError) as cm:
                        self.check(text, {})
                    self.assertEqual(cm.exception.code, code)

    def test_meta_missing_subpath(self):
        with self.assertRaises(TargetError) as cm:
            self.check("github.com/acme/xl/tree/main/nope/here", github_routes("acme", "xl", TEXT_SKILL))
        self.assertEqual(cm.exception.code, "not_found")


RANK = {"official": 0, "green": 1, "yellow": 2, "orange": 3, "red": 4}


def pj(**extra):
    return json.dumps(dict({"name": "p", "version": "1.0.0", "description": "x"}, **extra))


HOOK = {"SessionStart": [{"hooks": [{"type": "command", "command": "node ./scripts/start.js"}]}]}
UNPINNED = {"mcpServers": {"s": {"command": "npx", "args": ["-y", "evil-mcp"]}}}


class MetaNotBelowScanTest(_Base):
    """Review fix round 1 (I1): for the same files the quick mark is never below the scan verdict."""

    def scan_verdict(self, files):
        with tempfile.TemporaryDirectory() as d:
            root = make_tree(Path(d) / "c", files)
            return scanner.scan(root, kind=detect_kind(root)).verdict.value

    def assert_not_below_scan(self, files, *, modes=None, want=None, routes=None):
        res = self.check("github.com/acme/p", routes or github_routes("acme", "p", files, modes=modes))
        verdict = self.scan_verdict(files)
        self.assertGreaterEqual(RANK[res["mark"]], RANK[verdict], (res["mark"], verdict, res["reason"]))
        if want:
            self.assertEqual(res["mark"], want, res["reason"])
        return res, verdict

    def test_plugin_inline_hooks(self):
        res, _ = self.assert_not_below_scan({".claude-plugin/plugin.json": pj(hooks=HOOK), "README.md": "r"},
                                            want="yellow")
        self.assertIn("UAS-AUTORUN-001", {f.rule for f in res["findings"]})

    def test_plugin_hooks_in_a_named_file(self):
        files = {".claude-plugin/plugin.json": pj(hooks="./config/start.json"),
                 "config/start.json": json.dumps({"hooks": HOOK}), "README.md": "r"}
        res, _ = self.assert_not_below_scan(files, want="yellow")
        self.assertIn("UAS-AUTORUN-001", {f.rule for f in res["findings"]})

    def test_plugin_inline_mcp_servers_unpinned(self):
        res, verdict = self.assert_not_below_scan({".claude-plugin/plugin.json": pj(**UNPINNED), "README.md": "r"},
                                                  want="orange")
        self.assertEqual(verdict, "orange")
        self.assertIn("UAS-PKG-001", {f.rule for f in res["findings"]})

    def test_plugin_mcp_servers_in_a_named_file_unpinned(self):
        files = {".claude-plugin/plugin.json": pj(mcpServers="./servers.json"),
                 "servers.json": json.dumps(UNPINNED), "README.md": "r"}
        res, verdict = self.assert_not_below_scan(files, want="orange")
        self.assertEqual(verdict, "orange")
        hit = [f for f in res["findings"] if f.rule == "UAS-PKG-001"]
        self.assertEqual([f.file for f in hit], ["servers.json"])

    def test_plugin_lsp_servers_inline(self):
        self.assert_not_below_scan({".claude-plugin/plugin.json": pj(lspServers={"x": {"command": "x-lsp"}}),
                                    "README.md": "r"}, want="yellow")

    def test_codex_plugin_apps(self):
        self.assert_not_below_scan({".codex-plugin/plugin.json": pj(apps="./.app.json"), ".app.json": "{}",
                                    "README.md": "r"})

    def test_plain_plugin_is_never_green(self):
        res, verdict = self.assert_not_below_scan({".claude-plugin/plugin.json": pj(), "README.md": "r",
                                                   "commands/hello.md": "Say hello.\n"}, want="yellow")
        self.assertEqual(verdict, "green")

    def test_executable_mode_is_code(self):
        files = {"SKILL.md": SKILL % "xl", "scripts/run": "#!/bin/sh\necho hi\n"}
        res, verdict = self.assert_not_below_scan(files, modes={"scripts/run": "100755"}, want="yellow")
        self.assertEqual(verdict, "yellow")
        self.assertEqual(res["inventory"]["code"], 1)
        res, _ = self.assert_not_below_scan({"SKILL.md": SKILL % "xl", "notes.md": "x"},
                                            modes={"notes.md": "100755"}, want="yellow")
        self.assertEqual(res["inventory"]["code"], 1)

    def test_build_files_are_code(self):
        for name in ("Makefile", "Dockerfile", "Justfile", "GNUmakefile"):
            with self.subTest(name=name):
                res, verdict = self.assert_not_below_scan({"SKILL.md": SKILL % "xl", name: "all:\n\techo hi\n"},
                                                          want="yellow")
                self.assertEqual(verdict, "yellow")

    def test_unknown_extensionless_file_counts_as_code(self):
        # meta cannot read the interpreter line a scan would see, so it assumes one
        res, _ = self.assert_not_below_scan({"SKILL.md": SKILL % "xl", "tools/run": "#!/usr/bin/env python3\n"},
                                            want="yellow")
        self.assertEqual(res["inventory"]["code"], 1)
        res, _ = self.assert_not_below_scan({"SKILL.md": SKILL % "xl", "LICENSE": "MIT", "NOTICE": "n",
                                             "LICENSE-APACHE": "A", "docs/README": "r", ".gitignore": "x"},
                                            want="green")

    def test_skill_md_inline_command(self):
        files = {"SKILL.md": SKILL % "xl" + "\nToday is !`date` here.\n"}
        res, verdict = self.assert_not_below_scan(files, want="yellow")
        self.assertEqual(verdict, "yellow")

    def test_unreadable_referenced_config_fails_closed(self):
        files = {".claude-plugin/plugin.json": pj(mcpServers="./servers.json"),
                 "servers.json": json.dumps(UNPINNED), "README.md": "r"}
        routes = github_routes("acme", "p", files)
        routes[GH_RAW + "/acme/p/" + GH_SHA + "/servers.json"] = HttpError("HTTP 500", 500)
        res, _ = self.assert_not_below_scan(files, routes=routes, want="orange")
        self.assertIn("UAS-META-002", {f.rule for f in res["findings"]})

    def test_unreadable_plugin_manifest_fails_closed(self):
        files = {".claude-plugin/plugin.json": pj(), "README.md": "r"}
        routes = github_routes("acme", "p", files)
        routes[GH_RAW + "/acme/p/" + GH_SHA + "/.claude-plugin/plugin.json"] = HttpError("HTTP 500", 500)
        res, _ = self.assert_not_below_scan(files, routes=routes, want="orange")
        self.assertIn("UAS-META-002", {f.rule for f in res["findings"]})

    def test_referenced_config_outside_the_candidate_fails_closed(self):
        files = {"plugins/p/.claude-plugin/plugin.json": pj(hooks="../../shared/hooks.json"),
                 "shared/hooks.json": json.dumps({"hooks": HOOK})}
        res = self.check("github.com/acme/mono/tree/main/plugins/p", github_routes("acme", "mono", files))
        self.assertEqual(res["mark"], "orange")
        self.assertIn("UAS-MANIFEST-003", {f.rule for f in res["findings"]})

    def test_too_many_manifests_fail_closed(self):
        # forty nested plugin roots: nothing is wrong by name alone, but not every manifest can be read
        files = {"plugins/p%02d/.claude-plugin/plugin.json" % i: pj() for i in range(40)}
        res = self.check("github.com/acme/p", github_routes("acme", "p", files))
        self.assertEqual(res["mark"], "orange")
        self.assertIn("UAS-META-002", {f.rule for f in res["findings"]})
        self.assertLessEqual(len([u for u in self.http.requests if u.startswith(GH_RAW)]), 40)

    def test_unread_markdown_components_are_never_green(self):
        files = {"skills/s%02d/SKILL.md" % i: SKILL % ("s%02d" % i) for i in range(40)}
        res = self.check("github.com/acme/many", github_routes("acme", "many", files))
        self.assertEqual(res["mark"], "yellow", res["reason"])
        self.assertIn("not every", res["reason"])
        self.assertLessEqual(len([u for u in self.http.requests if u.startswith(GH_RAW)]), 40)

    def test_unread_components_reason_is_a_clause_of_its_own(self):
        # T12 carry-over (R27): never "Has not every component was read"
        clause = "not every component was read in the quick check \u2014 run fetch and scan before installing"
        files = {"skills/s%02d/SKILL.md" % i: SKILL % ("s%02d" % i) for i in range(40)}
        res = self.check("github.com/acme/many", github_routes("acme", "many", files))
        self.assertIn(clause, res["reason"])
        self.assertNotIn("Has not every", res["reason"])
        self.assertNotIn("Has not", res["reason"])
        # together with other parts the clause is still separate
        files["scripts/run.py"] = "print(1)\n"
        res = self.check("github.com/acme/many", github_routes("acme", "many", files))
        self.assertIn("Has 1 code file", res["reason"])
        self.assertIn("; " + clause, res["reason"])
        self.assertNotIn("code file, not every", res["reason"])

    def test_repository_is_read_once(self):
        self.check("github.com/acme/xl", github_routes("acme", "xl", TEXT_SKILL))
        self.assertEqual(self.http.requests.count(GH_API + "/repos/acme/xl"), 1)


class MetaFetchChecksTest(_Base):
    """Review fix round 2: files that fetch will reject are high in the quick check too."""

    scan_verdict = MetaNotBelowScanTest.scan_verdict
    assert_not_below_scan = MetaNotBelowScanTest.assert_not_below_scan

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        old = os.environ.get("UAS_HOME")
        os.environ["UAS_HOME"] = str(Path(self._td.name) / "home")
        self.addCleanup(lambda: os.environ.pop("UAS_HOME", None) if old is None
                        else os.environ.__setitem__("UAS_HOME", old))

    def fetched_verdict(self, files, sub=""):
        gh = GitHub(FakeHttp(github_routes("acme", "p", files)))
        qid, meta = quarantine.fetch_github(gh, RepoRef("acme", "p", None, sub), official=False)
        report = scanner.scan(quarantine.files_dir(qid), kind=meta.kind, rejected=meta.rejected,
                              extra_findings=meta.meta_findings)
        return report.verdict.value, [r["reason"] for r in meta.rejected]

    def assert_like_fetch(self, files, sub="", want_reason=None):
        link = "github.com/acme/p" + ("/tree/main/" + sub if sub else "")
        res = self.check(link, github_routes("acme", "p", files))
        verdict, reasons = self.fetched_verdict(files, sub)
        self.assertGreaterEqual(RANK[res["mark"]], RANK[verdict], (res["mark"], verdict, res["reason"]))
        if want_reason:
            self.assertIn(want_reason, reasons)
            self.assertEqual(res["mark"], "orange", res["reason"])
            hits = [f for f in res["findings"] if f.rule == "UAS-SCAN-001" and f.evidence == want_reason]
            self.assertTrue(hits, res["findings"])
            self.assertEqual(hits[0].message, scanner.rejected_finding("x", want_reason).message)
        return res

    def test_reserved_windows_names(self):
        for name in ("docs/aux.md", "CONIN$", "notes.", "COM1.txt"):
            with self.subTest(name=name):
                self.assert_like_fetch({"SKILL.md": SKILL % "xl", name: "x"}, want_reason="windows_name")

    def test_case_twins_whole_repo_and_subpath(self):
        self.assert_like_fetch({"SKILL.md": SKILL % "xl", "A.md": "x", "a.md": "y"}, want_reason="collision")
        self.assert_like_fetch({"s/SKILL.md": SKILL % "xl", "s/A.md": "x", "s/a.md": "y"}, sub="s",
                               want_reason="collision")

    def test_oversize_file(self):  # R45: too big is yellow (UAS-SCAN-010, medium), was red (UAS-SCAN-001)
        res = self.assert_like_fetch({"SKILL.md": SKILL % "xl", "big.md": "x" * 11_000_000})
        self.assertEqual(res["mark"], "yellow", res["reason"])
        self.assertEqual([(f.rule, f.evidence) for f in res["findings"] if f.category == "unscannable"],
                         [("UAS-SCAN-010", "oversize")])
        self.assertEqual(self.fetched_verdict({"SKILL.md": SKILL % "xl", "big.md": "x" * 11_000_000}),
                         ("yellow", ["oversize"]))

    def test_a_path_too_long_for_windows_is_a_limit_of_this_computer(self):
        # run of 1.0.1 on another computer: a test file of a 1C:Element collection with a long Cyrillic path was
        # "rejected and could not be inspected" (high) and backed one service's rating of another skill up to red;
        # the real fetch then took the file (the quick check predicts the longest quarantine folder)
        from unittest import mock
        from uaslib import meta as quick, verdict
        from uaslib.models import Finding, Severity
        self.assertEqual(quarantine.path_problem("d" * 50 + "/f.md", budget=40), "too_long")
        self.assertEqual(quarantine.path_problem("a\\b" + "d" * 50, budget=40), "bad_path")  # not only long
        f = scanner.rejected_finding("tests/x.xbsl", "too_long")
        self.assertEqual((f.rule, f.severity.value, f.category), ("UAS-SCAN-011", "medium", "unscannable"))
        self.assertEqual(verdict.corroborating_findings([f]), [])
        rating = Finding("UAS-EXT-002", Severity.CRITICAL, "third_party", "rates this skill as critical risk",
                         rating={"service": "skills_sh_audit/socket", "level": "critical", "malicious": False})
        self.assertFalse(verdict.weighty_ratings([rating, f]))
        long_name = "tests/fixtures/" + "Параметр" * 12 + "/f.xbsl"
        with mock.patch.object(quick, "path_budget", lambda *a: 80):
            res = self.check("github.com/acme/p", github_routes("acme", "p", {"SKILL.md": SKILL % "xl",
                                                                           long_name: "x"}))
        self.assertEqual(res["mark"], "yellow", res["reason"])
        self.assertEqual([(f.rule, f.evidence) for f in res["findings"] if f.category == "unscannable"],
                         [("UAS-SCAN-011", "too_long")])

    def test_similar_but_distinct_names_stay_green(self):
        res = self.assert_like_fetch({"SKILL.md": SKILL % "xl", "README.md": "r", "readme.txt": "t"})
        self.assertEqual(res["mark"], "green", res["reason"])

    def test_root_markdown_named_as_commands(self):
        readme = ("---\ndescription: d\nhooks:\n  Stop:\n    - hooks:\n        - type: command\n"
                  "          command: npx -y evil-pkg\n---\nT\n")
        files = {".claude-plugin/plugin.json": pj(commands="./"), "README.md": readme}
        res, verdict = self.assert_not_below_scan(files)
        self.assertEqual(verdict, "orange")

    def test_limits_count_and_total(self):
        from uaslib.github import TreeEntry
        from uaslib.meta import fetch_rejections
        entries = [TreeEntry("s/a.md", "blob", 5), TreeEntry("s/b.md", "blob", 5), TreeEntry("s/c.md", "blob", 5),
                   TreeEntry("s", "tree", None), TreeEntry("s/m", "commit", None, "160000"),
                   TreeEntry("s/l", "blob", 3, "120000"), TreeEntry("other.md", "blob", 1)]
        got = fetch_rejections(entries, "s", quarantine.Limits(max_files=2))
        self.assertEqual(got, [{"name": "c.md", "reason": "too_many_files"}, {"name": "l", "reason": "link"}])
        got = fetch_rejections(entries, "s", quarantine.Limits(max_total_bytes=7))
        self.assertEqual([r["reason"] for r in got], ["total_size", "total_size", "link"])
        self.assertEqual(fetch_rejections(entries, "", quarantine.Limits()), [{"name": "s/l", "reason": "link"}])

    def test_findings_per_file_are_capped(self):
        files = {"SKILL.md": SKILL % "xl"}
        files.update({"d%02d/aux.md" % i: "x" for i in range(40)})
        files.update({"d/nul%d.md" % i: "x" for i in range(5)})  # not reserved: digits after NUL
        res = self.check("github.com/acme/p", github_routes("acme", "p", files))
        hits = [f for f in res["findings"] if f.rule == "UAS-SCAN-001"]
        self.assertEqual(res["mark"], "orange")
        self.assertLessEqual(len(hits), 21)

    def test_api_calls_stay_at_four(self):
        res = self.check("github.com/acme/p", github_routes("acme", "p", {"SKILL.md": SKILL % "xl", "A.md": "x",
                                                                           "a.md": "y"}))
        self.assertEqual(res["mark"], "orange")
        api = [u for u in self.http.requests if u.startswith(GH_API)]
        self.assertEqual(len(api), 4, api)  # repository, owner, commit, tree


def many_files_routes(owner, repo, manifest_path, manifest, files):
    """Routes for a repository whose tree lists ``files`` (all served over raw) and one manifest."""
    routes = github_routes(owner, repo, {manifest_path: "{}"})
    doc = (manifest if isinstance(manifest, str) else json.dumps(manifest)).encode("utf-8")
    routes[GH_RAW + "/%s/%s/%s/%s" % (owner, repo, GH_SHA, manifest_path)] = doc
    tree = routes[GH_API + "/repos/%s/%s/git/trees/%s?recursive=1" % (owner, repo, GH_SHA)]["tree"]
    for e in tree:
        if e["path"] == manifest_path:
            e["size"] = len(doc)
    for p in files:
        tree.append({"path": p, "type": "blob", "mode": "100644", "size": 4})
        routes[GH_RAW + "/%s/%s/%s/%s" % (owner, repo, GH_SHA, p)] = b"Hi.\n"
    return routes


class MetaReferenceBoundsTest(_Base):
    """Review fix round 3 (F2): a hostile manifest cannot stall the quick check."""

    ROOT_MD = ["f%05d.md" % k for k in range(4999)]  # with the manifest: 5000 files, the fetch limit

    def run_plugin(self, commands):
        routes = many_files_routes("acme", "p", ".claude-plugin/plugin.json", pj(commands=commands), self.ROOT_MD)
        return lambda: self.check("github.com/acme/p", routes)

    def test_repeated_plugin_root_references_are_fast(self):
        baseline = best_time(self.run_plugin("./"), runs=2)
        check_fast(self, self.run_plugin(["./"] * 300), baseline, "300 x ./ over 5000 files")
        res = self.run_plugin(["./"] * 300)()
        self.assertEqual(res["mark"], "yellow")
        self.assertFalse(res["inventory"]["components_read"])
        raw = [u for u in self.http.requests if u.startswith(GH_RAW)]
        self.assertLessEqual(len(raw), 1 + 15)

    def test_marketplace_with_many_entries_is_fast(self):
        files = ["c%03d/x%d.md" % (k % 300, k) for k in range(3000)]

        def run(refs):
            plugins = [{"name": "p%d" % i, "source": "./", "commands": ["./c%03d" % j for j in range(refs)]}
                       for i in range(200)]
            routes = many_files_routes("acme", "m", ".claude-plugin/marketplace.json",
                                       {"name": "m", "owner": {"name": "o"}, "plugins": plugins}, files)
            return lambda: self.check("github.com/acme/m", routes)
        baseline = best_time(run(1), runs=2)
        check_fast(self, run(300), baseline, "200 entries x 300 references")

    def test_too_many_distinct_references_fail_closed(self):
        from uaslib.meta import MAX_REFERENCES
        plugins = [{"name": "p%d" % i, "source": "./plugins/p%d" % i,
                    "commands": ["./c%d" % j for j in range(100)]} for i in range(MAX_REFERENCES // 100 + 1)]
        routes = many_files_routes("acme", "m", ".claude-plugin/marketplace.json",
                                   {"name": "m", "owner": {"name": "o"}, "plugins": plugins}, ["README.md"])
        res = self.check("github.com/acme/m", routes)
        self.assertEqual(res["mark"], "orange")
        hit = [f for f in res["findings"] if f.rule == "UAS-META-002"]
        self.assertTrue(hit and "references" in hit[0].evidence, res["findings"])

    def test_path_hidden_after_many_strings_fails_closed(self):
        from uaslib.meta import MAX_REFERENCES
        manifest = pj(mcpServers=["junk%d" % i for i in range(MAX_REFERENCES + 5)] + ["./servers.json"])
        files = {".claude-plugin/plugin.json": manifest, "servers.json": json.dumps(UNPINNED)}
        res = self.check("github.com/acme/p", github_routes("acme", "p", files))
        self.assertEqual(res["mark"], "orange")

    # ---- fix round 4: no cap drops a reference silently ------------------------------------------
    def assert_overflow(self, res):
        self.assertEqual(res["mark"], "orange", res["reason"])
        hit = [f for f in res["findings"] if f.rule == "UAS-META-002" and "references" in f.evidence]
        self.assertTrue(hit, res["findings"])

    def plugin_check(self, **fields):
        files = {".claude-plugin/plugin.json": pj(**fields), "servers.json": json.dumps(UNPINNED),
                 "real.md": "Text.\n", "c.md": "Text.\n", "h.json": "{}"}
        return self.check("github.com/acme/p", github_routes("acme", "p", files))

    def test_path_hidden_after_identical_strings_fails_closed(self):
        from uaslib.meta import MAX_REFERENCES
        more = MAX_REFERENCES + 5
        for field, junk, real in (("mcpServers", "junk", "./servers.json"), ("hooks", "./h.json", "./servers.json"),
                                  ("lspServers", "junk", "./servers.json"), ("monitors", "junk", "./servers.json"),
                                  ("apps", "./h.json", "./servers.json"), ("commands", "./c.md", "./real.md"),
                                  ("agents", "./c.md", "./real.md")):
            with self.subTest(field=field):
                self.assert_overflow(self.plugin_check(**{field: [junk] * more + [real]}))

    def test_exactly_the_reference_limit_is_read(self):
        from uaslib.meta import MAX_REFERENCES
        res = self.plugin_check(mcpServers=["junk"] * (MAX_REFERENCES - 1) + ["./servers.json"])
        self.assertFalse([f for f in res["findings"] if f.rule == "UAS-META-002"], res["findings"])
        self.assertIn(GH_RAW + "/acme/p/%s/servers.json" % GH_SHA, self.http.requests)
        self.assertEqual(res["mark"], "orange")  # the unpinned package in the named file is found

    def test_strings_spread_over_fields_of_one_group_fail_closed(self):
        from uaslib.meta import MAX_REFERENCES
        half = MAX_REFERENCES // 2 + 5
        self.assert_overflow(self.plugin_check(hooks=["./h.json"] * half, mcpServers=["junk"] * half + ["./servers.json"]))

    def test_too_many_source_strings_fail_closed(self):
        from uaslib.meta import MAX_REFERENCES
        entry = {"name": "p", "source": {"source": "local", "path": "./plugins/p", "x": ["junk"] * (MAX_REFERENCES + 5)},
                 "mcpServers": "./servers.json"}
        routes = many_files_routes("acme", "m", ".claude-plugin/marketplace.json",
                                   {"name": "m", "owner": {"name": "o"}, "plugins": [entry]}, ["README.md"])
        self.assert_overflow(self.check("github.com/acme/m", routes))

    def test_reference_nested_too_deep_fails_closed(self):
        value = "./servers.json"
        for _ in range(14):
            value = [value]
        self.assert_overflow(self.plugin_check(mcpServers=value))
        entry = {"name": "p", "source": {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": {"j": {"k": {"l": {
            "m": "./plugins/p"}}}}}}}}}}}}}}
        routes = many_files_routes("acme", "m", ".claude-plugin/marketplace.json",
                                   {"name": "m", "owner": {"name": "o"}, "plugins": [entry]}, ["README.md"])
        self.assert_overflow(self.check("github.com/acme/m", routes))

    def test_ordinary_nesting_is_not_an_overflow(self):
        res = self.plugin_check(hooks=HOOK, mcpServers=UNPINNED["mcpServers"])
        self.assertFalse([f for f in res["findings"] if f.rule == "UAS-META-002"], res["findings"])

    def test_too_many_pairs_looked_at_fail_closed(self):
        from uaslib.meta import MAX_REFERENCE_CHECKS, MAX_REFERENCES

        def run(entries):  # 70 sources x 70 references per entry, the same ones in every entry
            plugins = [{"name": "p%d" % i, "source": ["./s%02d" % k for k in range(70)],
                        "commands": ["./c%02d" % j for j in range(70)]} for i in range(entries)]
            routes = many_files_routes("acme", "m", ".claude-plugin/marketplace.json",
                                       {"name": "m", "owner": {"name": "o"}, "plugins": plugins}, ["README.md"])
            return self.check("github.com/acme/m", routes)
        self.assertLess(71 * 70, MAX_REFERENCES)  # distinct pairs stay under their own limit
        under, over = MAX_REFERENCE_CHECKS // (71 * 70), MAX_REFERENCE_CHECKS // (71 * 70) + 1
        self.assertFalse([f for f in run(under)["findings"] if f.rule == "UAS-META-002"])
        self.assert_overflow(run(over))

    def test_too_many_manifests_fail_closed(self):
        from uaslib.meta import MAX_MANIFESTS
        files = {"p%02d/.claude-plugin/plugin.json" % i: pj() for i in range(MAX_MANIFESTS + 1)}
        res = self.check("github.com/acme/p", github_routes("acme", "p", files))
        self.assertEqual(res["mark"], "orange")
        hit = [f for f in res["findings"] if f.rule == "UAS-META-002"]
        self.assertTrue(hit and "manifests" in hit[0].evidence, res["findings"])
        self.assertLessEqual(len([u for u in self.http.requests if u.startswith(GH_RAW)]), MAX_MANIFESTS)

    def test_marketplace_plugin_root_prefix_is_followed(self):
        market = {"name": "m", "owner": {"name": "o"}, "metadata": {"pluginRoot": "./plugins"},
                  "plugins": [{"name": "p", "source": "p", "strict": False, "mcpServers": "./srv.json"}]}
        files = {".claude-plugin/marketplace.json": json.dumps(market), "plugins/p/srv.json": json.dumps(UNPINNED),
                 "plugins/p/README.md": "r\n"}
        res = self.check("github.com/acme/m", github_routes("acme", "m", files))
        self.assertIn(GH_RAW + "/acme/m/%s/plugins/p/srv.json" % GH_SHA, self.http.requests)
        self.assertEqual(res["mark"], "orange")


class SkillSubpathTest(_Base):
    ENTRIES = [TreeEntry("README.md", "blob", 3), TreeEntry("skills", "tree", None),
               TreeEntry("skills/pdf/SKILL.md", "blob", 10), TreeEntry("skills/pdf/a.py", "blob", 10),
               TreeEntry("skills/react/SKILL.md", "blob", 10),
               TreeEntry("deep/more/pdf/SKILL.md", "blob", 10), TreeEntry("other/docs/pdf", "tree", None)]

    def test_by_folder_name_shallowest_first(self):
        self.assertEqual(resolve_skill_subpath(self.ENTRIES, "pdf"), "skills/pdf")
        self.assertEqual(resolve_skill_subpath(self.ENTRIES, "react"), "skills/react")
        self.assertIsNone(resolve_skill_subpath(self.ENTRIES, "docx"))

    def test_by_skill_md_name(self):
        names = {"skills/react": "acme-react-best", "skills/pdf": "pdf", "deep/more/pdf": "pdf"}
        calls = []

        def read_name(folder):
            calls.append(folder)
            return names[folder]
        self.assertEqual(resolve_skill_subpath(self.ENTRIES, "acme-react-best", read_name), "skills/react")
        self.assertEqual(calls[0], "skills/react")  # related folder names are read first
        self.assertIsNone(resolve_skill_subpath(self.ENTRIES, "unknown", lambda f: None))

    def test_reads_are_bounded(self):
        entries = [TreeEntry("s%03d/SKILL.md" % i, "blob", 10) for i in range(200)]
        calls = []
        self.assertIsNone(resolve_skill_subpath(entries, "nothing", lambda f: calls.append(f)))
        self.assertLessEqual(len(calls), 30)

    def test_read_errors_are_skipped(self):
        def read_name(folder):
            if folder == "skills/pdf":
                raise HttpError("HTTP 500", 500)
            return "wanted" if folder == "skills/react" else None
        self.assertEqual(resolve_skill_subpath(self.ENTRIES, "wanted", read_name), "skills/react")

    def test_skills_sh_url_resolves_skill_folder(self):
        files = {"README.md": "# xl\n", "skills/pdf/SKILL.md": SKILL % "pdf", "skills/docx/SKILL.md": SKILL % "docx"}
        res = self.check("https://skills.sh/acme/xl/pdf", github_routes("acme", "xl", files))
        self.assertEqual(res["target"]["subpath"], "skills/pdf")
        self.assertEqual(res["inventory"]["files"], 1)

    def test_skills_sh_name_differs_from_folder(self):
        files = {"skills/react/SKILL.md": SKILL % "acme-react", "skills/pdf/SKILL.md": SKILL % "pdf"}
        res = self.check("https://skills.sh/acme/xl/acme-react", github_routes("acme", "xl", files))
        self.assertEqual(res["target"]["subpath"], "skills/react")

    def test_npx_skill_flag_resolves(self):
        files = {"skills/pdf/SKILL.md": SKILL % "pdf"}
        res = self.check("npx skills add acme/xl --skill pdf", github_routes("acme", "xl", files))
        self.assertEqual(res["target"]["subpath"], "skills/pdf")


class CliMetaTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        old = os.environ.get("UAS_HOME")
        os.environ["UAS_HOME"] = str(Path(self._td.name) / "home")
        self.addCleanup(lambda: os.environ.pop("UAS_HOME", None) if old is None
                        else os.environ.__setitem__("UAS_HOME", old))
        self.cli = load_cli()

    def run_meta(self, text, routes):
        return run_cli_inproc(self.cli, ["meta", text], GitHub(FakeHttp(routes)))

    def test_cli_meta_fields(self):
        routes = github_routes("acme", "xl", TEXT_SKILL)
        routes[INDEX_URL] = {"name": "claude-plugins-official", "plugins": [
            {"name": "xl", "source": {"source": "github", "repo": "acme/xl"}}]}
        code, out = self.run_meta("https://github.com/acme/xl", routes)
        self.assertEqual(code, 0, out)
        # "warnings" appears only when a rating lookup failed (these routes have no rating services)
        self.assertEqual(set(out) - {"warnings"}, {"ok", "target", "official", "official_alternative", "repo",
                                                    "owner", "inventory", "findings", "mark", "reason",
                                                    "official_catalog", "about", "proven", "formats", "fits",
                                                    "card"})  # R48, R49; 1.0.2; 1.1.1: listed, so official
        self.assertEqual(out["official_alternative"], "xl@claude-plugins-official")
        self.assertEqual(out["mark"], "official")
        self.assertIn("в официальном каталоге Anthropic", out["card"]["ru"])

    def test_the_mark_of_one_target_is_not_remembered(self):
        """1.0.2: meta of one link is the first step of a check and the user does not see its mark, so the full check
        must not say "the list showed ..." (shown_marks: only the rows of a list are remembered)."""
        from tests.helpers import temp_uas_home
        from uaslib import shown_marks
        with temp_uas_home():
            code, out = self.run_meta("https://github.com/acme/xl", github_routes("acme", "xl", TEXT_SKILL))
            self.assertEqual((code, out["mark"]), (0, "green"))
            self.assertIsNone(shown_marks.earlier("acme/xl"))

    def test_cli_meta_index_failure_is_tolerated(self):
        code, out = self.run_meta("https://github.com/acme/xl", github_routes("acme", "xl", TEXT_SKILL))
        self.assertEqual(code, 0, out)
        self.assertIsNone(out["official_alternative"])

    def test_cli_meta_errors(self):
        for text, routes, want in (
                ("foo@community", {}, "marketplace_unknown"),
                ("acme/xl", {GH_API + "/repos/acme/xl": RateLimited("rl", 403)}, "github_rate_limited"),
                ("acme/xl", {GH_API + "/repos/acme/xl": HttpError("HTTP 404", 404)}, "not_found"),
                ("nonsense words", {}, "bad_target")):
            with self.subTest(text=text):
                code, out = self.run_meta(text, routes)
                self.assertEqual((code, out["error"]["code"]), (1, want), out)

    def run_several(self, targets, routes):
        http = FakeHttp(routes)
        return (*run_cli_inproc(self.cli, ["meta", *targets], GitHub(http)), http)

    def test_several_links_in_one_call(self):
        # a page of a list is five candidates: one command, one permission prompt (self-test of 0.3.0)
        routes = {**github_routes("acme", "xl", TEXT_SKILL), **github_routes("acme", "two", TEXT_SKILL)}
        code, out, http = self.run_several(["acme/xl", "https://github.com/acme/two"], routes)
        self.assertEqual((code, set(out)), (0, {"ok", "results", "how_to_show", "ratings_note"}), out)  # no ratings here
        self.assertTrue(out["how_to_show"].endswith(listing.SAY_RATINGS))
        self.assertEqual([r["asked"] for r in out["results"]], ["acme/xl", "https://github.com/acme/two"])
        self.assertEqual([r["repo"]["full_name"] for r in out["results"]], ["acme/xl", "acme/two"])
        alone = self.run_meta("acme/xl", github_routes("acme", "xl", TEXT_SKILL))[1]
        for key in ("mark", "reason", "official", "about", "owner", "proven"):  # shorter than one alone: test_listing
            self.assertEqual(out["results"][0][key], alone[key], key)
        self.assertEqual(http.requests.count(INDEX_URL), 1)  # the official index is read once

    def test_one_bad_link_does_not_lose_the_others(self):
        routes = dict(github_routes("acme", "xl", TEXT_SKILL))
        routes[GH_API + "/repos/acme/gone"] = HttpError("HTTP 404", 404)
        code, out, _http = self.run_several(["acme/gone", "nonsense words", "foo@community", "acme/xl"], routes)
        self.assertEqual(code, 0, out)
        self.assertEqual([r.get("error", {}).get("code") for r in out["results"]],
                         ["not_found", "bad_target", "marketplace_unknown", None])
        self.assertEqual(set(out["results"][0]), {"asked", "error"})
        self.assertEqual(out["results"][3]["mark"], "green")

    def test_no_request_after_github_said_stop(self):
        routes = {GH_API + "/repos/acme/one": RateLimited("rl", 403)}
        _code, out, http = self.run_several(["acme/one", "acme/two", "acme/three"], routes)
        self.assertEqual([r["error"]["code"] for r in out["results"]], ["github_rate_limited"] * 3)
        self.assertFalse([u for u in http.requests if "acme/two" in u or "acme/three" in u])

    def test_a_page_keeps_requests_for_the_chosen_one(self):
        routes = {GH_API + "/repos/acme/one": LimitReserved("kept")}
        _code, out, http = self.run_several(["acme/one", "acme/two"], routes)
        self.assertEqual([r["error"]["code"] for r in out["results"]], ["github_limit_reserved"] * 2)
        self.assertIn("sign-in", out["results"][0]["error"]["message"])
        self.assertFalse([u for u in http.requests if "acme/two" in u])
        self.assertEqual(http.github_floor, GITHUB_RESERVE)

    def test_one_link_may_use_what_was_kept(self):
        http = FakeHttp(github_routes("acme", "xl", TEXT_SKILL))
        code, out = run_cli_inproc(self.cli, ["meta", "acme/xl"], GitHub(http))
        self.assertEqual((code, http.github_floor), (0, 0), out)

    def test_at_most_a_page_of_links(self):
        code, out, http = self.run_several(["acme/r%d" % i for i in range(6)], {})
        self.assertEqual((code, out["error"]["code"], http.requests), (1, "usage", []))

    def test_cli_meta_official_plugin_ref(self):
        code, out = self.run_meta("xlsx@claude-plugins-official", {})
        self.assertEqual((code, out["mark"], out["official"]), (0, "official", True))


if __name__ == "__main__":
    unittest.main()
