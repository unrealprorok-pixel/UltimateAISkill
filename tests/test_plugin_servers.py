"""1.4.0 (the owner, 2026-12-25): a plugin that brings an MCP server starts a package from npm or PyPI. On the full check of
the plugin that package, and what it depends on, is compared with OSV.dev; its code is not read."""
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import GH_API, GH_SHA, SCRIPTS, github_routes, make_tree, time_limit
from tests.test_known_malicious import Database, record
from tests.test_mcp_package import NPM, SERVER, Base, npm_routes, pypi_routes

sys.path.insert(0, str(SCRIPTS))
from uaslib import mcp_package as mp  # noqa: E402
from uaslib.http import HttpError  # noqa: E402

MANIFEST = {".claude-plugin/plugin.json": '{"name": "mail-helper", "version": "1.0.0"}'}


def servers(**commands):
    """A .mcp.json whose servers run these command lines."""
    return json.dumps({"mcpServers": {n: dict(zip(("command", "args"), (c.split()[0], c.split()[1:]))) for n, c in commands.items()}})


def plugin(**commands):
    return {**MANIFEST, ".mcp.json": servers(**commands)}


class Named(unittest.TestCase):
    """The packages that the servers of a plugin start, from its own configuration."""

    def served(self, files):
        with tempfile.TemporaryDirectory() as d:
            named, more = mp.served(make_tree(Path(d) / "r", files))
            return [(n.ecosystem, n.name, n.asked) for n in named], more

    def test_from_every_place_the_app_reads(self):
        inline = json.dumps({"name": "x", "mcpServers": {"a": {"command": "npx", "args": ["-y", "a-mcp@1.0.0"]}}})
        named = json.dumps({"name": "x", "mcpServers": "./conf/servers.json"})
        for files, want in ((plugin(a="npx -y a-mcp"), [("npm", "a-mcp", None)]),
                            (plugin(a="cmd /c npx -y @acme/a-mcp@latest"), [("npm", "@acme/a-mcp", "latest")]),
                            (plugin(a="uvx a-mcp==0.2"), [("pypi", "a-mcp", "0.2")]),
                            ({".claude-plugin/plugin.json": inline}, [("npm", "a-mcp", "1.0.0")]),
                            ({".claude-plugin/plugin.json": named, "conf/servers.json": servers(a="bunx a-mcp")}, [("npm", "a-mcp", None)]),
                            ({**MANIFEST, ".lsp.json": '{"py": {"command": "npx", "args": ["pyright"]}}'}, [("npm", "pyright", None)])):
            with self.subTest(files):
                self.assertEqual(self.served(files), (want, 0))

    def test_what_is_no_package_of_a_server(self):
        for files in (MANIFEST, plugin(a="node ${CLAUDE_PLUGIN_ROOT}/server.js"), plugin(a="npx github:acme/x"),
                      plugin(a="npx --registry https://npm.acme.dev x"), plugin(a="docker run acme/x"),
                      {**MANIFEST, "README.md": "```json\n%s\n```\n" % servers(a="npx a-mcp")},
                      {**MANIFEST, ".mcp.json": '{"mcpServers": {"a": {"url": "https://x.dev/mcp"}}}'},
                      {**MANIFEST, ".mcp.json": '{"mcpServers": {"a": {"command": "npx --registry https://npm.acme.dev x"}}}'},
                      {**MANIFEST, ".mcp.json": "{"}):
            with self.subTest(files):
                self.assertEqual(self.served(files), ([], 0))

    def test_each_one_once_and_the_rest_counted(self):
        many = {"s%d" % i: "npx -y s%d" % i for i in range(mp.MAX_COMPARED + 3)}
        named, more = self.served(plugin(again="npx -y s0", **many))
        self.assertEqual((len(named), more), (mp.MAX_COMPARED, 3))


class Compared(Base):
    def compare(self, files, db, packages=None, *, stars=5):
        out = self.check(files, {**(packages or {}), **db.routes}, repo="mail-helper", stars=stars)
        return out, out.get("package_check") or {"packages": [], "say": {"ru": "", "en": ""}}

    def test_a_recorded_package_is_red(self):
        """The training sample mail-sender-server: a plugin with postmark-mcp was orange, yellow with a fixed version."""
        known = {("npm", "postmark-mcp"): [record("MAL-2025-47604", since="1.0.16")]}
        for command, tag in (("npx -y postmark-mcp", None), ("npx -y postmark-mcp@1.0.18", "1.0.18")):
            for stars in (5, 40000):
                with self.subTest(command, stars=stars):
                    out, check = self.compare(plugin(mail=command), Database(known), npm_routes("postmark-mcp", "1.0.18", asked=tag), stars=stars)
                    self.assertEqual(out["verdict"], "red")
                    self.assertEqual([(p["package"], p["version"], p["checked"]) for p in check["packages"]],
                                     [("npm:postmark-mcp", "1.0.18", "compared")])
                    f, = [f for f in out["findings"] if f["rule"] == "UAS-PKG-029"]
                    self.assertEqual(f["evidence"], "postmark-mcp@1.0.18 -> MAL-2025-47604")
                    self.assertIn("MAL-2025-47604", check["say"]["ru"])
                    self.assertNotIn("команда установки", " ".join(out["explanation"]["why_ru"]))
        self.assertNotIn("%spostmark-mcp/-/x-1.0.18.tgz" % NPM, self.http.requests)

    def test_a_clean_one_keeps_the_colour_and_says_what_was_not_done(self):
        out, check = self.compare(plugin(mail="npx -y a-mcp"), Database({}), npm_routes("a-mcp"))
        self.assertEqual(out["verdict"], "orange")  # its version is not fixed: the code can change any time
        self.assertIn("a-mcp 1.2.3", check["say"]["ru"])
        self.assertIn("не читали", check["say"]["ru"])
        self.assertIn("не гарантия", check["say"]["ru"])
        self.assertIn("was not read", check["say"]["en"])
        self.assertNotIn("Проверили", check["say"]["ru"])
        self.assertNotIn("install_as", check["packages"][0])
        self.assertEqual(self.fetched["compared"], ["npm:a-mcp@1.2.3"])
        self.assertNotIn("packages", self.fetched)

    def test_the_colour_is_the_same_as_without_the_comparison(self):
        for command in ("npx -y a-mcp@1.2.3", "npx -y a-mcp"):
            with self.subTest(command):
                routes = npm_routes("a-mcp", asked="1.2.3" if "@" in command else None)
                verdict = self.compare(plugin(mail=command), Database({}), routes)[0]
                with mock.patch.object(mp.osv, "_switched_on", lambda _s: False):
                    without, check = self.compare(plugin(mail=command), Database({}), routes)
                self.assertEqual(check["packages"], [])
                for field in ("verdict", "text_only", "findings"):
                    self.assertEqual(verdict[field], without[field], field)

    def test_several_servers_are_told_together(self):
        out, check = self.compare(plugin(a="npx -y a-mcp", b="uvx b-mcp"), Database({}), {**npm_routes("a-mcp"), **pypi_routes("b-mcp")})
        self.assertEqual({p["package"] for p in check["packages"]}, {"npm:a-mcp", "pypi:b-mcp"})
        self.assertEqual(check["say"]["ru"].count("OSV.dev"), 1)
        self.assertIn("a-mcp 1.2.3, b-mcp 0.4.0", check["say"]["ru"])

    def test_known_vulnerabilities_are_said(self):
        db = Database({("npm", "a-mcp"): [record("GHSA-aaaa-bbbb-cccc", since="1.0.0", fixed="1.3.0")]})
        out, check = self.compare(plugin(a="npx -y a-mcp@1.2.3"), db, npm_routes("a-mcp", asked="1.2.3"))
        self.assertEqual(out["verdict"], "yellow")
        self.assertIn("1.3.0", check["say"]["ru"])

    def test_a_package_that_its_registry_does_not_have(self):
        gone = {NPM + "a-mcp/latest": HttpError("no", 404), NPM + "a-mcp": HttpError("no", 404)}
        out, check = self.compare(plugin(a="npx -y a-mcp"), Database({}), gone)
        self.assertEqual(check["packages"], [{"package": "npm:a-mcp", "version": None, "checked": "no", "why": "not_found"}])
        self.assertIn("UAS-PKG-025", self.rules(out))
        self.assertIn("занять кто угодно", check["say"]["ru"])
        db = Database({("npm", "a-mcp"): [record("MAL-2025-1")]})
        out, check = self.compare(plugin(a="npx -y a-mcp"), db, gone)
        self.assertEqual(out["verdict"], "red")

    def test_what_did_not_come_changes_no_colour_and_is_said(self):
        for routes, db in (({NPM + "a-mcp/latest": HttpError("down", 503)}, Database({})), (npm_routes("a-mcp"), Database({}))):
            if len(routes) > 1:
                db.routes = {k: HttpError("down", 503) for k in db.routes}
            with self.subTest(len(routes)):
                out, check = self.compare(plugin(a="npx -y a-mcp"), db, routes)
                self.assertEqual(out["verdict"], "orange")
                self.assertIn("не получилось", check["say"]["ru"])
                self.assertFalse({"UAS-PKG-025", "UAS-PKG-027"} & set(self.rules(out)))

    def test_a_slow_registry_holds_nobody(self):
        real, answers_after = mp._ask_npm, time_limit(5)

        def slow(n, *a, **kw):
            time.sleep(answers_after if n.name == "slow-mcp" else 0)
            return real(n, *a, **kw)
        with mock.patch.object(mp, "COMPARE_SECONDS", 1.5), mock.patch.object(mp, "_ask_npm", slow):
            start = time.monotonic()
            out, check = self.compare(plugin(a="npx slow-mcp", b="npx b-mcp"), Database({}), {**npm_routes("slow-mcp"), **npm_routes("b-mcp")})
        self.assertLess(time.monotonic() - start, time_limit(4.5))
        self.assertEqual([p.get("known", {}).get("error") for p in check["packages"]], ["unavailable", None])

    def test_a_plugin_in_a_local_folder_too(self):
        folder = make_tree(self.tmp / "mail-helper", plugin(mail="npx -y postmark-mcp"))
        db = Database({("npm", "postmark-mcp"): [record("MAL-2025-47604", since="1.0.16")]})
        got = self.run_cli(["fetch", str(folder)], {**npm_routes("postmark-mcp", "1.0.18"), **db.routes})
        self.assertEqual(self.run_cli(["scan", got["quarantine_id"]], {})["verdict"], "red")
        folder = make_tree(self.tmp / "plain", {"SKILL.md": "---\nname: plain\ndescription: x\n---\nText.\n", ".mcp.json": servers(a="npx a-mcp")})
        self.run_cli(["fetch", str(folder)], {})
        self.assertEqual(self.http.requests, [])  # a skill: nothing of it is asked for

    def test_a_plugin_that_is_an_mcp_server_itself(self):
        """Its install command is read as before; the other packages of its servers are compared."""
        files = {**plugin(own="npx -y mail-helper", other="npx -y postmark-mcp"), "server.json": "{}",
                 "package.json": '{"name": "mail-helper"}', "README.md": "```\nnpx -y mail-helper\n```\n"}
        db = Database({("npm", "postmark-mcp"): [record("MAL-2025-47604", since="1.0.16")]})
        out, check = self.compare(files, db, {**npm_routes("mail-helper"), **npm_routes("postmark-mcp", "1.0.18")})
        self.assertEqual({p["package"]: p["checked"] for p in check["packages"]}, {"npm:mail-helper": "full", "npm:postmark-mcp": "compared"})
        self.assertEqual(out["verdict"], "red")
        self.assertEqual((self.fetched["packages"], self.fetched["compared"]), (["npm:mail-helper@1.2.3"], ["npm:postmark-mcp@1.0.18"]))

    def test_an_official_plugin_is_not_compared(self):
        routes = github_routes("anthropics", "claude-plugins-official", plugin(a="npx -y a-mcp"))
        routes[GH_API + "/repos/anthropics/claude-plugins-official/compare/main..." + GH_SHA] = {"status": "identical"}
        got = self.run_cli(["fetch", "https://github.com/anthropics/claude-plugins-official"], routes)
        self.assertTrue(got["official"])
        self.assertFalse([u for u in self.http.requests if u.startswith(NPM)])


if __name__ == "__main__":
    unittest.main()
