"""0.4.0: MCP servers in a search. An MCP server is a program on the user's computer that gives the agent new
tools; this plugin checks one but does not install it yet. The quick check says ``mcp_server`` when a repository
is neither a skill nor a plugin and looks like a server, and the search lists such finds apart, in
``mcp_servers``, with a note in both languages (owner, 2026-12-15: «показывать MCP сервера тоже за»)."""
import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS, FakeHttp, github_routes, load_cli, run_cli_inproc

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.meta import mcp_server, quick_check  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.official import OfficialList  # noqa: E402
from uaslib.search import listing, run_search  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402

OFFICIAL = OfficialList(repos=set(), marketplaces={}, marketplace_repos={})
SKILL = "---\nname: one\ndescription: d\n---\nPlain text.\n"
SERVER = "import sys\nprint('tools')\n"


class SignsTest(unittest.TestCase):
    def test_a_server_file_at_the_root_makes_a_server(self):
        for name in ("server.json", "smithery.yaml", "smithery.yml", ".mcp.json", "mcp.json"):
            with self.subTest(name=name):
                self.assertTrue(mcp_server("unknown", [], [name, "src/main.py"], "acme/tools", "", 1))

    def test_mcp_in_the_name_with_code_makes_a_server(self):
        for repo, sub in (("acme/github-mcp-server", ""), ("acme/tools", "servers/mcp-files"),
                          ("acme/MCP_tools", "")):
            with self.subTest(repo=repo, sub=sub):
                self.assertTrue(mcp_server("unknown", [], ["index.js"], repo, sub, 1))

    def test_what_is_not_a_server(self):
        cases = {
            "a list about servers, no code": ("unknown", [], ["README.md"], "acme/awesome-mcp-servers", "", 0),
            "a skill with a server inside": ("skill", ["skill"], [".mcp.json", "SKILL.md"], "acme/mcp-x", "", 1),
            "a plugin with a server inside": ("plugin", ["claude"], [".mcp.json"], "acme/x", "", 1),
            "a folder of a plugin's repository": ("plugin", ["claude"], ["server.json"], "acme/mcp-x", "plugins/a", 1),
            "a DeepSeek Harness plugin": ("unknown", ["dsh"], ["server.json"], "acme/mcp-x", "", 1),
            "the file deeper down": ("unknown", [], ["docs/server.json"], "acme/tools", "", 1),
            "mcp only inside a word": ("unknown", [], ["a.py"], "acme/fastmcpx", "", 1),
            "no sign at all": ("unknown", [], ["a.py"], "acme/tools", "", 1),
        }
        for why, args in cases.items():
            with self.subTest(why):
                self.assertFalse(mcp_server(*args))


class QuickCheckTest(unittest.TestCase):
    def test_a_server_is_not_called_a_skill(self):  # full run of 1.4.1 (4.13): «Во время работы скилл скачивает…»
        res = self.check("acme", "files-mcp", {"server.py": SERVER, ".mcp.json": '{"mcpServers": {"a": {"command": "npx", "args": ["-y", "b"]}}}'})
        self.assertIs(res["mcp_server"], True)
        said = " ".join(res["explanation"]["plain"]["letter"]["ru"])
        self.assertIn("сервер", said)
        self.assertNotIn("скилл", said)
    def check(self, owner, repo, files):
        gh = GitHub(FakeHttp(github_routes(owner, repo, {"README.md": "# x\n", **files})))
        return quick_check(parse_target("github.com/%s/%s" % (owner, repo)), gh)

    def test_meta_says_it_of_a_server(self):
        res = self.check("acme", "files-mcp", {"src/server.py": SERVER})
        self.assertIs(res["mcp_server"], True)
        self.assertEqual(res["inventory"]["kind"], "unknown")
        res = self.check("acme", "tools", {"server.json": json.dumps({"name": "tools"}), "src/server.py": SERVER})
        self.assertIs(res["mcp_server"], True)

    def test_a_skill_says_nothing_of_it(self):
        res = self.check("acme", "notes-mcp", {"SKILL.md": SKILL})
        self.assertNotIn("mcp_server", res)


def cand(repo, **kw):
    kw.setdefault("installs", 1000)
    return Candidate(name=repo.split("/")[1], kind="skill", repo=repo, sources=["x"], **kw)


class Fake:
    id, hosts = "p", ()

    def __init__(self, cands):
        self.cands = cands

    def search(self, query, limit):
        return [replace(c, sources=list(c.sources)) for c in self.cands]


def run(cands, marks, **kw):
    """A search over ``cands``; ``marks`` maps a repository to its quick mark, a server's ends with "+mcp"."""
    def fn(c):
        mark, _sep, extra = marks[c.repo].partition("+")
        return dict({"mark": mark, "reason": "r"}, **({"mcp_server": True} if extra == "mcp" else {}))
    kw.setdefault("quick_check", len(cands))
    return run_search(["x"], [Fake(cands)], quick_check_fn=fn, official_list=OFFICIAL, floor=False, **kw)


class SearchTest(unittest.TestCase):
    def test_servers_are_listed_apart(self):
        cands = [cand("a/%d" % i, installs=100 - i) for i in range(4)]
        res = run(cands, {"a/0": "yellow+mcp", "a/1": "green", "a/2": "orange+mcp", "a/3": "yellow"})
        self.assertEqual([c.repo for c in res.candidates], ["a/1", "a/3"])
        self.assertEqual([c.repo for c in res.mcp_servers], ["a/0", "a/2"])
        self.assertEqual(res.mcp_servers[0].quick_check["mark"], "yellow")

    def test_a_server_takes_no_place_of_the_checked_ones(self):
        cands = [cand("a/%d" % i, installs=100 - i) for i in range(4)]
        res = run(cands, {"a/0": "green+mcp", "a/1": "green", "a/2": "yellow", "a/3": "green"}, quick_check=2,
                  quick_check_budget=4)  # the budget is the caller's (GitHub's limit)
        self.assertEqual([c.repo for c in res.candidates[:2]], ["a/1", "a/2"])
        self.assertTrue(all(c.quick_check for c in res.candidates[:2]))

    def test_a_red_server_is_hidden_with_the_red_ones(self):
        cands = [cand("a/%d" % i, installs=100 - i) for i in range(3)]
        marks = {"a/0": "red+mcp", "a/1": "green", "a/2": "green+mcp"}
        res = run(cands, marks, hide_red=True)
        self.assertEqual(([c.repo for c in res.mcp_servers], res.hidden_red), (["a/2"], 1))
        res = run(cands, marks)
        self.assertEqual([c.repo for c in res.mcp_servers], ["a/0", "a/2"])

    def test_the_list_without_servers_is_as_before(self):
        res = run([cand("a/0")], {"a/0": "green"})
        self.assertEqual(res.mcp_servers, [])


class AnswerTest(unittest.TestCase):
    def test_servers_come_with_their_note(self):
        cands = [cand("a/%d" % i, installs=100 - i) for i in range(2)]
        out = listing.answer(run(cands, {"a/0": "orange+mcp", "a/1": "green"}), ["claude"])
        self.assertEqual([r["repo"] for r in out["mcp_servers"]], ["a/0"])
        self.assertEqual(out["mcp_servers"][0]["quick_check"]["mark"], "orange")
        self.assertEqual(out["mcp_note"], {
            "ru": "MCP-серверы — программы на вашем компьютере, которые дают агенту новые инструменты. "
                  "Плагин проверяет их код, а ставит их ваш агент по инструкции автора.",
            "en": "MCP servers are programs on your computer that give the agent new tools. "
                  "This plugin checks their code; your agent installs one the way its author says."})
        self.assertEqual(list(out)[-1], "how_to_show")
        self.assertIn("mcp_servers", out["how_to_show"])
        self.assertTrue(out["how_to_show"].isascii())
        # 1.0 (the owner, 2026-12-17): installed on the user's request, the author's way; never refused
        self.assertNotIn("never offer to install", out["how_to_show"])
        self.assertIn("mcp_install", out["how_to_show"])

    def test_no_servers_no_note(self):
        out = listing.answer(run([cand("a/0")], {"a/0": "green"}), ["claude"])
        self.assertNotIn("mcp_servers", out)
        self.assertNotIn("mcp_note", out)

    def test_only_servers_still_tells_how_to_show_them(self):
        out = listing.answer(run([cand("a/0")], {"a/0": "yellow+mcp"}), ["claude"])
        self.assertEqual(out["candidates"], [])
        self.assertIn("mcp_servers", out["how_to_show"])



class FetchScanTest(unittest.TestCase):
    """1.0 (B2): agents follow an answer more than the docs, so fetch and scan say it themselves. (A local folder
    with no skill in it is not copied at all: fetch runs without a prompt, so it never reads a private folder.)"""

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        tmp = Path(td.name)
        (tmp / "user").mkdir()
        patcher = mock.patch.dict(os.environ, {"UAS_HOME": str(tmp / "home"), "UAS_USER_HOME": str(tmp / "user")})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cli = load_cli()

    def run_cli(self, argv, repo, files):
        code, out = run_cli_inproc(self.cli, argv, GitHub(FakeHttp(github_routes("acme", repo, files))))
        self.assertEqual(code, 0, out)
        return out

    def fetch_scan(self, repo, files):
        f = self.run_cli(["fetch", "https://github.com/acme/%s" % repo], repo, files)
        return f, self.run_cli(["scan", f["quarantine_id"]], repo, files)

    def test_fetch_and_scan_say_it_of_a_server(self):
        for repo, files in (("files-mcp", {"server.py": SERVER, "README.md": "# x\n"}),
                            ("tools", {"server.json": json.dumps({"name": "tools"}), "main.py": SERVER})):
            with self.subTest(repo=repo):
                f, s = self.fetch_scan(repo, files)
                self.assertEqual((f["kind"], f["mcp_server"], f["mcp_note"]), ("unknown", True, listing.MCP_NOTE))
                self.assertEqual((s["mcp_server"], s["mcp_note"]), (True, listing.MCP_NOTE))
                self.assertEqual(list(s)[-1], "how_to_show")
                # the scan says how it is installed: the author's way, after the user's yes; never uas.py install
                self.assertEqual(s["mcp_install"], explain.MCP_INSTALL)
                self.assertNotIn("before_install", s)
                self.assertNotIn("mcp_install", f)  # before the verdict there is nothing to install yet
                self.assertIn("mcp_install", s["how_to_show"])

    def test_how_an_mcp_server_is_installed(self):
        """The owner, 2026-12-17: the user asks after our analysis, whatever its colour, and the agent installs it the
        way the author meant; a question of our own for green, yellow and orange only."""
        text = explain.MCP_INSTALL
        self.assertTrue(text.isascii())
        for words in ("author", "uas.py show", "untrusted", "yes", "Red: no question of your own",
                      "each command", "never in this chat", "removal", explain.WHOSE_YES, explain.NO_ANSWER):
            with self.subTest(words=words):
                self.assertIn(words, text)
        self.assertNotIn("uas.py install", text)

    def test_a_skill_is_no_server(self):
        for out in self.fetch_scan("notes-mcp", {"SKILL.md": SKILL, "server.py": SERVER}):
            self.assertNotIn("mcp_server", out)
            self.assertNotIn("mcp_note", out)

if __name__ == "__main__":
    unittest.main()
