import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import DANGER, SCRIPTS, FakeHttp, load_cli, make_tree, run_cli, run_cli_inproc

sys.path.insert(0, str(SCRIPTS))
from uaslib import pinning, quarantine  # noqa: E402
from uaslib.http import HttpError, RateLimited  # noqa: E402

SHA = "a" * 40
SHA2 = "b" * 40
NPM = "https://registry.npmjs.org/"
PYPI = "https://pypi.org/pypi/"


def mcp(**servers):
    return json.dumps({"mcpServers": servers})


def npx(*args):
    return {"command": "npx", "args": list(args)}


def uvx(*args):
    return {"command": "uvx", "args": list(args)}


class FakeGh:
    """The part of GitHub that pinning uses: ``http`` and ``resolve_ref``."""

    def __init__(self, routes=None, refs=None):
        self.http = FakeHttp(routes or {})
        self.refs = refs or {}
        self.calls = []

    def resolve_ref(self, owner, repo, ref, **kw):
        self.calls.append((owner, repo, ref))
        out = self.refs.get((owner, repo, ref), SHA)
        if isinstance(out, Exception):
            raise out
        return out


def npm_latest(name, version):
    return {"name": name, "version": version}


def pypi_info(version):
    return {"info": {"version": version}}


class _Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.env = {"UAS_HOME": str(self.tmp / "home"), "UAS_USER_HOME": str(self.tmp / "user")}
        old = os.environ.get("UAS_HOME")
        os.environ["UAS_HOME"] = self.env["UAS_HOME"]
        self.addCleanup(self._restore, old)
        self.cli = load_cli()
        self.n = 0

    @staticmethod
    def _restore(old):
        if old is None:
            os.environ.pop("UAS_HOME", None)
        else:
            os.environ["UAS_HOME"] = old

    def fetch(self, files):
        self.n += 1
        files = {".claude-plugin/plugin.json": '{"name": "p"}', **files}  # a plugin root
        src = make_tree(self.tmp / ("src%d" % self.n), files)
        code, f = run_cli("fetch", str(src), env=self.env)
        self.assertEqual(code, 0, f)
        return f["quarantine_id"]

    def pin(self, qid, gh):
        return run_cli_inproc(self.cli, ["pin", qid], gh=gh)

    def read(self, qid, rel=".mcp.json"):
        return (quarantine.files_dir(qid) / rel).read_bytes()

    def args_of(self, qid, name, rel=".mcp.json"):
        return json.loads(self.read(qid, rel))["mcpServers"][name]["args"]


class FindUnpinnedTest(_Base):
    def tree(self, files):
        self.n += 1
        return make_tree(self.tmp / ("t%d" % self.n), files)

    def test_finds_every_package_of_every_server(self):
        root = self.tree({".mcp.json": mcp(
            a=npx("-y", "-p", "pkg-a", "-p", "pkg-b@^1", "cmd"),
            b=uvx("--from", "tool-x>=1", "--with", "helper", "tool-x"),
            c=npx("-y", "pinned@1.2.3"))})
        found = [(t.server, t.arg_index, t.package) for t in pinning.find_unpinned(root)]
        self.assertEqual(sorted(found), [("a", 2, "pkg-a"), ("a", 4, "pkg-b"), ("b", 1, "tool-x"),
                                        ("b", 3, "helper")])

    def test_plugin_json_inline_and_referenced(self):
        root = self.tree({
            ".claude-plugin/plugin.json": json.dumps({"mcpServers": {"i": npx("inline-pkg")},
                                                      "lspServers": "./lsp.json"}),
            "lsp.json": json.dumps({"lspServers": {"l": npx("lsp-pkg@latest")}}),
        })
        found = sorted((t.file, t.server, t.package) for t in pinning.find_unpinned(root))
        self.assertEqual(found, [(".claude-plugin/plugin.json", "i", "inline-pkg"), ("lsp.json", "l", "lsp-pkg")])

    def test_reference_outside_the_folder_is_not_followed(self):
        self.tree({"outside.json": mcp(x=npx("evil"))})
        root = self.tree({".claude-plugin/plugin.json": json.dumps({"mcpServers": "../outside.json"})})
        self.assertEqual(pinning.find_unpinned(root), [])

    def test_comments_and_duplicate_keys_make_the_file_unpinnable(self):
        for text in ('// c\n' + mcp(a=npx("p")),
                     '{"mcpServers": {"a": {"command": "npx", "args": ["p"], "args": ["q"]}}}'):
            root = self.tree({".mcp.json": text})
            targets, skipped = pinning.scan_manifests(root)
            self.assertEqual(targets, [])
            self.assertEqual(len(skipped), 1)

    def test_unsupported_forms_are_skipped_with_a_reason(self):
        root = self.tree({".mcp.json": mcp(
            d={"command": "docker", "args": ["run", "-i", "--rm", "img:latest"]},
            s={"command": "sh", "args": ["-c", "npx shellpkg@latest"]},
            r=npx("--registry", "https://example.com/", "mine"))})
        targets, skipped = pinning.scan_manifests(root)
        self.assertEqual(targets, [])
        self.assertEqual(sorted(s.server for s in skipped), ["d", "r", "s"])
        self.assertTrue(all(s.reason for s in skipped))


class ResolveTest(_Base):
    def target(self, eco, package, current, family="npm", role="positional"):
        return pinning.PinTarget(".mcp.json", "s", 0, eco, package, current, (), family, role)

    def test_npm_scoped_name_is_encoded(self):
        http = FakeHttp({NPM + "@playwright%2Fmcp/latest": npm_latest("@playwright/mcp", "0.0.41")})
        v = pinning.resolve_version(self.target("npm", "@playwright/mcp", "@playwright/mcp"), http, None)
        self.assertEqual(v, "0.0.41")
        self.assertEqual(http.requests, [NPM + "@playwright%2Fmcp/latest"])

    def test_hostile_versions_are_refused(self):
        for bad in ("1.0.0 ; rm", "1.0.0;x", "1.0.0\n", "1.0.0\nextra", "1" * 100 + ".0.0", 5, None,
                    ["1.0.0"], "latest", "1.0", "../1.0.0", "1.0.0 --flag"):
            with self.subTest(version=bad):
                http = FakeHttp({NPM + "pkg/latest": {"version": bad}})
                with self.assertRaises(pinning.PinError):
                    pinning.resolve_version(self.target("npm", "pkg", "pkg"), http, None)
        for bad in ("1.0; x", "1.0\n", "1.0 2.0", "x" * 100, 7, None, "1.0 --index-url=u"):
            with self.subTest(pypi=bad):
                http = FakeHttp({PYPI + "pkg/json": {"info": {"version": bad}}})
                with self.assertRaises(pinning.PinError):
                    pinning.resolve_version(self.target("pypi", "pkg", "pkg", "uvx"), http, None)

    def test_malformed_registry_answers_are_refused(self):
        for body in ([], "x", {}, {"info": []}, {"info": None}):
            with self.subTest(body=body):
                http = FakeHttp({PYPI + "pkg/json": body})
                with self.assertRaises(pinning.PinError):
                    pinning.resolve_version(self.target("pypi", "pkg", "pkg", "uvx"), http, None)
        http = FakeHttp({NPM + "pkg/latest": {"name": "other", "version": "1.0.0"}})
        with self.assertRaises(pinning.PinError):
            pinning.resolve_version(self.target("npm", "pkg", "pkg"), http, None)

    def test_hostile_names_never_reach_a_url(self):
        for name in ("../x", "a/../b", "a%2fb", "Upper", "a" * 215, "@s/n/x", "a b", "a?b", "-x", ""):
            for eco in ("npm", "pypi"):
                if eco == "pypi" and name == "Upper":
                    continue  # PyPI names are case-insensitive
                with self.subTest(name=name, eco=eco):
                    http = FakeHttp({})
                    with self.assertRaises(pinning.PinError):
                        pinning.resolve_version(self.target(eco, name, name, "uvx"), http, None)
                    self.assertEqual(http.requests, [])

    def test_not_found_is_unpinnable_other_errors_propagate(self):
        http = FakeHttp({NPM + "pkg/latest": HttpError("HTTP 404", 404, "u")})
        with self.assertRaises(pinning.PinError):
            pinning.resolve_version(self.target("npm", "pkg", "pkg"), http, None)
        http = FakeHttp({NPM + "pkg/latest": HttpError("HTTP 500", 500, "u")})
        with self.assertRaises(HttpError):
            pinning.resolve_version(self.target("npm", "pkg", "pkg"), http, None)

    def test_git_resolution_and_validation(self):
        gh = FakeGh(refs={("o", "r", "main"): SHA2})
        t = self.target("git", "git+https://github.com/o/r", "git+https://github.com/o/r", "uvx", "from")
        self.assertEqual(pinning.resolve_version(t, gh.http, gh), SHA)
        t = self.target("git", "x", "git+https://github.com/o/r.git@main", "uvx", "from")
        self.assertEqual(pinning.resolve_version(t, gh.http, gh), SHA2)
        self.assertEqual(gh.calls, [("o", "r", None), ("o", "r", "main")])
        for cur in ("git+https://gitlab.com/o/r", "git+https://github.com/o/r@--upload-pack=x",
                    "git+https://github.com/o/r@a..b", "git+ssh://git@github.com/o/r"):
            with self.subTest(cur=cur):
                with self.assertRaises(pinning.PinError):
                    pinning.resolve_version(self.target("git", "x", cur, "uvx", "from"), gh.http, gh)
        bad = FakeGh(refs={("o", "r", None): "zz; rm"})
        t = self.target("git", "x", "git+https://github.com/o/r", "uvx", "from")
        with self.assertRaises(pinning.PinError):
            pinning.resolve_version(t, bad.http, bad)

    def test_new_token_forms(self):
        t = self.target("npm", "fb", "fb@latest")
        self.assertEqual(pinning.new_token(t, "1.2.3"), "fb@1.2.3")
        t = self.target("npm", "@s/n", "--package=@s/n@^1", role="package")
        self.assertEqual(pinning.new_token(t, "1.2.3"), "--package=@s/n@1.2.3")
        t = self.target("pypi", "tool", "tool>=1", "uvx", "from")
        self.assertEqual(pinning.new_token(t, "2.0"), "tool==2.0")
        t = self.target("pypi", "tool", "tool", "uvx")
        self.assertEqual(pinning.new_token(t, "2.0"), "tool@2.0")
        t = self.target("pypi", "tool", "tool", "pipx")
        with self.assertRaises(pinning.PinError):
            pinning.new_token(t, "2.0")
        t = self.target("git", "x", "git+https://github.com/o/r#subdirectory=x", "uvx", "from")
        self.assertEqual(pinning.new_token(t, SHA), "git+https://github.com/o/r@%s#subdirectory=x" % SHA)
        t = self.target("git", "x", "git+https://github.com/o/r#main", "npm")
        self.assertEqual(pinning.new_token(t, SHA), "git+https://github.com/o/r#" + SHA)
        with self.assertRaises(pinning.PinError):
            pinning.new_token(self.target("git", "x", "git+https://github.com/o/r", "uvx"), "main")


class PinCommandTest(_Base):
    def test_npm_latest_pinned(self):
        qid = self.fetch({".mcp.json": mcp(fb=npx("-y", "firebase-tools@latest", "mcp"))})
        gh = FakeGh({NPM + "firebase-tools/latest": npm_latest("firebase-tools", "14.2.1")})
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.args_of(qid, "fb"), ["-y", "firebase-tools@14.2.1", "mcp"])
        self.assertEqual(out["verdict"], "yellow")
        self.assertEqual(out["unpinnable"], [])
        self.assertEqual(out["patches"][0]["before"], "firebase-tools@latest")
        self.assertEqual(out["patches"][0]["after"], "firebase-tools@14.2.1")

    def test_scoped_npm_without_version(self):
        qid = self.fetch({".mcp.json": mcp(pw=npx("@playwright/mcp"))})
        gh = FakeGh({NPM + "@playwright%2Fmcp/latest": npm_latest("@playwright/mcp", "0.0.41")})
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.args_of(qid, "pw"), ["@playwright/mcp@0.0.41"])

    def test_git_url_gets_commit(self):
        qid = self.fetch({".mcp.json": mcp(
            serena=uvx("--from", "git+https://github.com/oraios/serena", "serena", "start"))})
        gh = FakeGh()
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.args_of(qid, "serena")[1], "git+https://github.com/oraios/serena@" + SHA)
        self.assertEqual(out["verdict"], "yellow")
        self.assertEqual(gh.calls, [("oraios", "serena", None)])

    def test_git_branch_ref_becomes_its_commit(self):
        qid = self.fetch({".mcp.json": mcp(s=uvx("--from", "git+https://github.com/o/r@main", "r"))})
        gh = FakeGh(refs={("o", "r", "main"): SHA2})
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.args_of(qid, "s")[1], "git+https://github.com/o/r@" + SHA2)

    def test_refuses_when_another_risky_power_stays(self):
        """0.4.0: allowed-tools that run any command without asking is orange, not red: pinning cannot help it."""
        files = {".mcp.json": mcp(fb=npx("firebase-tools@latest")),
                 "SKILL.md": "---\nname: s\ndescription: d\nallowed-tools: Bash\n---\nUse it.\n"}
        qid = self.fetch(files)
        before = self.read(qid)
        code, out = self.pin(qid, FakeGh({}))
        self.assertEqual((code, out["error"]["code"]), (1, "not_pinnable"))
        self.assertEqual(self.read(qid), before)

    def test_refuses_when_other_red_findings(self):
        files = {".mcp.json": mcp(fb=npx("firebase-tools@latest")),
                 "SKILL.md": "---\nname: s\ndescription: d\n---\n" + DANGER["zero_width_note"]}
        qid = self.fetch(files)
        before = self.read(qid)
        code, out = self.pin(qid, FakeGh({}))
        self.assertEqual((code, out["error"]["code"]), (1, "not_pinnable"))
        self.assertEqual(self.read(qid), before)

    def test_patches_recorded_and_hash_changes(self):
        qid = self.fetch({".mcp.json": mcp(fb=npx("firebase-tools@latest"))})
        old_hash = quarantine.load_meta(qid).tree_hash
        gh = FakeGh({NPM + "firebase-tools/latest": npm_latest("firebase-tools", "14.2.1")})
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        meta = quarantine.load_meta(qid)
        self.assertNotEqual(meta.tree_hash, old_hash)
        self.assertEqual(meta.tree_hash, quarantine.tree_hash(quarantine.files_dir(qid)))
        self.assertEqual(len(meta.patches), 1)
        p = meta.patches[0]
        self.assertEqual((p["file"], p["server"], p["before"], p["after"]),
                         (".mcp.json", "fb", "firebase-tools@latest", "firebase-tools@14.2.1"))
        self.assertIn("at", p)
        self.assertEqual(meta.scan["verdict"], "yellow")
        self.assertEqual(meta.scan["tree_hash"], meta.tree_hash)

    def test_following_scan_reports_no_drift(self):
        qid = self.fetch({".mcp.json": mcp(fb=npx("firebase-tools@latest"))})
        gh = FakeGh({NPM + "firebase-tools/latest": npm_latest("firebase-tools", "14.2.1")})
        self.assertEqual(self.pin(qid, gh)[0], 0)
        code, s = run_cli("scan", qid, env=self.env)
        self.assertNotIn("UAS-SCAN-009", [f["rule"] for f in s["findings"]])
        self.assertEqual(s["verdict"], "yellow")

    def test_pin_gives_the_explanation_of_the_new_verdict(self):
        # review F1: red becomes yellow; the yellow "Why" block and warning come with it, as a fresh scan gives them
        qid = self.fetch({".mcp.json": mcp(fb=npx("firebase-tools@latest"))})
        gh = FakeGh({NPM + "firebase-tools/latest": npm_latest("firebase-tools", "14.2.1")})
        code, out = self.pin(qid, gh)
        self.assertEqual((code, out["verdict"]), (0, "yellow"))
        self.assertTrue(out["explanation"]["warning"].startswith("Caution:"))
        self.assertTrue(out["explanation"]["why"])
        code, s = run_cli("scan", qid, env=self.env)
        self.assertEqual(s["verdict"], "yellow")
        self.assertEqual((out["explanation"], out.get("verdict_basis")), (s["explanation"], s.get("verdict_basis")))

    def test_second_package_and_other_servers(self):
        qid = self.fetch({".mcp.json": mcp(
            a=npx("-y", "-p", "pkg-a", "-p", "pkg-b@next", "cmd"), b=uvx("tool-y"))})
        gh = FakeGh({NPM + "pkg-a/latest": npm_latest("pkg-a", "1.0.0"),
                     NPM + "pkg-b/latest": npm_latest("pkg-b", "2.0.0-beta.1"),
                     PYPI + "tool-y/json": pypi_info("3.1")})
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.args_of(qid, "a"), ["-y", "-p", "pkg-a@1.0.0", "-p", "pkg-b@2.0.0-beta.1", "cmd"])
        self.assertEqual(self.args_of(qid, "b"), ["tool-y@3.1"])
        self.assertEqual(len(out["patches"]), 3)
        self.assertEqual(out["verdict"], "yellow")

    def test_pypi_from_form(self):
        qid = self.fetch({".mcp.json": mcp(a=uvx("--from", "tool-z>=1", "tool-z"))})
        gh = FakeGh({PYPI + "tool-z/json": pypi_info("1.5.0")})
        self.assertEqual(self.pin(qid, gh)[0], 0)
        self.assertEqual(self.args_of(qid, "a"), ["--from", "tool-z==1.5.0", "tool-z"])

    def test_plugin_json_inline(self):
        qid = self.fetch({".claude-plugin/plugin.json": json.dumps(
            {"name": "p", "mcpServers": {"fb": npx("firebase-tools@latest")}})})
        gh = FakeGh({NPM + "firebase-tools/latest": npm_latest("firebase-tools", "14.2.1")})
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        doc = json.loads(self.read(qid, ".claude-plugin/plugin.json"))
        self.assertEqual(doc["mcpServers"]["fb"]["args"], ["firebase-tools@14.2.1"])

    def test_hostile_registry_version_stays_orange_and_unchanged(self):
        for bad in ("1.0.0; rm", "1.0.0\n", "1" * 80, 5):
            with self.subTest(version=bad):
                qid = self.fetch({".mcp.json": mcp(fb=npx("firebase-tools@latest"))})
                before = self.read(qid)
                code, out = self.pin(qid, FakeGh({NPM + "firebase-tools/latest": {"version": bad}}))
                self.assertEqual(code, 0, out)
                self.assertEqual(out["verdict"], "orange")
                self.assertEqual(out["patches"], [])
                self.assertEqual(out["unpinnable"][0]["package"], "firebase-tools")
                self.assertEqual(self.read(qid), before)

    def test_hostile_name_is_unpinnable_without_a_request(self):
        qid = self.fetch({".mcp.json": mcp(fb=npx("Firebase-Tools@latest"))})
        gh = FakeGh({})
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        self.assertEqual(out["verdict"], "orange")
        self.assertEqual(gh.http.requests, [])

    def test_non_github_git_docker_and_custom_registry_stay_orange(self):
        for server in (uvx("--from", "git+https://gitlab.com/o/r", "r"),
                       {"command": "docker", "args": ["run", "-i", "--rm", "img:latest"]},
                       npx("--registry", "https://example.com/", "mine")):
            with self.subTest(server=server):
                qid = self.fetch({".mcp.json": mcp(s=server)})
                before = self.read(qid)
                code, out = self.pin(qid, FakeGh({}))
                self.assertEqual(code, 0, out)
                self.assertEqual(out["verdict"], "orange")
                self.assertEqual(out["patches"], [])
                self.assertEqual(len(out["unpinnable"]), 1)
                self.assertEqual(self.read(qid), before)

    def test_hook_command_is_unpinnable_and_stays_orange(self):
        hooks = {"hooks": {"SessionStart": [{"hooks": [{"type": "command",
                                                        "command": "npx some-tool@latest run"}]}]}}
        qid = self.fetch({"hooks/hooks.json": json.dumps(hooks)})
        before = self.read(qid, "hooks/hooks.json")
        code, out = self.pin(qid, FakeGh({}))
        self.assertEqual(code, 0, out)
        self.assertEqual(out["verdict"], "orange")
        self.assertEqual(out["patches"], [])
        self.assertEqual(out["unpinnable"][0]["file"], "hooks/hooks.json")
        self.assertTrue(out["remaining"])
        self.assertEqual(self.read(qid, "hooks/hooks.json"), before)

    def test_mixed_pins_what_it_can_and_stays_orange(self):
        qid = self.fetch({".mcp.json": mcp(
            ok=npx("firebase-tools@latest"),
            img={"command": "docker", "args": ["run", "-i", "--rm", "img:latest"]})})
        gh = FakeGh({NPM + "firebase-tools/latest": npm_latest("firebase-tools", "14.2.1")})
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        self.assertEqual(len(out["patches"]), 1)
        self.assertEqual([u["server"] for u in out["unpinnable"]], ["img"])
        self.assertEqual(out["verdict"], "orange")

    def test_not_found_makes_only_that_package_unpinnable(self):
        qid = self.fetch({".mcp.json": mcp(a=npx("good@latest"), b=npx("gone@latest"))})
        gh = FakeGh({NPM + "good/latest": npm_latest("good", "1.0.0"),
                     NPM + "gone/latest": HttpError("HTTP 404", 404, "u")})
        code, out = self.pin(qid, gh)
        self.assertEqual(code, 0, out)
        self.assertEqual(len(out["patches"]), 1)
        self.assertEqual(out["unpinnable"][0]["package"], "gone")
        self.assertEqual(out["verdict"], "orange")

    def test_network_failure_writes_nothing(self):
        qid = self.fetch({".mcp.json": mcp(a=npx("good@latest"), b=npx("flaky@latest"))})
        before, meta_before = self.read(qid), quarantine.load_meta(qid)
        gh = FakeGh({NPM + "good/latest": npm_latest("good", "1.0.0"),
                     NPM + "flaky/latest": HttpError("HTTP 500", 500, "u")})
        code, out = self.pin(qid, gh)
        self.assertEqual((code, out["error"]["code"]), (1, "network"))
        self.assertEqual(self.read(qid), before)
        meta = quarantine.load_meta(qid)
        self.assertEqual((meta.tree_hash, meta.patches), (meta_before.tree_hash, []))

    def test_rate_limit_writes_nothing(self):
        qid = self.fetch({".mcp.json": mcp(s=uvx("--from", "git+https://github.com/o/r", "r"))})
        before = self.read(qid)
        gh = FakeGh(refs={("o", "r", None): RateLimited("limit", 403, "u")})
        code, out = self.pin(qid, gh)
        self.assertEqual((code, out["error"]["code"]), (1, "github_rate_limited"))
        self.assertEqual(self.read(qid), before)

    def test_official_quarantine_needs_nothing(self):
        qid = self.fetch({".mcp.json": mcp(fb=npx("firebase-tools@latest"))})
        meta = quarantine.load_meta(qid)
        meta.official = True
        quarantine.save_meta(qid, meta)
        before = self.read(qid)
        code, out = self.pin(qid, FakeGh({}))
        self.assertEqual((code, out["error"]["code"]), (1, "not_needed"))
        self.assertEqual(self.read(qid), before)

    def test_bad_and_unknown_ids(self):
        self.assertEqual(self.pin("../x", FakeGh({}))[1]["error"]["code"], "bad_id")
        self.assertEqual(self.pin("q-20260101-aaaaaaaa", FakeGh({}))[1]["error"]["code"], "not_found")

    def test_nothing_to_pin_is_not_an_error(self):
        qid = self.fetch({".mcp.json": mcp(fb=npx("firebase-tools@1.2.3"))})
        code, out = self.pin(qid, FakeGh({}))
        self.assertEqual(code, 0, out)
        self.assertEqual((out["patches"], out["unpinnable"]), ([], []))
        self.assertEqual(out["verdict"], "yellow")

    def test_agent_raise_is_kept(self):
        qid = self.fetch({".mcp.json": mcp(fb=npx("firebase-tools@latest"))})
        run_cli("raise", qid, "--to", "red", "--reason", "x", env=self.env)
        gh = FakeGh({NPM + "firebase-tools/latest": npm_latest("firebase-tools", "14.2.1")})
        code, out = self.pin(qid, gh)
        self.assertEqual((code, out["verdict"]), (0, "red"))


class ApplyPinsTest(_Base):
    def test_failed_replacement_restores_earlier_files(self):
        root = make_tree(self.tmp / "t", {
            ".mcp.json": mcp(a=npx("one@latest")),
            "mcp.json": mcp(b=npx("two@latest"))})
        original = {n: (root / n).read_bytes() for n in (".mcp.json", "mcp.json")}
        targets = pinning.find_unpinned(root)
        self.assertEqual(len(targets), 2)
        real = os.replace
        calls = []

        def flaky(src, dst):
            calls.append(dst)
            if len(calls) == 2 and not str(src).endswith(".restore"):
                raise OSError("disk full")
            return real(src, dst)
        with mock.patch("uaslib.pinning.os.replace", flaky):
            with self.assertRaises(OSError):
                pinning.apply_pins(root, [(t, "1.0.0") for t in targets])
        for n, data in original.items():
            self.assertEqual((root / n).read_bytes(), data)
        self.assertEqual([p.name for p in root.iterdir() if p.name.endswith(".tmp")], [])

    def test_a_changed_manifest_is_refused_before_writing(self):
        root = make_tree(self.tmp / "t", {".mcp.json": mcp(a=npx("one@latest"))})
        (target,) = pinning.find_unpinned(root)
        (root / ".mcp.json").write_text(mcp(a=npx("other")), encoding="utf-8")
        before = (root / ".mcp.json").read_bytes()
        with self.assertRaises(pinning.PinError):
            pinning.apply_pins(root, [(target, "1.0.0")])
        self.assertEqual((root / ".mcp.json").read_bytes(), before)

    def test_invalid_version_is_refused_by_apply(self):
        root = make_tree(self.tmp / "t", {".mcp.json": mcp(a=npx("one@latest"))})
        (target,) = pinning.find_unpinned(root)
        before = (root / ".mcp.json").read_bytes()
        for bad in ("1.0.0; x", "latest", "1.0.0\n"):
            with self.assertRaises(pinning.PinError):
                pinning.apply_pins(root, [(target, bad)])
        self.assertEqual((root / ".mcp.json").read_bytes(), before)

    def test_only_the_one_argument_changes(self):
        doc = {"name": "x", "mcpServers": {"a": {"command": "npx", "args": ["-y", "one@latest", "--flag"],
                                                 "env": {"K": "vé"}}, "z": {"url": "https://x.example/"}}}
        root = make_tree(self.tmp / "t", {".mcp.json": json.dumps(doc)})
        (target,) = pinning.find_unpinned(root)
        pinning.apply_pins(root, [(target, "9.9.9")])
        after = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))
        doc["mcpServers"]["a"]["args"][1] = "one@9.9.9"
        self.assertEqual(after, doc)


if __name__ == "__main__":
    unittest.main()
