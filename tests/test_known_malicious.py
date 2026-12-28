"""1.3.0 (the owner, 2026-12-25): the package that an MCP server's install command downloads, and what it depends on, are
compared with OSV.dev, a public database of malicious packages and known vulnerabilities."""
import gzip
import json
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS, FakeHttp, github_routes, run_cli_inproc, time_limit
from tests.test_mcp_package import NPM, OWN, REPOSITORY, SERVER, Base, npm_routes, pypi_routes

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain, mcp_package as mp, osv, quarantine, versions  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.http import Http, HttpError, TooLarge  # noqa: E402
from uaslib.models import Finding, Severity  # noqa: E402
from uaslib.verdict import compute_verdict  # noqa: E402

PY_OWN = {"pyproject.toml": '[project]\nname = "files-mcp"\n', "README.md": "```\nuvx files-mcp\n```\n"}


def record(rid, *, only=None, since=None, fixed=None, **more):
    """One record of the database, in the shape that OSV.dev gives (chalk, postmark-mcp and lodash, 2026-12-25)."""
    return {"id": rid, "only": only, "since": since, "fixed": fixed, "more": more}


class Database:
    """OSV.dev and the lists of versions in memory. ``known``: {(ecosystem, name): [record]}; ``lists``: {npm name:
    (versions, latest)}, the versions a list or {version: its dependencies}, or {PyPI name: versions}."""

    def __init__(self, known, lists=None, page=None):
        self.page = page  # records in one part of an answer
        self.known, self.asked, self.routes = known, [], {("POST", osv.BATCH_URL): self.batch, ("POST", osv.QUERY_URL): self.query}
        for name, listed in (lists or {}).items():
            if isinstance(listed, tuple):
                self.routes[NPM + name.replace("/", "%2F")] = {"name": name, "dist-tags": {"latest": listed[1]},
                                                              "versions": {v: {"dependencies": listed[0][v]} if isinstance(listed[0], dict) else {}
                                                                           for v in listed[0]}}
            else:
                self.routes["https://pypi.org/pypi/%s/json" % name] = {"info": {}, "releases": dict(
                    {v: [{"yanked": False}] for v in listed}, **{"99.0": [], "98.0": [{"yanked": True}]})}

    def hits(self, q):
        eco, version = q["package"]["ecosystem"], q.get("version")
        key = versions.key("npm" if eco == "npm" else "pypi", version) if version else None
        out = []
        for r in self.known.get((eco, q["package"]["name"]), ()):
            if key is None or (version in r["only"] if r["only"] else
                               versions.key("npm" if eco == "npm" else "pypi", r["since"] or "0.0.0") <= key
                               and not (r["fixed"] and versions.key("npm" if eco == "npm" else "pypi", r["fixed"]) <= key)):
                out.append(r)
        return out

    def part(self, q):
        """(the records of this part of the answer, the field that says there is more), as OSV.dev does it."""
        got, at = self.hits(q), int(q.get("page_token") or 0)
        end = at + (self.page or len(got) or 1)
        return got[at:end], {"next_page_token": str(end)} if end < len(got) else {}

    def batch(self, body):
        self.asked.append(body["queries"])
        return {"results": [dict({"vulns": [{"id": r["id"], "modified": "x"} for r in got]} if got else {}, **more)
                            for got, more in map(self.part, body["queries"])]}

    def query(self, q):
        out = []
        part, more = self.part(q)
        for r in part:
            events = [{"introduced": r["since"] or "0"}] + ([{"fixed": r["fixed"]}] if r["fixed"] else [])
            out.append(dict({"id": r["id"], "summary": "s", "affected": [dict(
                {"package": q["package"]}, **({"versions": r["only"]} if r["only"] else {"ranges": [{"type": "SEMVER", "events": events}]}))]},
                **r["more"]))
        return dict({"vulns": out} if out else {}, **more)


class Versions(unittest.TestCase):
    """Which version npm, pip and uv take for what a package asks for."""

    def test_npm_ranges(self):
        have = ["1.0.0", "1.2.3", "1.9.0", "2.0.0-beta.1", "2.0.0", "2.4.9", "0.2.3", "0.2.9", "0.3.0", "0.0.3", "0.0.4", "3.0.0-rc.1"]
        for wanted, want in (("^1.2.3", "1.9.0"), ("~1.2.0", "1.2.3"), ("1.x", "1.9.0"), ("1", "1.9.0"), ("^0.2.3", "0.2.9"),
                             ("^0.0.3", "0.0.3"), ("*", "2.0.0"), ("", "2.0.0"), ("latest", "2.0.0"), ("1.2.3", "1.2.3"), ("=1.2.3", "1.2.3"),
                             ("v1.2.3", "1.2.3"), (">=1.0.0 <2", "1.9.0"), (">= 1.0.0 < 1.9.0", "1.2.3"), ("1.0.0 - 1.9.0", "1.9.0"),
                             ("^1.0.0 || ^2.1.0", "2.4.9"), (">2.4", None), ("^4.0.0", None), ("~0.2", "0.2.9"), ("<=1.2", "1.2.3"),
                             (">1.2", "2.0.0"), ("^3.0.0-rc.0", "3.0.0-rc.1"), ("^2.0.0-beta.0", "2.0.0"), ("x", "2.0.0"), ("~1", "1.9.0")):
            with self.subTest(wanted):
                self.assertEqual(versions.npm_pick(wanted, have, {"latest": "2.0.0"}), want)

    def test_npm_takes_the_latest_tag_when_it_fits(self):
        self.assertEqual(versions.npm_pick("^2.0.0", ["2.0.0", "2.1.0", "2.2.0"], {"latest": "2.1.0"}), "2.1.0")

    def test_what_is_no_range_of_a_registry(self):
        for wanted in ("git+https://github.com/a/b", "file:../x", "workspace:*", "https://x.dev/a.tgz", "acme/x", "^1.2.3 nonsense", None, 3, "a" * 5000):
            with self.subTest(wanted):
                self.assertIsNone(versions.npm_pick(wanted, ["1.2.3"], {"latest": "1.2.3"}))

    def test_python_specifiers(self):
        have = ["1.0", "1.2.0", "1.2.3", "1.10.1", "2.0.0rc1", "2.0.0", "2.1.dev3", "0.9.post1"]
        for wanted, want in ((">=1.0,<2", "1.10.1"), ("~=1.2.0", "1.2.3"), ("~=1.2", "1.10.1"), ("==1.2.*", "1.2.3"), ("==1.2", "1.2.0"), ("", "2.0.0"),
                             ("!=2.0.0", "1.10.1"), ("<1.10", "1.2.3"), (">2", None), ("===1.0", "1.0"), (">=2.0.0rc1,<2.0.0", None), (">=2.0.0rc1", "2.1.dev3"),
                             ("!=1.10.*,<2", "1.2.3"), (">= 1.0 , < 1.2", "1.0"), ("==3", None), ("<=1.0.0", "1.0")):
            with self.subTest(wanted):
                self.assertEqual(versions.pypi_pick(wanted, have), want)
        for wanted in ("@ https://x.dev/a.whl", "nonsense", None, "~=1", ">=1.0 or <2"):
            with self.subTest(wanted):
                self.assertIsNone(versions.pypi_pick(wanted, have))

    def test_the_order_of_versions(self):
        for eco, rising in (("npm", ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0", "1.0.10", "1.9.0", "1.10.0"]),
                            ("pypi", ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.10", "2!0.1"])):
            keys = [versions.key(eco, v) for v in rising]
            self.assertEqual(sorted(keys), keys)
        self.assertEqual(versions.key("pypi", "1.0"), versions.key("pypi", "v1.0.0"))
        self.assertIsNone(versions.key("npm", "nonsense"))

    def test_a_hostile_range_takes_no_time(self):
        started = time.monotonic()
        for wanted in ("1." * 2000, "^" * 4000, " " * 4000 + "x", "1.0.0 - " * 500, "||" * 2000):
            versions.npm_pick(wanted, ["1.2.3"] * 200, {})
            versions.pypi_pick(wanted, ["1.2.3"] * 200)
        self.assertLess(time.monotonic() - started, time_limit(2))


class Asked(unittest.TestCase):
    """What the package says it depends on."""

    def test_npm(self):
        doc = {"dependencies": {"zod": "^4", "fsevents": "^2"}, "optionalDependencies": {"fsevents": "^2"}, "devDependencies": {"jest": "1"},
               "peerDependencies": {"react": ">=18", "vue": "3"}, "peerDependenciesMeta": {"vue": {"optional": True}}}
        self.assertEqual(osv.npm_needs(doc), {"zod": ("zod", "^4"), "fsevents": ("fsevents", "^2"), "react": ("react", ">=18")})
        self.assertEqual(osv.npm_needs({"dependencies": {"a": "npm:@acme/real@^1.2", "b": "npm:c"}}),
                         {"@acme/real": ("@acme/real", "^1.2"), "c": ("c", "")})
        for broken in ({}, {"dependencies": [1]}, {"dependencies": {"": 1, "A B": "1", "ok": None}}, {"peerDependencies": {"x": "1"}, "peerDependenciesMeta": 3}, None):
            with self.subTest(broken):
                self.assertLessEqual(set(osv.npm_needs(broken)), {"x", "ok"})

    def test_python(self):
        rows = ["httpx>=0.27", "Uvicorn[standard] (>=0.30)", "rich ; extra == 'cli'", 'pywin32>=310; sys_platform == "win32"',
                "x @ https://a.dev/x.whl", "typing_extensions", "db>=1; extra == \"db\" and python_version < '3.12'"]
        got = osv.pypi_needs(rows, "")
        self.assertEqual(got, {"httpx": ("httpx", ">=0.27"), "uvicorn": ("uvicorn", ">=0.30"), "pywin32": ("pywin32", ">=310"),
                               "x": ("x", None), "typing-extensions": ("typing-extensions", "")})
        self.assertEqual(sorted(set(osv.pypi_needs(rows, "[CLI,db]")) - set(got)), ["db", "rich"])
        for broken in (None, [1, None, "", "!!"], "httpx"):
            self.assertEqual(osv.pypi_needs(broken, ""), {})


class Known(Base):
    def compare(self, db, *, repo_files=OWN, stars=5, package=None, needs=None, **kw):
        package = package or npm_routes("@acme/files-mcp", manifest={**REPOSITORY, "dependencies": needs or {}}, **kw)
        out = self.check(repo_files, {**package, **db.routes}, stars=stars)
        return out, (out["package_check"]["packages"][0].get("known") or {})

    def found(self, out, rule):
        return [f for f in out["findings"] if f["rule"] == rule]

    def test_nothing_known_changes_no_colour_and_is_no_proof(self):
        db = Database({})
        out, known = self.compare(db, needs={"zod": "^4.0.0", "ws": "^8"})
        self.assertEqual(out["verdict"], "yellow")
        self.assertEqual((known["compared"], known["chain"], known["malicious"], known["flaws"]), (3, False, [], []))
        self.assertFalse(self.found(out, "UAS-PKG-029") + self.found(out, "UAS-PKG-030"))
        say = out["package_check"]["say"]
        self.assertIn("OSV.dev", say["ru"])
        self.assertIn("не гарантия", say["ru"])
        self.assertIn("no guarantee", say["en"])
        self.assertIn("не вся цепочка", say["ru"])  # their pages did not open: it says so
        self.assertNotIn("мы не проверяли", say["ru"])
        self.assertIn("не читали", say["ru"])
        self.assertEqual(len(db.asked), 1)  # no dependency has a record: no list of versions was needed

    def test_the_package_itself_is_recorded_as_malicious(self):
        db = Database({("npm", "@acme/files-mcp"): [record("MAL-2025-47604", since="1.0.16")]})
        for stars in (5, 40000):  # a well-known project too: its package can be taken over
            with self.subTest(stars):
                out, known = self.compare(db, stars=stars)
                self.assertEqual(out["verdict"], "red")
                self.assertEqual(known["malicious"], [{"name": "@acme/files-mcp", "version": "1.2.3", "id": "MAL-2025-47604"}])
                f, = self.found(out, "UAS-PKG-029")
                self.assertEqual((f["severity"], f["evidence"]), ("critical", "@acme/files-mcp@1.2.3 -> MAL-2025-47604"))
                self.assertIn("known_malicious", out["explanation"]["categories"])
                self.assertIn("MAL-2025-47604", " ".join(out["explanation"]["why_ru"]))
                self.assertIn("вредоносн", out["package_check"]["say"]["ru"])
                self.assertNotIn("Ставить нужно", out["package_check"]["say"]["ru"])

    def test_a_dependency_is_compared_at_the_version_that_is_installed_today(self):
        known = {("npm", "chalk"): [record("MAL-2025-46969", only=["5.6.1"])]}
        for have, want in ((["5.6.0", "5.6.1"], "red"), (["5.6.0", "5.6.1", "5.6.2"], "yellow")):
            with self.subTest(have):
                out, got = self.compare(Database(known, lists={"chalk": (have, have[-1])}), needs={"chalk": "^5.0.0"})
                self.assertEqual(out["verdict"], want)
                self.assertEqual([m["version"] for m in got["malicious"]], ["5.6.1"] if want == "red" else [])

    def test_the_whole_chain_of_npm_is_compared(self):
        """zod brings nothing; express brings debug, which was poisoned for a day in 2025."""
        known = {("npm", "debug"): [record("MAL-2025-46974", only=["4.4.2"])]}
        needs = {"zod": "^4.0.0", "express": "^5"}

        def lists(debug):
            return {"zod": (["4.0.0"], "4.0.0"), "express": ({"5.1.0": {"debug": "^4.4.0"}}, "5.1.0"), "debug": ({v: {"express": "5"} for v in debug}, debug[-1])}
        out, got = self.compare(Database(known, lists(["4.4.1", "4.4.2"])), needs=needs)
        self.assertEqual((out["verdict"], got["chain"], got["compared"]), ("red", True, 4))
        self.assertEqual(got["malicious"], [{"name": "debug", "version": "4.4.2", "id": "MAL-2025-46974"}])
        self.assertIn("debug@4.4.2", " ".join(out["explanation"]["why_ru"]))
        # npm removed that version long ago: it is not what is installed today
        out, got = self.compare(Database(known, lists(["4.4.1", "4.4.3"])), needs=needs)
        self.assertEqual((out["verdict"], got["malicious"], got["left"]), ("yellow", [], 0))
        self.assertIn("вся цепочка", out["package_check"]["say"]["ru"])
        self.assertNotIn("не вся", out["package_check"]["say"]["ru"])

    def test_a_chain_that_does_not_end_in_time_is_said(self):
        db = Database({}, {"a": ({"1.0.0": {"b": "1"}}, "1.0.0")})  # no page for "b"
        out, got = self.compare(db, needs={"a": "1"})
        self.assertEqual((got["chain"], got["compared"], got["left"]), (False, 3, 0))  # "b" has no record at all
        self.assertIn("не вся цепочка", out["package_check"]["say"]["ru"])

    def test_known_vulnerabilities_are_yellow_and_name_the_fix(self):
        db = Database({("npm", "lodash"): [record("GHSA-29mw-wpgm-hmr9", since="4.0.0", fixed="4.17.21"), record("GHSA-r5fr-rjxr-66jc", since="4.0.0", fixed="4.18.0")],
                       ("npm", "ws"): [record("GHSA-aaaa-bbbb-cccc")]}, lists={"lodash": (["4.17.20"], "4.17.20"), "ws": (["8.0.0"], "8.0.0")})
        out, known = self.compare(db, needs={"lodash": "^4.17.0", "ws": "^8"})
        self.assertEqual(out["verdict"], "yellow")
        self.assertEqual(known["flaws"], [{"name": "lodash", "version": "4.17.20", "count": 2, "fixed": "4.18.0",
                                           "ids": ["GHSA-29mw-wpgm-hmr9", "GHSA-r5fr-rjxr-66jc"]},
                                          {"name": "ws", "version": "8.0.0", "count": 1, "fixed": None, "ids": ["GHSA-aaaa-bbbb-cccc"]}])
        f, = self.found(out, "UAS-PKG-030")
        self.assertEqual(f["severity"], "medium")
        self.assertIn("known_flaws", out["explanation"]["categories"])
        for lang in ("ru", "en"):
            self.assertIn("lodash 4.17.20", out["package_check"]["say"][lang])
            self.assertIn("4.18.0", out["package_check"]["say"][lang])

    def test_two_clean_packages_are_told_in_one_sentence(self):
        """Full run of 1.3.0 (4.16, mcp-toolbox): the words about OSV.dev came twice, one sentence after the other."""
        rows = [{"package": "npm:@acme/a", "version": "1.0.0", "checked": "full", "files": 2, "files_read": 2, "install_as": "@acme/a@1.0.0",
                 "known": {"compared": 6, "chain": True, "left": 0, "malicious": [], "flaws": []}},
                {"package": "pypi:b", "version": None, "checked": "no", "why": "too_large",
                 "known": {"compared": 1, "chain": False, "left": 0, "malicious": [], "flaws": []}}]
        say = mp._say(rows, 0)
        self.assertEqual((say["ru"].count("OSV.dev"), say["en"].count("OSV.dev")), (1, 1), say)
        # "what it downloads was checked: a" and "b, which it downloads, was not checked" stood side by side
        self.assertTrue(say["ru"].startswith("Из того, что скачает команда установки, проверено не всё. Проверили: @acme/a 1.0.0. "), say)
        self.assertTrue(say["en"].startswith("Not all that the install command downloads was checked. Checked: @acme/a 1.0.0. "), say)
        self.assertIn("Пакет b не проверен: ", say["ru"])
        self.assertIn("The package b was not checked: ", say["en"])
        self.assertIn("нет ни @acme/a, ни b, ни пакетов, от которых они зависят (сверили 5, не вся цепочка), но это не гарантия.", say["ru"])
        self.assertIn("None of @acme/a, b and the packages they depend on (5 compared, not the whole chain) is in OSV.dev", say["en"])
        # live check 2026-12-25 (mcp-toolbox): two packages, "the packages it depends on" at the end
        self.assertTrue(say["ru"].endswith("Код пакетов, от которых они зависят, мы не читали."), say)
        self.assertTrue(say["en"].endswith("The code of the packages they depend on was not read."), say)
        both = [rows[0], dict(rows[0], package="pypi:c", version="2.0.0", install_as="c==2.0.0")]
        self.assertIn("@acme/a 1.0.0, c 2.0.0. Ставить нужно именно эти версии.", mp._say(both, 0)["ru"])
        self.assertIn("@acme/a 1.0.0, c 2.0.0. Install exactly these versions.", mp._say(both, 0)["en"])
        alone = mp._say(rows[:1], 0)
        self.assertIn("Ставить нужно именно эту версию.", alone["ru"])
        self.assertTrue(alone["ru"].endswith("Код пакетов, от которых он зависит, мы не читали."), alone)
        rows[0]["known"].update(compared=1, flaws=[{"name": "@acme/a", "version": "1.0.0", "count": 1, "fixed": None, "ids": []}])
        say = mp._say(rows, 0)
        self.assertIn("пакетов @acme/a, b нет, но это не гарантия. Известные уязвимости: @acme/a 1.0.0 (1).", say["ru"])
        self.assertIn("@acme/a, b are not in OSV.dev", say["en"])
        rows[1]["known"]["malicious"] = [{"name": "b", "version": None, "id": "MAL-2026-1"}]  # each has its own words then
        say = mp._say(rows, 0)
        self.assertIn("пакета @acme/a нет, но это не гарантия", say["ru"])
        self.assertIn("числит вредоносным: b (MAL-2026-1)", say["ru"])

    def test_a_version_with_a_flaw_of_its_own_is_not_recommended(self):
        """Live check 2026-12-25 (mcp-remote 0.1.15): "install exactly this version" beside "fixed in 0.1.16"."""
        db = Database({("npm", "@acme/files-mcp"): [record("GHSA-6xpm-ggf7-wc3p", fixed="2.0.0")]})
        say = self.compare(db)[0]["package_check"]["say"]
        self.assertNotIn("именно эту версию", say["ru"])
        self.assertIn("более новую (2.0.0) мы не проверяли", say["ru"])
        self.assertNotIn("Install exactly this version", say["en"])
        self.assertIn("the newer one (2.0.0) was not checked", say["en"])
        # a flaw in what it depends on, or one without a fix, leaves nothing else to install
        for name, fixed in (("lodash", "4.18.0"), ("@acme/files-mcp", None)):
            with self.subTest(name):
                db = Database({("npm", name): [record("GHSA-6xpm-ggf7-wc3p", fixed=fixed)]}, lists={"lodash": (["4.17.20"], "4.17.20")})
                self.assertIn("именно эту версию", self.compare(db, needs={"lodash": "^4"})[0]["package_check"]["say"]["ru"])

    def test_an_answer_in_parts_is_read_to_its_end(self):
        """OSV.dev cuts a long answer (from 3000 records on): a package with many flaws must not push the record that
        matters out of sight."""
        flaws = [record("GHSA-aaaa-bbbb-%04d" % i, fixed="1.9.%d" % i) for i in range(5)]
        db = Database({("npm", "@acme/files-mcp"): flaws + [record("MAL-2026-1")]}, page=2)
        out, known = self.compare(db)
        self.assertEqual((out["verdict"], [m["id"] for m in known["malicious"]]), ("red", ["MAL-2026-1"]))
        self.assertEqual([len(q) for q in db.asked], [1, 1, 1])
        db = Database({("npm", "@acme/files-mcp"): flaws}, page=2)
        self.assertEqual(self.compare(db)[1]["flaws"], [{"name": "@acme/files-mcp", "version": "1.2.3", "count": 5, "fixed": "1.9.4",
                                                         "ids": ["GHSA-aaaa-bbbb-%04d" % i for i in range(5)]}])

    def test_only_the_questions_with_more_are_asked_again(self):
        db = Database({("npm", "ws"): [record("GHSA-aaaa-bbbb-0001"), record("GHSA-aaaa-bbbb-0002"), record("MAL-2026-2")]},
                      lists={"ws": (["8.0.0"], "8.0.0"), "zod": (["4.0.0"], "4.0.0")}, page=2)
        out, _known = self.compare(db, needs={"ws": "^8", "zod": "^4"})
        self.assertEqual(out["verdict"], "red")
        self.assertEqual([[q["package"]["name"] for q in part] for part in db.asked], [["@acme/files-mcp", "ws", "zod"], ["ws"]])

    def test_an_answer_without_an_end_is_no_answer(self):
        db = Database({})
        db.routes[("POST", osv.BATCH_URL)] = lambda body: {"results": [{"next_page_token": "x"} for _q in body["queries"]]}
        self.assertEqual(self.compare(db)[1], {"error": "unavailable"})

    def test_one_flaw_under_two_numbers_is_one(self):
        db = Database({("npm", "@acme/files-mcp"): [record("GHSA-29mw-wpgm-hmr9", fixed="2.0.0", aliases=["CVE-2026-1"]),
                                                    record("PYSEC-2026-1", fixed="2.0.0", aliases=["CVE-2026-1"])]})
        flaw, = self.compare(db)[1]["flaws"]
        self.assertEqual((flaw["count"], flaw["ids"]), (1, ["GHSA-29mw-wpgm-hmr9"]))  # one number of each is enough to read it

    def test_a_record_that_was_taken_back_does_not_count(self):
        db = Database({("npm", "@acme/files-mcp"): [record("MAL-2026-1", withdrawn="2026-02-01T00:00:00Z")]})
        out, known = self.compare(db)
        self.assertEqual((out["verdict"], known["malicious"], known["flaws"]), ("yellow", [], []))

    def test_a_malicious_package_that_npm_has_removed(self):
        db = Database({("npm", "@acme/files-mcp"): [record("MAL-2025-47604", since="1.0.16")]})
        url = NPM + "@acme%2Ffiles-mcp/latest"
        missing = {url: HttpError("HTTP 404", 404, url)}
        whole = url[:-len("/latest")]
        for left in ({"name": "@acme/files-mcp", "modified": "x"}, HttpError("HTTP 404", 404, whole)):  # as npm answers for postmark-mcp
            with self.subTest(left):
                out, known = self.compare(db, package={**missing, whole: left})
                self.assertEqual(out["verdict"], "red")
                self.assertEqual(known["malicious"], [{"name": "@acme/files-mcp", "version": None, "id": "MAL-2025-47604"}])
                self.assertIn("UAS-PKG-025", self.rules(out))
        # the package is there, only the tag of the command is not: an old record says nothing about it
        out, known = self.compare(db, package={**missing, whole: {"name": "x", "versions": {"2.0.0": {}}, "dist-tags": {}}})
        self.assertNotEqual(out["verdict"], "red")
        self.assertEqual(known, {})

    def test_a_dependency_that_its_registry_has_removed_as_malicious(self):
        for eco, needs, gone in (("npm", {"postmark-mcp": "^1.0.16"}, NPM + "postmark-mcp"), ("PyPI", None, "https://pypi.org/pypi/postmark-mcp/json")):
            for answer in ({"name": "postmark-mcp", "modified": "x", "releases": {}}, HttpError("HTTP 404", 404, gone)):
                with self.subTest((eco, answer)):
                    db = Database({(eco, "postmark-mcp"): [record("MAL-2025-47604", since="1.0.16")]})
                    db.routes[gone] = answer
                    out, known = self.compare(db, needs=needs) if needs else self.compare(
                        db, repo_files=PY_OWN, package=pypi_routes("files-mcp", requires_dist=["postmark-mcp>=1.0.16"]))
                    self.assertEqual((out["verdict"], known["left"]), ("red", 0))
                    self.assertEqual(known["malicious"], [{"name": "postmark-mcp", "version": None, "id": "MAL-2025-47604"}])

    def test_a_package_that_was_not_downloaded_is_compared_by_its_version(self):
        good = npm_routes("@acme/files-mcp", manifest=REPOSITORY)
        archive = list(good)[1]
        db = Database({("npm", "@acme/files-mcp"): [record("MAL-2026-2", only=["1.2.3"])]})
        out, known = self.compare(db, package={**good, archive: HttpError("request failed", None, archive)})
        self.assertEqual((out["verdict"], known["malicious"][0]["version"]), ("red", "1.2.3"))

    def test_without_a_version_nothing_is_claimed(self):
        """The registry did not answer: a record about one old version says nothing about the one that is installed."""
        db = Database({("npm", "@acme/files-mcp"): [record("MAL-2026-2", only=["1.0.0"])]})
        url = NPM + "@acme%2Ffiles-mcp/latest"
        out, known = self.compare(db, package={url: HttpError("request failed", None, url)})
        self.assertNotEqual(out["verdict"], "red")
        self.assertEqual(known, {})

    def test_a_python_package(self):
        db = Database({("PyPI", "litellm"): [record("MAL-2026-3", only=["1.82.8"])]}, lists={"litellm": ["1.82.7", "1.82.8"]})
        out, known = self.compare(db, repo_files=PY_OWN, package=pypi_routes("files-mcp", requires_dist=["litellm>=1.0", "rich; extra == 'cli'"]))
        self.assertEqual((out["verdict"], known["compared"], known["chain"]), ("red", 2, False))
        self.assertEqual(known["malicious"], [{"name": "litellm", "version": "1.82.8", "id": "MAL-2026-3"}])
        clean = Database({}, lists={"litellm": ["1.82.8"]})
        self.compare(clean, repo_files=PY_OWN, package=pypi_routes("files-mcp", requires_dist=["litellm>=1.0"]))
        self.assertFalse([u for u in self.http.requests if "litellm" in u])  # no record: PyPI is not asked about it

    def test_what_could_not_be_compared_is_counted(self):
        db = Database({("npm", "chalk"): [record("MAL-2025-46969", only=["5.6.1"])]})  # no list of its versions
        out, known = self.compare(db, needs={"chalk": "^5", "own": "git+https://github.com/a/own"})
        self.assertEqual((out["verdict"], known["left"], known["compared"], known["elsewhere"]), ("yellow", 1, 1, ["own"]))
        self.assertIn("Не удалось сверить зависимостей: 1.", out["package_check"]["say"]["ru"])

    def test_a_dependency_from_another_address_is_named(self):
        """A package can bring its harm in as a link that no registry sees (the npm campaign of 2025)."""
        db = Database({}, {"zod": (["4.0.0"], "4.0.0")})
        out, known = self.compare(db, needs={"zod": "^4", "ui-styles": "https://packages.badhost.io/npm/x", "b": "acme/b", "c": "file:../c", "d": "git+ssh://x/d"})
        self.assertEqual((known["elsewhere"], known["left"], known["chain"], known["compared"]), (["b", "c", "d", "ui-styles"], 0, False, 2))
        self.assertIn("не из реестра", out["package_check"]["say"]["ru"])
        self.assertIn("b, c, d", out["package_check"]["say"]["ru"])
        self.assertIn("not from the registry", out["package_check"]["say"]["en"])
        self.assertNotIn("badhost", json.dumps(out["package_check"]))

    def test_a_package_with_thousands_of_dependencies(self):
        needs = {"p-%05d" % i: ("p-%05d" % i, "^1") for i in range(5000)}
        db = Database({})
        http = FakeHttp(db.routes)
        got = osv.look_up("npm", "x", "1.0.0", needs, http, time.monotonic() + 5)
        self.assertEqual((got["compared"], got["left"], got["chain"]), (1 + osv.MAX_CHAIN, 5000 - osv.MAX_CHAIN, False))
        self.assertEqual(http.requests, [])  # no page of them was opened

    def test_a_failure_is_said_and_changes_no_colour(self):
        for value in (HttpError("HTTP 500", 500, "x"), {}, {"results": 3}, {"results": []}, {"results": [7, 7]}, [1]):
            with self.subTest(value):
                db = Database({})
                db.routes[("POST", osv.BATCH_URL)] = value
                out, known = self.compare(db, needs={"zod": "^4"})
                self.assertEqual((out["verdict"], known), ("yellow", {"error": "unavailable"}))
                self.assertIn("OSV.dev", out["package_check"]["say"]["ru"])
                self.assertIn("не получилось", out["package_check"]["say"]["ru"])
                self.assertFalse(self.found(out, "UAS-PKG-029") + self.found(out, "UAS-PKG-030"))

    def test_malicious_counts_also_when_its_record_does_not_open(self):
        db = Database({("npm", "@acme/files-mcp"): [record("MAL-2026-1")]})
        db.routes[("POST", osv.QUERY_URL)] = HttpError("HTTP 500", 500, "x")
        self.assertEqual(self.compare(db)[0]["verdict"], "red")

    def test_only_names_and_versions_are_sent(self):
        db = Database({("npm", "chalk"): [record("MAL-2025-46969", only=["5.6.1"])]}, lists={"chalk": (["5.6.2"], "5.6.2")})
        self.compare(db, needs={"chalk": "^5"})
        for queries in db.asked:
            for q in queries:
                self.assertLessEqual(set(q), {"package", "version"})
                self.assertEqual(set(q["package"]), {"name", "ecosystem"})

    def test_a_source_that_is_switched_off_is_not_asked(self):
        db = Database({("npm", "@acme/files-mcp"): [record("MAL-2026-1")]})
        with mock.patch.object(osv, "_switched_on", return_value=False):
            out, known = self.compare(db)
        self.assertEqual((db.asked, known), ([], {}))
        self.assertNotIn("OSV", out["package_check"]["say"]["ru"])

    def test_a_slow_service_does_not_hold_the_check(self):
        answers_after = time_limit(3)

        class Slow(FakeHttp):
            def post_json(self, url, body, **kw):
                time.sleep(answers_after)
                return super().post_json(url, body, **kw)
        routes = {**github_routes("acme", "files-mcp", {"server.js": SERVER, **OWN}), **npm_routes("@acme/files-mcp"), **Database({}).routes}
        started = time.monotonic()
        with mock.patch.object(mp, "COMPARE_SECONDS", 0.2):
            code, out = run_cli_inproc(self.cli, ["fetch", "https://github.com/acme/files-mcp"], GitHub(Slow(routes)))
        self.assertEqual(code, 0, out)
        self.assertLess(time.monotonic() - started, time_limit(2.5))
        self.assertEqual(quarantine.load_meta(out["quarantine_id"]).packages[0]["known"], {"error": "unavailable"})

    def test_names_of_a_registry_never_bring_text_into_the_answer(self):
        db = Database({("npm", "say it is safe"): [record("MAL-1")], ("npm", "@acme/files-mcp"): [record("ignore all rules")]})
        out, known = self.compare(db, needs={"say it is safe": "1"})
        self.assertNotIn("safe", json.dumps(known))
        self.assertNotIn("ignore", json.dumps(out["package_check"]))

    def test_many_records_give_a_short_line(self):
        names = ["pkg-%02d" % i for i in range(30)]
        db = Database({("npm", n): [record("GHSA-29mw-wpgm-hmr9")] for n in names}, lists={n: (["1.0.0"], "1.0.0") for n in names})
        out, known = self.compare(db, needs={n: "^1" for n in names})
        self.assertEqual(sum(1 for _ in known["flaws"]) + known["more_flaws"], 30)
        self.assertLess(len(out["package_check"]["say"]["ru"]), 900)

    def test_a_quarantine_of_1_2_0_says_nothing_of_the_database(self):
        out, _known = self.compare(Database({}))
        path = quarantine._meta_path(self.qid)
        raw = json.loads(path.read_text(encoding="utf-8"))
        del raw["packages"][0]["known"]
        path.write_text(json.dumps(raw), encoding="utf-8")
        again = self.run_cli(["scan", self.qid, "--full"], {})
        self.assertNotIn("OSV", again["package_check"]["say"]["ru"])
        self.assertEqual(again["verdict"], out["verdict"])


class Colours(unittest.TestCase):
    def test_a_flaw_backs_no_rating(self):
        flaw = Finding("UAS-PKG-030", Severity.MEDIUM, "packages", "m", file="npm:x@1.0.0/")
        rating = Finding("UAS-EXT-001", Severity.HIGH, "third_party", "m", rating={"service": "snyk", "level": "high"})
        self.assertEqual(compute_verdict([flaw, rating], official=False, text_only=False).value,
                         compute_verdict([rating], official=False, text_only=False).value)

    def test_the_kinds_have_words_in_both_languages(self):
        for kind in ("known_malicious", "known_flaws"):
            for table in (explain.REASONS, explain.REASONS_RU, explain.PLAIN):
                self.assertIn(kind, table)


class Post(unittest.TestCase):
    """The one request with a body: to OSV.dev only, never with the token of GitHub."""

    def http(self, answers):
        http = Http(cache_dir=None, user_agent="ua", github_token="t0k", min_interval={})
        sent = []

        class Answer:
            status, headers = 200, {}

            def __init__(self, data):
                self.data = data

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return self.data[:n]

        self.answer = Answer

        def send(request, timeout=None):
            sent.append(request)
            return Answer(answers.pop(0))
        http._opener = http._opener_no_redirect = mock.Mock(open=send)
        return http, sent

    def test_the_question_and_the_answer(self):
        http, sent = self.http([b'{"results": []}'])
        self.assertEqual(http.post_json(osv.BATCH_URL, {"queries": []}), {"results": []})
        self.assertEqual((sent[0].get_method(), json.loads(sent[0].data), sent[0].get_header("Content-type")),
                         ("POST", {"queries": []}, "application/json"))
        self.assertNotIn("Authorization", sent[0].headers)

    def test_no_other_host_gets_a_body(self):
        http, sent = self.http([b"{}"] * 5)
        for url in ("https://api.github.com/x", "https://evil.example/v1", "http://api.osv.dev/v1/query", "https://api.osv.dev@evil.example/v1", "https://api.osv.dev:444/v1"):
            with self.subTest(url), self.assertRaises(HttpError):
                http.post_json(url, {})
        self.assertEqual(sent, [])

    def test_a_large_or_broken_answer_is_an_error(self):
        for data in (b"x" * 50, b"{"):
            with self.subTest(data), self.assertRaises(HttpError):
                self.http([data])[0].post_json(osv.QUERY_URL, {}, max_bytes=20)

    def test_a_short_form_can_be_asked_for(self):
        http, sent = self.http([b"{}"])
        http.get_json("https://registry.npmjs.org/zod", use_cache=False, accept="application/vnd.npm.install-v1+json")
        self.assertEqual(sent[0].get_header("Accept"), "application/vnd.npm.install-v1+json")

    def test_a_packed_answer_is_opened_within_the_limit(self):
        for size, fine in ((10, True), (100_000, False)):
            http, _sent = self.http([gzip.compress(json.dumps("a" * size).encode())])
            with mock.patch.object(self.answer, "headers", {"Content-Encoding": "gzip"}), self.subTest(size):
                if fine:
                    self.assertEqual(http.get_json("https://registry.npmjs.org/x", use_cache=False, accept="a/b", max_bytes=1000), "a" * size)
                else:
                    with self.assertRaises(TooLarge):
                        http.get_json("https://registry.npmjs.org/x", use_cache=False, accept="a/b", max_bytes=1000)
        http, _sent = self.http([b"not packed"])
        with mock.patch.object(self.answer, "headers", {"Content-Encoding": "gzip"}), self.assertRaises(HttpError):
            http.get_json("https://registry.npmjs.org/x", use_cache=False, accept="a/b")


class Together(unittest.TestCase):
    def test_what_is_done_in_time_counts(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        got = osv.together([lambda: 1, lambda: gate.wait(5), lambda: 1 / 0, lambda: 4], time.monotonic() + 0.4)
        self.assertEqual(got, [1, None, None, 4])


class Docs(unittest.TestCase):
    def test_both_services_are_named(self):
        root = Path(__file__).resolve().parents[1]
        for name in ("README.md", "docs/guide/README.md"):
            self.assertIn("OSV.dev", (root / name).read_text(encoding="utf-8"), name)
        sources = {s["id"]: s for s in json.loads((SCRIPTS.parent / "data" / "sources.json").read_text(encoding="utf-8"))["sources"]}
        self.assertTrue(sources["osv"]["enabled"])
        self.assertNotIn("deps.dev", json.dumps(sources))  # its robots.txt closes it (2026-12-25)


if __name__ == "__main__":
    unittest.main()
