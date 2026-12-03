"""Issue #14 (owner decision): a skill installs under the name in its SKILL.md front matter.  When that name differs from
the skill's folder and is the popular name of another owner (data/popular_names.json), the skill takes the place of
that popular skill on install: the medium UAS-TYPO-006.  An honest copy whose folder and name are the same popular
name stays quiet (R22 unchanged), and so does the owner of the popular name."""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tests.helpers import SCRIPTS, FakeHttp, github_routes, load_cli, make_tree, run_cli_inproc

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.meta import fetched_name_findings, quick_check  # noqa: E402
from uaslib.models import Severity  # noqa: E402
from uaslib.official import load_official  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402

NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)


def skill(name):
    return "---\nname: %s\ndescription: Does a thing.\n---\n\n# Title\n\nPlain instructions.\n" % name


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.n = 0

    def names(self, name, *, owner="someone", repo="toolbox", subpath="skills/my-helper"):
        self.n += 1
        root = make_tree(self.tmp / str(self.n), {"SKILL.md": skill(name)})
        return fetched_name_findings(root, owner=owner, repo=repo, subpath=subpath, official_list=load_official())

    def swapped(self, findings):
        return [f for f in findings if f.rule == "UAS-TYPO-006"]


class SwappedNameTest(Base):
    def test_a_popular_name_under_another_folder_is_medium(self):
        for name, subpath, repo in (("frontend-design", "skills/my-helper", "toolbox"),
                                    ("skill-creator", "tools/creator", "toolbox"),
                                    ("writing-plans", "", "my-plans"),  # a skill at the root: the folder is the repository
                                    ("Frontend-Design", "skills/x", "toolbox")):
            with self.subTest(name=name):
                got = self.swapped(self.names(name, repo=repo, subpath=subpath))
                self.assertEqual(len(got), 1)
                f = got[0]
                self.assertEqual((f.severity, f.category), (Severity.MEDIUM, "typosquat"))
                pop = name.lower()
                self.assertIn("'%s'" % pop, f.message)
                self.assertIn("installs under", f.message)
                self.assertIn(name, f.evidence)

    def test_an_honest_copy_and_the_owner_are_quiet(self):
        # the folder and the name are the same popular name: R22, no finding
        self.assertEqual(self.swapped(self.names("frontend-design", subpath="skills/frontend-design")), [])
        self.assertEqual(self.swapped(self.names("frontend-design", repo="frontend-design", subpath="")), [])
        self.assertEqual(self.swapped(self.names("FRONTEND-DESIGN", subpath="skills/frontend-design")), [])
        # the owner of the popular name may keep it under any folder
        self.assertEqual(self.swapped(self.names("frontend-design", owner="anthropics", subpath="skills/fd")), [])
        self.assertEqual(self.swapped(self.names("frontend-design", owner="Anthropics", subpath="skills/fd")), [])

    def test_other_names_are_quiet(self):
        for name in ("my-helper", "helper-two", "claude", "polymarket", "", "frontend-design-pro"):
            with self.subTest(name=name):
                self.assertEqual(self.swapped(self.names(name)), [])
        n = self.tmp / "no-front-matter"
        make_tree(n, {"SKILL.md": "# Title\n"})
        self.assertEqual(self.swapped(fetched_name_findings(n, owner="x", repo="r", subpath="s/y",
                                                            official_list=load_official())), [])

    def test_a_near_copy_name_keeps_its_own_finding(self):
        # a typo of a popular name in the front matter is the near copy as before, not a swapped name
        rules = {f.rule for f in self.names("frontend-desing")}
        self.assertIn("UAS-TYPO-001", rules)
        self.assertNotIn("UAS-TYPO-006", rules)

    def test_it_is_a_lookalike_name_in_the_explanation(self):
        f = self.swapped(self.names("frontend-design"))[0]
        self.assertEqual(explain.category_of(f), "lookalike_name")


class SwappedNameEndToEnd(Base):
    def setUp(self):
        super().setUp()
        old = os.environ.get("UAS_HOME")
        os.environ["UAS_HOME"] = str(self.tmp / "home")
        self.addCleanup(lambda: os.environ.pop("UAS_HOME", None) if old is None else os.environ.update(UAS_HOME=old))

    def test_quick_check_and_scan_are_yellow(self):
        files = {"skills/my-helper/SKILL.md": skill("frontend-design")}
        routes = github_routes("someone", "toolbox", files)
        res = quick_check(parse_target("https://github.com/someone/toolbox/tree/main/skills/my-helper"),
                          GitHub(FakeHttp(routes)), official_list=load_official(), popular=None,
                          official_marketplace_index={}, now=NOW)
        self.assertIn("UAS-TYPO-006", {f.rule for f in res["findings"]})
        self.assertEqual(res["mark"], "yellow")
        cli = load_cli()
        code, out = run_cli_inproc(cli, ["fetch", "https://github.com/someone/toolbox/tree/main/skills/my-helper"],
                                   GitHub(FakeHttp(routes)))
        self.assertEqual(code, 0, out)
        code, scan = run_cli_inproc(cli, ["scan", out["quarantine_id"]], None)
        self.assertEqual(scan["verdict"], "yellow")
        self.assertIn("UAS-TYPO-006", {f["rule"] for f in scan["findings"]})

    def test_an_honest_copy_stays_green(self):
        files = {"skills/frontend-design/SKILL.md": skill("frontend-design")}
        routes = github_routes("someone", "toolbox", files)
        cli = load_cli()
        code, out = run_cli_inproc(cli, ["fetch", "https://github.com/someone/toolbox/tree/main/skills/frontend-design"],
                                   GitHub(FakeHttp(routes)))
        self.assertEqual(code, 0, out)
        code, scan = run_cli_inproc(cli, ["scan", out["quarantine_id"]], None)
        self.assertNotIn("UAS-TYPO-006", {f["rule"] for f in scan["findings"]})
        self.assertEqual(scan["verdict"], "green")


if __name__ == "__main__":
    unittest.main()
