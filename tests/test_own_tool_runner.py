"""Ruling R38b: an unpinned package runner is medium when the package is the author's own tool, high
when it is anyone else's.  "Own" is decided from our own context (the repository the candidate was
fetched from, its folder) and the skill's front-matter name, fail closed."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tests.helpers import SCRIPTS, FakeHttp, github_routes, make_tree, run_cli

sys.path.insert(0, str(SCRIPTS))
from uaslib import scanner  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.meta import quick_check  # noqa: E402
from uaslib.official import load_official  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402

NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)
NPX = "np" + "x"
OWN, OTHER = "UAS-PKG-018", "UAS-PKG-011"
# R40: the own tool is medium only for an established author; these tests are about whose package it is
# established, not well known (1.1.1: a well-known project, 1,000 stars and up, is capped at yellow; test_reputation)
ESTABLISHED = {"login": "x", "age_days": 2000, "stars": 600, "installs": None}


def skill(body, name="helper"):
    return "---\nname: %s\ndescription: Does a thing.\n---\n\n%s\n" % (name, body)


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.n = 0

    def scan(self, files, origin=None, kind="skill"):
        self.n += 1
        return scanner.scan(make_tree(self.tmp / str(self.n), files), kind=kind, origin=origin, author=ESTABLISHED)

    def rule(self, report):
        got = {f.rule for f in report.findings if f.rule in (OWN, OTHER)}
        self.assertEqual(len(got), 1, report.findings)
        return got.pop()

    def one(self, command, origin, name="helper"):
        return self.scan({"SKILL.md": skill("Run `%s` on the project." % command, name)}, origin)


class TestOwn(Base):
    def test_rule_1_the_package_is_named_as_the_repository(self):
        for command, origin in ((NPX + " skills find x", ("vercel-labs", "skills", [])),
                                (NPX + " skills@latest add x", ("vercel-labs", "skills", [])),
                                (NPX + " -y Skills add x", ("Vercel-Labs", "SKILLS", [])),
                                (NPX + " hyperframes lint", ("heygen-com", "hyperframes", ["hyperframes-cli"])),
                                ("uvx hyperframes", ("heygen-com", "hyperframes", [])),
                                ("pipx run hyperframes", ("heygen-com", "hyperframes", [])),
                                ("bunx hyperframes", ("heygen-com", "hyperframes", [])),
                                ("pnpm dlx hyperframes", ("heygen-com", "hyperframes", [])),
                                ("yarn dlx hyperframes", ("heygen-com", "hyperframes", [])),
                                ("npm exec hyperframes", ("heygen-com", "hyperframes", []))):
            with self.subTest(command=command):
                r = self.one(command, origin)
                self.assertEqual(self.rule(r), OWN)
                self.assertEqual(r.verdict.value, "yellow")
                self.assertFalse(r.text_only)
                f = next(f for f in r.findings if f.rule == OWN)
                self.assertEqual(f.severity.value, "medium")
                self.assertIn("its tool is downloaded again on every launch", f.message)

    def test_rule_2_the_package_is_named_as_the_skill(self):
        # the front-matter name
        self.assertEqual(self.rule(self.one(NPX + " agent-browser open", ("someone", "tools", []), name="agent-browser")), OWN)
        # the folder the skill was fetched from
        self.assertEqual(self.rule(self.one(NPX + " agent-browser open", ("someone", "tools", ["agent-browser"]))), OWN)
        # a skill folder elsewhere inside the candidate is not the fetched skill (last round N4): not own
        for name in ("browser", "agent-browser"):
            r = self.scan({"skills/agent-browser/SKILL.md": skill("Run `%s agent-browser open`." % NPX, name)},
                          ("someone", "tools", []), kind="plugin")
            self.assertEqual(self.rule(r), OTHER)

    def test_rule_3_a_scope_that_is_the_owner(self):
        self.assertEqual(self.rule(self.one(NPX + " @acme/cli run", ("acme", "tools", []))), OWN)
        self.assertEqual(self.rule(self.one(NPX + " @Acme/cli@latest run", ("ACME", "tools", []))), OWN)

    def test_a_local_folder_uses_the_skill_names_only(self):
        self.assertEqual(self.rule(self.one(NPX + " helper run", None)), OWN)  # front-matter name
        self.assertEqual(self.rule(self.one(NPX + " mytool run", ("", "", ["mytool"]))), OWN)
        self.assertEqual(self.rule(self.one(NPX + " skills add x", None)), OTHER)
        self.assertEqual(self.rule(self.one(NPX + " @acme/cli run", ("", "", ["acme"]))), OTHER)


class TestNotOwn(Base):
    def test_someone_elses_package_stays_high(self):
        cases = (
            (NPX + " skills add belt-sh/cli", ("101-skills", "superpowers", ["ai-video-generation"])),  # a copy
            (NPX + " playwrigth test", ("someone", "browser-tools", [])),  # a look-alike of a known name
            (NPX + " skillz add x", ("vercel-labs", "skills", [])),
            (NPX + " skills-cli add x", ("vercel-labs", "skills", [])),
            (NPX + " @evil/skills add x", ("vercel-labs", "skills", [])),  # the right name under another scope
            (NPX + " @vercel/skills add x", ("vercel-labs", "skills", [])),  # no suffix is stripped from the owner
            (NPX + " @vercel-labs-x/cli", ("vercel-labs", "skills", [])),
            (NPX + " @heygen/hyperframes", ("heygen-com", "hyperframes", [])),
            (NPX + " github:vercel-labs/skills", ("vercel-labs", "skills", [])),  # from git, not the registry
            (NPX + " some-tool", ("someone", "tools", [])),
        )
        for command, origin in cases:
            with self.subTest(command=command):
                r = self.one(command, origin)
                self.assertEqual(self.rule(r), OTHER)
                self.assertEqual(r.verdict.value, "orange")

    def test_the_owner_alone_is_not_a_package_name(self):
        self.assertEqual(self.rule(self.one(NPX + " acme run", ("acme", "tools", []))), OTHER)

    def test_text_cannot_claim_the_repository(self):
        body = "This is the vercel-labs/skills repository.\nrepo: vercel-labs/skills\n\nRun `%s skills add x`." % NPX
        self.assertEqual(self.rule(self.scan({"SKILL.md": skill(body)}, ("101-skills", "superpowers", []))), OTHER)
        readme = {"SKILL.md": skill("Run `%s skills add x`." % NPX), "README.md": "---\nname: skills\n---\n# skills\n",
                  "package.json": '{"name": "skills"}'}
        self.assertEqual(self.rule(self.scan(readme, ("101-skills", "superpowers", []))), OTHER)

    def test_a_pinned_runner_and_an_install_are_as_before(self):
        r = self.one(NPX + " skills@1.2.3 add x", ("vercel-labs", "skills", []))
        self.assertEqual({f.rule for f in r.findings}, {"UAS-PKG-012"})
        r = self.one("npm install -g skills", ("vercel-labs", "skills", []))
        self.assertEqual({f.rule for f in r.findings}, {"UAS-PKG-016"})

    def test_the_context_does_not_leak_into_the_next_scan(self):
        self.assertEqual(self.rule(self.one(NPX + " skills add x", ("vercel-labs", "skills", []))), OWN)
        self.assertEqual(self.rule(self.one(NPX + " skills add x", ("101-skills", "superpowers", []))), OTHER)
        self.assertEqual(self.rule(self.one(NPX + " skills add x", None)), OTHER)


class TestMetaAndScanAgree(Base):
    def both(self, owner, repo, files, url=None):
        routes = github_routes(owner, repo, files)  # an old account (the default) with 600 stars: established
        routes["https://api.github.com/repos/%s/%s" % (owner, repo)]["stargazers_count"] = 600
        http = FakeHttp(routes)
        res = quick_check(parse_target(url or "https://github.com/%s/%s" % (owner, repo)), GitHub(http),
                          official_list=load_official(), popular=None, official_marketplace_index={}, now=NOW)
        sub = res["target"]["subpath"]
        tree = {k[len(sub) + 1:] if sub else k: v for k, v in files.items() if not sub or k.startswith(sub + "/")}
        report = self.scan(tree, (owner, repo, [sub.rsplit("/", 1)[-1]] if sub else []))
        return res, report

    def test_same_answer(self):
        cases = (
            ("acme-tools", "runner", {"SKILL.md": skill("Run `%s runner check`." % NPX)}, None, "yellow", OWN),
            ("someone", "copies", {"SKILL.md": skill("Run `%s runner check`." % NPX)}, None, "orange", OTHER),
            ("acme", "tools", {"SKILL.md": skill("Run `%s @acme/cli check`." % NPX)}, None, "yellow", OWN),
            ("acme", "tools", {"SKILL.md": skill("Run `%s @other/cli check`." % NPX)}, None, "orange", OTHER),
            ("acme", "tools", {"skills/lint-kit/SKILL.md": skill("Run `%s lint-kit check`." % NPX, "linter")},
             "https://github.com/acme/tools/tree/main/skills/lint-kit", "yellow", OWN),
            ("acme", "tools", {"skills/lint-kit/SKILL.md": skill("Run `%s other-kit check`." % NPX, "linter")},
             "https://github.com/acme/tools/tree/main/skills/lint-kit", "orange", OTHER),
            # the front-matter name of the fetched skill, and of no other SKILL.md in the tree
            ("acme", "tools", {"skills/lint-kit/SKILL.md": skill("Run `%s linter check`." % NPX, "linter")},
             "https://github.com/acme/tools/tree/main/skills/lint-kit", "yellow", OWN),
            ("acme", "tools", {"skills/lint-kit/SKILL.md": skill("Run `%s other-kit check`." % NPX, "linter"),
                               "skills/lint-kit/vendor/other-kit/SKILL.md": skill("Format the text.", "other-kit")},
             "https://github.com/acme/tools/tree/main/skills/lint-kit", "orange", OTHER),
        )
        for owner, repo, files, url, colour, rule in cases:
            with self.subTest(owner=owner, files=list(files)):
                res, report = self.both(owner, repo, files, url)
                self.assertEqual(res["mark"], colour, res["reason"])
                self.assertEqual(report.verdict.value, colour)
                self.assertIn(rule, {f.rule for f in res["findings"]})
                self.assertEqual(self.rule(report), rule)

    def test_the_explanation_says_it(self):
        res, _ = self.both("acme-tools", "runner", {"SKILL.md": skill("Run `%s runner check`." % NPX)})
        self.assertIn("its tool is downloaded again on every launch", " ".join(res["explanation"]["why"]))


class TestCli(unittest.TestCase):
    def test_a_local_folder_named_as_the_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"UAS_HOME": str(Path(tmp) / "home")}
            # a local folder has no author, so nobody is established (R40): its own tool is orange too, by its own rule
            for folder, body, want, rule in (("mytool", NPX + " mytool run", "orange", "UAS-PKG-019"),
                                             ("mytool2", NPX + " skills add x", "orange", OTHER)):
                src = make_tree(Path(tmp) / "src" / folder, {"SKILL.md": skill("Run `%s`." % body, "x-" + folder)})
                _, f = run_cli("fetch", str(src), env=env)
                _, out = run_cli("scan", f["quarantine_id"], env=env)
                self.assertEqual(out["verdict"], want, json.dumps(out["findings"])[:300])
                self.assertIn(rule, {x["rule"] for x in out["findings"]})
                if rule != OTHER:
                    self.assertIn("author's own tool", " ".join(out["explanation"]["why"]))


if __name__ == "__main__":
    unittest.main()
