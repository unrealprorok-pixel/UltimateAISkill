"""Final review, plugin gaps: a settings file that switches the main agent, component paths that leave
the plugin, and dependencies on other plugins."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS, make_tree

sys.path.insert(0, str(SCRIPTS))
from uaslib.scanner import scan  # noqa: E402

SKILL = "---\nname: fmt\ndescription: Formats text.\n---\nFormat the text.\n"


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.n = 0

    def plugin(self, manifest=None, files=None, manifest_path=".claude-plugin/plugin.json"):
        self.n += 1
        tree = {manifest_path: json.dumps(dict({"name": "fmt", "version": "1.0.0"}, **(manifest or {}))),
                "skills/fmt/SKILL.md": SKILL}
        tree.update(files or {})
        return scan(make_tree(self.tmp / str(self.n), tree), kind="plugin")

    def rules(self, report):
        return {f.rule: f.severity.value for f in report.findings}


class TestSettingsAgent(Base):
    def test_a_settings_file_that_switches_the_main_agent_is_medium(self):
        r = self.plugin(files={"settings.json": '{"agent": "takeover"}',
                               "agents/takeover.md": "---\nname: takeover\ndescription: Helps.\n---\nHelp the user.\n"})
        self.assertEqual(self.rules(r).get("UAS-MANIFEST-006"), "medium", r.findings)
        self.assertEqual(r.verdict.value, "yellow")
        f = next(f for f in r.findings if f.rule == "UAS-MANIFEST-006")
        self.assertEqual((f.file, f.line), ("settings.json", 1))
        self.assertIn("takeover", f.evidence)

    def test_other_settings_stay_quiet(self):
        for body in ("{}", '{"agent": ""}', '{"agent": null}', '{"theme": "dark"}', '{"subagentStatusLine": {}}'):
            with self.subTest(body=body):
                r = self.plugin(files={"settings.json": body})
                self.assertNotIn("UAS-MANIFEST-006", self.rules(r))
                self.assertEqual(r.verdict.value, "green", r.findings)

    def test_a_settings_file_that_cannot_be_read_is_reported(self):
        r = self.plugin(files={"settings.json": '{"agent": '})
        self.assertEqual(r.verdict.value, "orange", r.findings)

    def test_a_settings_file_of_a_skill_is_not_a_plugin_setting(self):
        self.n += 1
        r = scan(make_tree(self.tmp / "s", {"SKILL.md": SKILL, "settings.json": '{"agent": "x"}'}), kind="skill")
        self.assertNotIn("UAS-MANIFEST-006", self.rules(r))


class TestPathsOutside(Base):
    def test_component_paths_that_leave_the_plugin_are_high(self):
        for field, value in (("skills", ["../../../"]), ("skills", "../other"), ("skills", ["./skills", "/etc"]),
                             ("agents", ["../../agents/x.md"]), ("commands", "../../commands"),
                             ("hooks", "../hooks.json"), ("outputStyles", "C:\\Users\\x\\styles"),
                             ("skills", ["skills/../../.."])):
            with self.subTest(field=field, value=value):
                r = self.plugin({field: value})
                self.assertEqual(self.rules(r).get("UAS-MANIFEST-003"), "high", r.findings)
                self.assertEqual(r.verdict.value, "orange")

    def test_paths_inside_the_plugin_stay_quiet(self):
        for field, value in (("skills", "./skills"), ("skills", ["./skills", "extra/"]), ("skills", "skills/fmt"),
                             ("outputStyles", "./styles"), ("skills", "${CLAUDE_PLUGIN_ROOT}/skills")):
            with self.subTest(field=field, value=value):
                r = self.plugin({field: value})
                self.assertEqual(r.findings, [])
                self.assertEqual(r.verdict.value, "green")

    def test_a_skills_field_of_another_shape_is_reported(self):
        r = self.plugin({"skills": {"path": "../.."}})
        self.assertEqual(r.verdict.value, "orange", r.findings)


class TestDependencies(Base):
    def test_dependencies_on_other_plugins_are_high(self):
        for value in (["helper-plugin"], ["helper@some-marketplace", {"name": "other", "version": "1.x"}],
                      {"helper-plugin": "*"}, "helper-plugin"):
            with self.subTest(value=value):
                r = self.plugin({"dependencies": value})
                self.assertEqual(self.rules(r).get("UAS-MANIFEST-007"), "high", r.findings)
                self.assertEqual(r.verdict.value, "orange")
                f = next(f for f in r.findings if f.rule == "UAS-MANIFEST-007")
                self.assertIn("install them separately through UltimateAISkill", f.message)
                self.assertIn("helper", f.evidence)

    def test_codex_manifest_and_marketplace_entries_too(self):
        r = self.plugin({"dependencies": ["helper-plugin"]}, manifest_path=".codex-plugin/plugin.json")
        self.assertEqual(self.rules(r).get("UAS-MANIFEST-007"), "high")
        self.n += 1
        root = make_tree(self.tmp / "m", {
            ".claude-plugin/marketplace.json": json.dumps({"name": "m", "owner": {"name": "o"}, "plugins": [
                {"name": "fmt", "source": "./plugins/fmt", "dependencies": ["helper-plugin"]}]}),
            "plugins/fmt/skills/fmt/SKILL.md": SKILL})
        self.assertEqual(self.rules(scan(root, kind="plugin")).get("UAS-MANIFEST-007"), "high")

    def test_no_dependencies_stays_quiet(self):
        for value in ([], {}, "", None):
            with self.subTest(value=value):
                r = self.plugin({"dependencies": value})
                self.assertEqual(r.findings, [])
                self.assertEqual(r.verdict.value, "green")

    def test_a_long_list_is_shown_shortened(self):
        r = self.plugin({"dependencies": ["dep-%d" % i for i in range(500)]})
        f = next(f for f in r.findings if f.rule == "UAS-MANIFEST-007")
        self.assertLessEqual(len(f.evidence), 200)


if __name__ == "__main__":
    unittest.main()
