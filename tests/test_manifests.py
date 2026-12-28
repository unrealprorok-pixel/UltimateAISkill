import json
import sys
import unittest

from tests.helpers import ROOT, SCRIPTS, SKILL_MD

sys.path.insert(0, str(SCRIPTS))
from uaslib.frontmatter import parse  # noqa: E402


class ManifestsTest(unittest.TestCase):
    def test_own_skill_frontmatter_is_valid(self):
        meta, _ = parse(SKILL_MD.read_text("utf-8"))
        self.assertRegex(meta["name"], r"^[a-z0-9-]{1,64}$")
        self.assertEqual(meta["name"], SKILL_MD.parent.name)
        self.assertLessEqual(len(meta["description"]), 1024)

    def test_marketplaces_point_to_plugin_folder(self):
        claude = json.loads(ROOT.joinpath(".claude-plugin/marketplace.json").read_text("utf-8"))
        self.assertEqual(claude["name"], "ultimateaiskill")
        self.assertEqual(claude["plugins"][0]["source"], "./plugins/ultimate-ai-skill")
        codex = json.loads(ROOT.joinpath(".agents/plugins/marketplace.json").read_text("utf-8"))
        e = codex["plugins"][0]
        for k in ("source", "policy", "category"):
            self.assertIn(k, e)
        self.assertIn("installation", e["policy"])
        self.assertIn("authentication", e["policy"])
        self.assertEqual(e["policy"]["installation"], "AVAILABLE")
        self.assertIn(e["policy"]["authentication"], {"ON_INSTALL", "ON_USE"})

    def test_plugin_json(self):
        p = json.loads(ROOT.joinpath("plugins/ultimate-ai-skill/.claude-plugin/plugin.json").read_text("utf-8"))
        self.assertEqual(p["author"], {"name": "Unrealprorok (Tony Shvyikovskiy)", "url": "https://github.com/unrealprorok-pixel"})
        self.assertEqual(p["name"], "ultimate-ai-skill")
        self.assertEqual(p["version"], "1.5.2")
        self.assertEqual(p["license"], "MIT")

    def test_plugin_has_no_autorun_components(self):
        p = ROOT / "plugins/ultimate-ai-skill"
        for bad in ("hooks", ".mcp.json", "mcp.json", ".lsp.json", "monitors", "bin", ".app.json"):
            self.assertFalse((p / bad).exists(), bad)


if __name__ == "__main__":
    unittest.main()
