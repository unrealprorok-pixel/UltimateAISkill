"""The shipped data/popular_names.json: no flood of near-copy findings for ordinary names (live acceptance part B)."""
import json
import sys
import unittest

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.scanner import typosquat  # noqa: E402

OLD_NAMES = ("algorithmic-art", "brand-guidelines", "canvas-design", "doc-coauthoring", "docx", "frontend-design",
             "internal-comms", "mcp-builder", "pdf", "pptx", "skill-creator", "slack-gif-creator", "theme-factory",
             "web-artifacts-builder", "webapp-testing", "xlsx", "claude-api", "find-skills", "agent-browser",
             "vercel-react-best-practices", "web-design-guidelines", "hyperframes", "remotion-best-practices",
             "superpowers", "brainstorming", "systematic-debugging", "test-driven-development", "writing-plans")

# ordinary names that sat next to a generated popular name and were flagged high (reviewer probes)
ORDINARY = ["cloud-security", "sample-plugin", "example_plugin", "ruff-lsp", "rust-lsp", "fsharp-lsp", "clang-lsp",
            "lua-ls", "ai-image-generator", "ai-video-generator", "nlp-analysis", "gis-analysis", "media-ui",
            "grill-it", "skill-me", "enterprise-research", "example-plugin", "theme-examples", "project-artifact"]


class ShippedPopularNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.names, cls.brands = typosquat.load_popular()

    def test_ordinary_names_get_no_high_finding(self):
        for name in ORDINARY:
            with self.subTest(name=name):
                f = typosquat.check(name, "someone", self.names, self.brands)
                self.assertTrue(f is None or f.severity.value != "high", f and f.message)

    def test_old_names_and_brands_are_kept(self):
        for n in OLD_NAMES:
            self.assertIn(n, self.names)
        self.assertEqual(self.brands["clawhub"], {"owner": ["openclaw"], "exact": True})
        self.assertEqual(len(self.brands), 6)

    def test_true_positives_still_fire(self):
        for name in ("superpowrs", "skill-creatr", "clawhub-tools", "frontend-desgin"):
            with self.subTest(name=name):
                f = typosquat.check(name, "someone", self.names, self.brands)
                self.assertIsNotNone(f)
                self.assertEqual(f.severity.value, "high", name)

    def test_file_is_valid(self):
        from tests.helpers import SCRIPTS as S
        raw = json.loads((S.parent / "data" / "popular_names.json").read_text(encoding="utf-8"))
        for n, owner in raw["names"].items():
            self.assertRegex(n, r"^[a-z0-9][a-z0-9-]{1,63}$")
            self.assertTrue(owner)


if __name__ == "__main__":
    unittest.main()
