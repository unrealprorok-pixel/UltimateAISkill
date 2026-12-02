"""The shipped data/popular_names.json: no flood of near-copy findings for ordinary names (live acceptance part B)."""
import json
import sys
import unittest

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.scanner import typosquat  # noqa: E402

OLD_NAMES = {
    "algorithmic-art": "anthropics",
    "brand-guidelines": "anthropics",
    "canvas-design": "anthropics",
    "doc-coauthoring": "anthropics",
    "docx": "anthropics",
    "frontend-design": "anthropics",
    "internal-comms": "anthropics",
    "mcp-builder": "anthropics",
    "pdf": "anthropics",
    "pptx": "anthropics",
    "skill-creator": "anthropics",
    "slack-gif-creator": "anthropics",
    "theme-factory": "anthropics",
    "web-artifacts-builder": "anthropics",
    "webapp-testing": "anthropics",
    "xlsx": "anthropics",
    "claude-api": "anthropics",
    "claude-md-management": "anthropics",
    "claude-code-setup": "anthropics",
    "code-review": "anthropics",
    "code-simplifier": "anthropics",
    "commit-commands": "anthropics",
    "feature-dev": "anthropics",
    "hookify": "anthropics",
    "plugin-dev": "anthropics",
    "pr-review-toolkit": "anthropics",
    "security-guidance": "anthropics",
    "ralph-loop": "anthropics",
    "skill-development": "anthropics",
    "agent-sdk-dev": "anthropics",
    "explanatory-output-style": "anthropics",
    "learning-output-style": "anthropics",
    "mcp-server-dev": "anthropics",
    "session-report": "anthropics",
    "find-skills": "vercel-labs",
    "agent-browser": "vercel-labs",
    "vercel-react-best-practices": "vercel-labs",
    "web-design-guidelines": "vercel-labs",
    "hyperframes": "heygen-com",
    "remotion-best-practices": "remotion-dev",
    "superpowers": "obra",
    "brainstorming": "obra",
    "systematic-debugging": "obra",
    "test-driven-development": "obra",
    "writing-plans": "obra",
    "skill-vetter": "openclaw",
    "self-improving-agent": "openclaw",
    "gog": "openclaw",
    "wacli": "openclaw"
}

OLD_BRANDS = {
    "clawhub": {
        "owner": [
            "openclaw"
        ],
        "exact": True
    },
    "polymarket": {
        "owner": [
            "polymarket"
        ],
        "exact": True
    },
    "claude": {
        "owner": [
            "anthropics",
            "anthropic"
        ],
        "exact": False
    },
    "codex": {
        "owner": [
            "openai"
        ],
        "exact": False
    },
    "anthropic": {
        "owner": [
            "anthropics",
            "anthropic"
        ],
        "exact": False
    },
    "openai": {
        "owner": [
            "openai"
        ],
        "exact": False
    }
}

# ordinary names that sat next to a generated popular name and were flagged high (reviewer probes)
ORDINARY = ["cloud-security", "sample-plugin", "example_plugin", "ruff-lsp", "rust-lsp", "fsharp-lsp", "clang-lsp",
            "lua-ls", "ai-image-generator", "ai-video-generator", "nlp-analysis", "gis-analysis", "media-ui",
            "grill-it", "skill-me", "enterprise-research", "project-management", "products-management",
            "project-design", "outlook-mail", "pdf-reviewer", "reddit-automator", "twitter-automator",
            "credit-automation", "academic-guide", "math-pro", "build-web-api", "build-tvos-apps",
            "customers-support"]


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
        for n, owner in OLD_NAMES.items():
            self.assertEqual(self.names.get(n), owner, n)
        self.assertEqual(len(OLD_NAMES), 49)
        self.assertEqual(dict(self.brands), OLD_BRANDS)

    def test_true_positives_still_fire(self):
        for name in ("superpowrs", "skill-creatr", "clawhub-tools", "frontend-desgin", "hyperframes-cl1", "hyperframes-regisrty", "setup-matt-pocock-skils"):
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
