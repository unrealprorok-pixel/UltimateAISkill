import json
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.models import RepoRef  # noqa: E402
from uaslib.official import is_official_marketplace, is_official_repo, load_official  # noqa: E402


class OfficialTest(unittest.TestCase):
    def setUp(self):
        self.lst = load_official()

    def test_exact_repo_case_insensitive(self):
        self.assertTrue(is_official_repo(RepoRef("Anthropics", "Skills"), self.lst))
        self.assertTrue(is_official_repo(RepoRef("openai", "plugins"), self.lst))

    def test_lookalikes_are_not_official(self):
        for o, r in [("anthropic", "skills"), ("anthropics-io", "skills"),
                     ("someone", "anthropic-skills"), ("anthropics", "skills-fork"),
                     ("anthropics", "skills "), ("xanthropics", "skills")]:
            self.assertFalse(is_official_repo(RepoRef(o, r), self.lst), (o, r))

    def test_unicode_lookalikes_not_official(self):
        for o, r in [("anthropics", "sKills"), ("аnthropics", "skills"),
                     ("anthropics", "skіlls")]:
            self.assertFalse(is_official_repo(RepoRef(o, r), self.lst), (o, r))

    def test_marketplace_names(self):
        self.assertTrue(is_official_marketplace("claude", "claude-plugins-official", self.lst))
        self.assertTrue(is_official_marketplace("codex", "openai-curated", self.lst))
        self.assertFalse(is_official_marketplace("claude", "claude-community", self.lst))
        self.assertFalse(is_official_marketplace("claude", "openai-curated", self.lst))
        self.assertFalse(is_official_marketplace("unknown", "claude-plugins-official", self.lst))

    def test_custom_path(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "o.json"
            p.write_text(json.dumps({"repos": ["A/B"], "marketplaces": {"claude": ["X"]}}), "utf-8")
            lst = load_official(p)
            self.assertTrue(is_official_repo(RepoRef("a", "b"), lst))
            self.assertEqual(lst.marketplaces["codex"], set())


if __name__ == "__main__":
    unittest.main()
