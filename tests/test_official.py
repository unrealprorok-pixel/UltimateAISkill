import json
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.models import RepoRef  # noqa: E402
from uaslib.official import (  # noqa: E402
    is_official_marketplace, is_official_repo, load_official, official_marketplace_repo,
)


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

    def test_google_skills_and_nothing_else_of_google(self):  # owner decision 2026-12-11
        self.assertTrue(is_official_repo(RepoRef("Google", "skills"), self.lst))
        for o, r in (("GoogleCloudPlatform", "bigquery-data-analytics-plugin"), ("google", "skills-extra"),
                     ("google-gemini", "skills"), ("g00gle", "skills"), ("google", "gemini-cli")):
            self.assertFalse(is_official_repo(RepoRef(o, r), self.lst), (o, r))

    def test_financial_services_of_anthropic(self):  # owner decision 2026-12-24
        self.assertTrue(is_official_repo(RepoRef("anthropics", "financial-services"), self.lst))
        for o, r in (("anthropic", "financial-services"), ("anthropics", "financial-services-plugins"),
                     ("anthropics", "financial-service"), ("someone", "financial-services")):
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

    def test_real_claude_marketplaces_of_official_repos(self):
        # names as `claude plugin marketplace list` printed them on 2026-12-02 (claude 2.1.334): each one is
        # the marketplace.json of an official repository (spec 6.1: exact organisation and marketplace name)
        for name, repo in (("anthropic-agent-skills", "anthropics/skills"),
                           ("knowledge-work-plugins", "anthropics/knowledge-work-plugins"),
                           # its marketplace.json, read on 2026-12-24
                           ("claude-for-financial-services", "anthropics/financial-services")):
            with self.subTest(name):
                self.assertTrue(is_official_marketplace("claude", name, self.lst))
                self.assertFalse(is_official_marketplace("codex", name, self.lst))
                self.assertEqual(official_marketplace_repo(name, self.lst), repo)
        # the built-in directory and Codex's bundled/runtime marketplaces have no GitHub home we could match
        for app, name in (("claude", "anthropic-plugin-directory"), ("codex", "openai-bundled"),
                          ("codex", "openai-primary-runtime")):
            self.assertFalse(is_official_marketplace(app, name, self.lst), name)

    def test_marketplace_needs_name_and_official_home(self):
        # spec 6.1: the marketplace name alone is not enough; its repository must be official too
        self.assertEqual(official_marketplace_repo("claude-plugins-official", self.lst),
                         "anthropics/claude-plugins-official")
        self.assertEqual(official_marketplace_repo("openai-curated", self.lst), "openai/plugins")
        self.assertIsNone(official_marketplace_repo("claude-community", self.lst))
        self.assertIsNone(official_marketplace_repo("Claude-Plugins-Official", self.lst))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "o.json"
            p.write_text(json.dumps({"repos": ["anthropics/skills"],
                                     "marketplaces": {"claude": ["claude-plugins-official"]},
                                     "marketplace_repos": {"claude-plugins-official": "evil/market"}}), "utf-8")
            self.assertIsNone(official_marketplace_repo("claude-plugins-official", load_official(p)))
            p.write_text(json.dumps({"repos": ["anthropics/skills"],
                                     "marketplaces": {"claude": ["claude-plugins-official"]}}), "utf-8")
            self.assertIsNone(official_marketplace_repo("claude-plugins-official", load_official(p)))

    def test_custom_path(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "o.json"
            p.write_text(json.dumps({"repos": ["A/B"], "marketplaces": {"claude": ["X"]}}), "utf-8")
            lst = load_official(p)
            self.assertTrue(is_official_repo(RepoRef("a", "b"), lst))
            self.assertEqual(lst.marketplaces["codex"], set())


if __name__ == "__main__":
    unittest.main()
