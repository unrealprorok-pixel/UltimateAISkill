"""Task 19 carry-overs from Task 18: one spelling per repository, and curated link boundaries."""
import sys
import unittest

from tests.helpers import SCRIPTS, FakeHttp

sys.path.insert(0, str(SCRIPTS))
from uaslib.search.providers_main import _github_ref, parse_skills_sh  # noqa: E402
from uaslib.search.providers_mkt import MarketplaceProvider, marketplace_url, readme_repos  # noqa: E402
from uaslib.search.registry import load_sources, normalize_repo, valid_repo  # noqa: E402
from uaslib.search import merge  # noqa: E402


class RepoNormalizationTest(unittest.TestCase):
    def test_valid_repo_is_canonical(self):
        for bad in ("a/b.git", "a/b.", "a/b.GIT", "a/b..", "a/.git"):
            self.assertFalse(valid_repo(bad), bad)
        for good in ("a/b", "a/b.js", "a/.github", "a/b-git", "a/b.gitx"):
            self.assertTrue(valid_repo(good), good)

    def test_normalize_repo(self):
        self.assertEqual(normalize_repo("a/b.git"), "a/b")
        self.assertEqual(normalize_repo(" a/b.GIT "), "a/b")
        self.assertEqual(normalize_repo("a/b"), "a/b")
        for bad in ("a/b.", "a/b.git.git", "a/.git", "a", None, 5, "a/b/c"):
            self.assertIsNone(normalize_repo(bad), bad)

    def test_github_source_in_a_marketplace_dedupes(self):
        body = {"name": "m", "plugins": [
            {"name": "widget", "description": "w", "source": {"source": "github", "repo": "a/b.git"}},
            {"name": "widget", "description": "w", "source": {"source": "github", "repo": "a/b"}},
            {"name": "widget", "description": "w", "source": {"source": "github", "repo": "a/c."}},
        ]}
        spec = {s.id: s for s in load_sources()}["mkt_trailofbits_skills"]
        p = MarketplaceProvider(spec, FakeHttp({marketplace_url("trailofbits/skills"): body}), None)
        got = merge(p.search("widget", 10))
        self.assertEqual([c.repo for c in got], ["a/b"])

    def test_github_ref_and_skills_sh(self):
        self.assertEqual(_github_ref("a/b.git"), ("a/b", ""))
        self.assertEqual(_github_ref("https://github.com/a/b.git"), ("a/b", ""))
        self.assertIsNone(_github_ref("a/b."))
        got = parse_skills_sh({"skills": [{"source": "a/b.git", "skillId": "x"}, {"source": "a/b.", "skillId": "y"}]}, 10)
        self.assertEqual([c.repo for c in got], ["a/b"])


class CuratedBoundaryTest(unittest.TestCase):
    def test_link_inside_another_urls_query_is_not_a_mention(self):
        for text in ("https://evil.com/?u=https://github.com/phish/repo",
                     "[x](https://evil.com/redirect?to=https://github.com/phish/repo)",
                     "see https://evil.com/https://github.com/phish/repo",
                     "x=https://github.com/phish/repo"):
            self.assertEqual(readme_repos(text), [], text)

    def test_normal_boundaries_still_count(self):
        text = "\n".join([
            "https://github.com/line/start",
            "word https://github.com/after/space",
            "[a](https://github.com/in/paren)",
            "<https://github.com/in/angle>",
            "[ref]: https://github.com/after/colon",
            "[ref]:https://github.com/tight/colon",
            "\"https://github.com/in/dquote\" 'https://github.com/in/squote'",
            "[https://github.com/in/bracket]",
        ])
        self.assertEqual(readme_repos(text), [
            "line/start", "after/space", "in/paren", "in/angle", "after/colon", "tight/colon",
            "in/dquote", "in/squote", "in/bracket"])


if __name__ == "__main__":
    unittest.main()
