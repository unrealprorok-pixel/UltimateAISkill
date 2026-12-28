import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.targets import parse_target  # noqa: E402

CASES = {
    "https://github.com/acme/xl": ("repo", "acme/xl", None, ""),
    "github.com/acme/xl/tree/main/skills/pdf": ("repo", "acme/xl", "main", "skills/pdf"),
    "acme/xl": ("repo", "acme/xl", None, ""),
    "npx skills add acme/xl --skill pdf": ("repo", "acme/xl", None, "pdf"),
    "claude plugin marketplace add acme/mkt": ("repo", "acme/mkt", None, ""),
    "codex plugin marketplace add acme/mkt --ref v1": ("repo", "acme/mkt", "v1", ""),
    "https://skills.sh/acme/xl/pdf": ("repo", "acme/xl", None, "pdf"),
    "https://github.com/acme/xl.git": ("repo", "acme/xl", None, ""),
    "npx skills add https://github.com/acme/xl": ("repo", "acme/xl", None, ""),
    # final review: the query and fragment of a repository page are dropped
    "https://github.com/acme/xl?tab=readme-ov-file": ("repo", "acme/xl", None, ""),
    "github.com/acme/xl#readme": ("repo", "acme/xl", None, ""),
    "https://github.com/acme/xl/?tab=readme-ov-file#usage": ("repo", "acme/xl", None, ""),
    "https://github.com/acme/xl.git?x=1": ("repo", "acme/xl", None, ""),
    "https://github.com/acme/xl/tree/main/skills/pdf?plain=1#L3": ("repo", "acme/xl", "main", "skills/pdf"),
}


class RepoRootSuffixTest(unittest.TestCase):
    def test_other_pages_with_a_query_are_still_not_file_links(self):
        for text in ("https://github.com/acme/xl/issues?q=is%3Aopen", "https://github.com/acme/xl/pulls#top",
                     "https://github.com/acme?tab=repositories", "https://github.com/acme/xl@evil?x"):
            self.assertIsNone(parse_target(text).repo, text)


class TargetsTest(unittest.TestCase):
    def test_parse_cases(self):
        for text, (kind, full, ref, sub) in CASES.items():
            t = parse_target(text)
            self.assertEqual((t.kind, t.repo and t.repo.full, t.repo and t.repo.ref,
                              t.repo and t.repo.subpath), (kind, full, ref, sub), text)
            self.assertEqual(t.raw, text)

    def test_plugin_ref(self):
        t = parse_target("claude plugin install excel-pro@acme-mkt")
        self.assertEqual((t.kind, t.plugin, t.marketplace), ("plugin_ref", "excel-pro", "acme-mkt"))

    def test_local_path(self):
        with tempfile.TemporaryDirectory() as d:
            t = parse_target(d)
            self.assertEqual(t.kind, "local")
            self.assertEqual(Path(t.path), Path(d))

    def test_garbage_is_unknown(self):
        for text in ["установи это", "", "   ", "\x00\x01", "a/b/c d", "https://example.com/x", "@@@", "a" * 5000]:
            t = parse_target(text)
            self.assertEqual(t.kind, "unknown", text[:20])
            self.assertEqual(t.raw, text)

    def test_patterns_reject_trailing_newline(self):
        from uaslib import targets
        for pat, text in ((targets._BARE, "a/b\n"), (targets._GH, "github.com/a/b/x\n"),
                          (targets._SKILLS_SH, "skills.sh/a/b\n"), (targets._PLUGIN, "p@m\n"),
                          (targets._REF_OK, "main\n")):
            self.assertIsNone(pat.match(text), text)
        self.assertFalse(targets.sub_ok("a/b\n"))

    def test_unicode_lookalike_owner_repo_rejected(self):
        for text in ["github.com/anthropics/sKills", "github.com/аnthropics/skills",
                     "аnthropics/skills", "anthropics/sKills"]:
            self.assertEqual(parse_target(text).kind, "unknown", text)

    def test_traversal_in_subpath_or_ref_rejected(self):
        bad = ["acme/xl --skill ../../etc", "acme/xl --skill /abs", "acme/xl --skill a\b",
               "acme/xl --skill -x", "acme/xl --skill *", "acme/xl --skill %2e%2e/x",
               "acme/xl --skill a%2Fb", "github.com/a/b/tree/main/../../x",
               "github.com/a/b/tree/main/a/*", "github.com/a/b/tree/-x/p",
               "acme/xl --ref ../x", "acme/xl --ref -x", "acme/xl --ref a..b/../c",
               "acme/xl --ref a%2e%2e", "https://skills.sh/acme/xl/..", "acme/xl --ref a*"]
        for text in bad:
            self.assertEqual(parse_target(text).kind, "unknown", text)

    def test_normal_values_still_parse(self):
        t = parse_target("github.com/a/b/tree/release/1.2/skills/my_skill.v2")
        self.assertEqual((t.repo.ref, t.repo.subpath), ("release", "1.2/skills/my_skill.v2"))
        t = parse_target("acme/xl --skill pdf-tools --ref feature/x-1.0")
        self.assertEqual((t.repo.ref, t.repo.subpath), ("feature/x-1.0", "pdf-tools"))

    def test_commit_link_keeps_the_commit(self):
        # a fork commit opened through the official URL must reach the default-branch check
        sha = "F" * 40
        for text in ("https://github.com/anthropics/skills/commit/" + sha,
                     "github.com/anthropics/skills/commit/%s/" % sha,
                     "https://github.com/anthropics/skills/commit/%s?diff=split#x" % sha):
            t = parse_target(text)
            self.assertEqual((t.kind, t.repo.full, t.repo.ref, t.repo.subpath),
                             ("repo", "anthropics/skills", "f" * 40, ""), text)

    def test_unrecognized_github_pages_are_unknown(self):
        sha = "a" * 40
        for tail in ("pull/1", "pull/1/files", "compare/main...evil:main", "releases/tag/v1", "releases",
                     "actions", "issues", "issues/3", "wiki", "commits/main", "commit/abc123",
                     "commit/%s/extra" % sha, "tree", "blob", "security", "discussions/1"):
            text = "https://github.com/anthropics/skills/" + tail
            self.assertEqual(parse_target(text).kind, "unknown", text)

    def test_tree_and_blob_links_unchanged(self):
        for text, want in (("github.com/a/b/tree/main", ("main", "")),
                           ("github.com/a/b/tree/main/skills/x", ("main", "skills/x")),
                           ("github.com/a/b/blob/main/skills/x/SKILL.md", ("main", "skills/x/SKILL.md")),
                           ("https://github.com/a/b/", (None, ""))):
            t = parse_target(text)
            self.assertEqual((t.kind, t.repo.ref, t.repo.subpath), ("repo",) + want, text)

    def test_nonexistent_path_is_unknown(self):
        self.assertEqual(parse_target("/no/such/dir/anywhere/xyz").kind, "unknown")


if __name__ == "__main__":
    unittest.main()
