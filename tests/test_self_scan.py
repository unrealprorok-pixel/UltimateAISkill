"""Task 23: the project scans itself, and the repository documents carry the promises made to users.

The self-scan reads a clean `git archive` copy of the plugin, not the working tree: the working tree
may hold __pycache__ or other local leftovers that are not part of what gets installed."""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from tests.helpers import ALLOWED_HOSTS, ROOT, SKILL_DIR, SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib import PROJECT_URL  # noqa: E402
from uaslib.scanner import scan  # noqa: E402

REPO_URL = "https://github.com/unrealprorok-pixel/UltimateAISkill"
OWNER_REPO = "unrealprorok-pixel/UltimateAISkill"
# Generic "<owner>/<repo>" in docs is legitimate; only the unfilled project address is a leftover.
PLACEHOLDER = "<" + "owner" + ">/UltimateAISkill"


def archive_of_plugin():
    """Extract `git archive HEAD plugins/ultimate-ai-skill` to a temp dir; return (dir, reason-if-skipped)."""
    if shutil.which("git") is None:
        return None, "git is not installed"
    if not (ROOT / ".git").exists():
        return None, "not a git checkout (source tarball?)"
    try:
        p = subprocess.run(["git", "archive", "HEAD", "plugins/ultimate-ai-skill"], cwd=str(ROOT),
                           capture_output=True, shell=False, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        return None, "git archive failed to start: %s" % e
    if p.returncode != 0:
        return None, "git archive failed: %s" % p.stderr.decode("utf-8", "replace")[:200]
    tmp = Path(tempfile.mkdtemp(prefix="uas-selfscan-"))
    with tarfile.open(fileobj=io.BytesIO(p.stdout)) as tf:
        for m in tf.getmembers():
            if m.isfile() or m.isdir():
                tf.extract(m, tmp)  # nosec: our own archive; links are skipped
    return tmp, None


class TestSelfScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp, reason = archive_of_plugin()
        if cls.tmp is None:
            raise unittest.SkipTest(reason)
        cls.addClassCleanup(shutil.rmtree, str(cls.tmp), True)
        cls.report = scan(cls.tmp / "plugins" / "ultimate-ai-skill", kind="plugin")

    def test_own_plugin_passes_own_scanner(self):
        r = self.report
        self.assertFalse([f for f in r.findings if f.severity.value in ("high", "critical")], r.findings)

    def test_own_plugin_has_no_autorun(self):
        self.assertEqual(self.report.capabilities.autorun, [])

    def test_executable_code_is_never_green(self):
        self.assertEqual(self.report.verdict.value, "yellow")

    def test_network_hosts_are_on_the_allow_list(self):
        extra = set(self.report.capabilities.network) - set(ALLOWED_HOSTS)
        self.assertEqual(extra, set(), "hosts the plugin may contact but the allow-list does not name")

    def test_archive_has_no_bytecode(self):
        self.assertEqual([p for p in self.tmp.rglob("*") if p.suffix == ".pyc" or p.name == "__pycache__"], [])


def enabled_sources():
    d = json.loads((SKILL_DIR / "data" / "sources.json").read_text("utf-8"))
    return [s for s in d["sources"] if s.get("enabled")]


# Human names of enabled sources as a reader of the README sees them.
NAME_BY_ID = {
    "skills_sh_sitemap": "skills.sh", "skills_sh_pages": "skills.sh", "skills_sh_audit": "skills.sh",
    "aitmpl": "aitmpl.com", "github": "GitHub", "claudepluginhub": "claudepluginhub", "hol": "HOL",
    "habr_rss": "Habr", "habr_comments": "Habr", "hn": "Hacker News", "devto": "dev.to",
    "github_issues": "GitHub",
}


RU_NAME = {"Habr": "Хабр"}


def human_name(src, lang="en"):
    if src["id"] in NAME_BY_ID:
        n = NAME_BY_ID[src["id"]]
        return RU_NAME.get(n, n) if lang == "ru" else n
    if src["id"].startswith(("mkt_", "curated_")):
        return src["url"].rstrip("/").split("/")[-1]  # the repository name
    raise AssertionError("no README name for enabled source %r: add it to NAME_BY_ID" % src["id"])


class TestReadmes(unittest.TestCase):
    def text(self, name):
        return (ROOT / name).read_text("utf-8")

    def test_disclaimer_and_privacy(self):
        for f, words in (("README.md", ("не гарантия", "телеметри")),
                         ("README.en.md", ("not a guarantee", "telemetry"))):
            t = self.text(f).lower()
            for w in words:
                self.assertIn(w, t, (f, w))

    def test_install_commands_use_the_real_repository(self):
        for f in ("README.md", "README.en.md"):
            t = self.text(f)
            self.assertIn("marketplace add " + OWNER_REPO, t, f)
            self.assertIn("ultimate-ai-skill@ultimateaiskill", t, f)
            self.assertIn(REPO_URL, t, f)

    def test_readmes_link_each_other(self):
        self.assertIn("README.en.md", self.text("README.md"))
        self.assertIn("README.md", self.text("README.en.md"))

    def test_readmes_name_every_enabled_source(self):
        for f, lang in (("README.md", "ru"), ("README.en.md", "en")):
            t = self.text(f).lower()
            for s in enabled_sources():
                self.assertIn(human_name(s, lang).lower(), t, (f, s["id"]))

    def test_privacy_names_every_service_that_learns_which_candidate_is_checked(self):
        # review F5: every enabled source that is asked about a checked candidate (its repository and skill names)
        # is named in the privacy sentence: the rating services, the skills.sh skill pages, GitHub and the reviews
        from uaslib.search.providers_extra import RATING_SOURCES
        every = json.loads((SKILL_DIR / "data" / "sources.json").read_text("utf-8"))["sources"]
        asked = set(RATING_SOURCES) | {"skills_sh_pages", "github"} | {s["id"] for s in every if s["tier"] == "reviews"}
        self.assertIn("claudepluginhub", RATING_SOURCES)
        for f, lang, marker in (("README.md", "ru", "имена проверяемых кандидатов"),
                                ("README.en.md", "en", "names of the candidates being checked")):
            line = next(x for x in self.text(f).splitlines() if marker in x).lower()
            for s in enabled_sources():
                if s["id"] in asked:
                    self.assertIn(human_name(s, lang).lower(), line, (f, s["id"]))
            self.assertIn("data/sources.json", line, f)

    def test_readmes_do_not_name_disabled_catalogs_as_sources(self):
        for f in ("README.md", "README.en.md"):
            t = self.text(f).lower()
            for word in ("skillsmp", "skillselion", "claudeskills.info", "skillsllm", "vc.ru"):
                self.assertNotIn(word, t, (f, word))

    def test_readmes_do_not_say_reviews_come_from_comments(self):
        for f, words in (("README.md", ("комментари",)), ("README.en.md", ("comment",))):
            t = self.text(f).lower()
            for w in words:
                self.assertNotIn(w, t, (f, w))

    def test_project_url_is_filled(self):
        self.assertEqual(PROJECT_URL, REPO_URL)

    def test_no_owner_placeholder_anywhere(self):
        skip = {".git", ".superpowers", "__pycache__"}
        hits = []
        for dp, dns, fns in os.walk(ROOT):
            dns[:] = [d for d in dns if d not in skip]
            for fn in fns:
                p = Path(dp) / fn
                if "plans" in p.relative_to(ROOT).parts[:3] and p.relative_to(ROOT).parts[0] == "docs":
                    continue  # the historical implementation plan keeps its template text
                if p.suffix in (".pyc", ".png", ".zip"):
                    continue
                try:
                    if PLACEHOLDER in p.read_text("utf-8"):
                        hits.append(str(p.relative_to(ROOT)))
                except (UnicodeDecodeError, OSError):
                    continue
        self.assertEqual(hits, [])

    def test_license_and_notice_name_the_holder(self):
        for f in ("LICENSE", "NOTICE"):
            self.assertIn("Copyright (c) 2026 unrealprorok-pixel", self.text(f), f)
        self.assertIn("Third-party", self.text("NOTICE"))

    def test_security_policy_exists_without_email(self):
        t = self.text("SECURITY.md")
        self.assertIn("vulnerability", t.lower())
        self.assertNotIn("@", t.replace("@ultimateaiskill", ""))


class TestCiWorkflow(unittest.TestCase):
    def setUp(self):
        self.t = (ROOT / ".github" / "workflows" / "test.yml").read_text("utf-8")

    def test_matrix_and_command(self):
        for w in ("ubuntu-latest", "macos-latest", "windows-latest", "'3.10'", "'3.14'", "fail-fast: false",
                  "python -B -W error -m unittest discover -s tests -t . -v", "contents: read", "timeout-minutes",
                  "PYTHONDONTWRITEBYTECODE"):
            self.assertIn(w, self.t, w)

    def test_actions_pinned_by_sha_and_no_secrets(self):
        import re
        uses = re.findall(r"uses:\s*(\S+)", self.t)
        self.assertTrue(uses)
        for u in uses:
            self.assertRegex(u, r"@[0-9a-f]{40}$", u)
        self.assertNotIn("secrets.", self.t)
