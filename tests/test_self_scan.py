"""Task 23: the project scans itself, and the repository documents carry the promises made to users.

The self-scan reads a clean `git archive` copy of the plugin, not the working tree: the working tree
may hold __pycache__ or other local leftovers that are not part of what gets installed."""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from tests.helpers import ALLOWED_HOSTS, ROOT, SKILL_DIR, SCRIPTS, readmes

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
    "github_issues": "GitHub", "mkt_google_skills": "google/skills", "gemini_extensions": "geminicli.com",
    "dsh_skills": "awesome-dsh-skills", "dsh_plugins": "awesome-dsh-plugin.com", "skillsllm": "SkillsLLM",
    "skillsmp": "SkillsMP",
    "osv": "OSV.dev",
}


RU_NAME = {"Habr": "Хабр"}


# Sources that are built but switched off, as the README names them in their own section.
OFF_HEADING = {"en": "### Built, switched off for now", "ru": "### Сделаны, но пока выключены"}
OFF_NAME_BY_ID = {
    "skills_sh": {"en": "skills.sh search", "ru": "поиск skills.sh"},
    "skillselion": {"en": "skillselion.com", "ru": "skillselion.com"},
    "claudeskills_info": {"en": "claudeskills.info", "ru": "claudeskills.info"},
    "claude_plugins_dev": {"en": "claude-plugins.dev", "ru": "claude-plugins.dev"},
    "vcru": {"en": "vc.ru", "ru": "vc.ru"},
}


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
        for path, words in readmes(("not a guarantee", "telemetry"), ("не гарантия", "телеметри")):
            t = path.read_text("utf-8").lower()
            for w in words:
                self.assertIn(w, t, (path.name, w))

    def test_install_commands_use_the_real_repository(self):
        for path, _ in readmes(None, None):
            t = path.read_text("utf-8")
            self.assertIn("marketplace add " + OWNER_REPO, t, path.name)
            self.assertIn("ultimate-ai-skill@ultimateaiskill", t, path.name)
            self.assertIn(REPO_URL, t, path.name)

    def test_readme_links_only_published_files(self):
        # the Russian README is not published (owner decision 2026-12-05): the English one must not point to it
        links = [x for x in re.findall(r"\]\(([^)\s]+)\)", self.text("README.md")) if "://" not in x]
        self.assertIn("docs/guide/README.md", links)
        for target in links:
            self.assertTrue((ROOT / target.split("#")[0]).is_file(), target)
            self.assertNotRegex(target, r"README\.(ru|en)\.md", target)

    def test_readmes_name_every_enabled_source(self):
        for path, lang in readmes("en", "ru"):
            t = path.read_text("utf-8").lower()
            for s in enabled_sources():
                self.assertIn(human_name(s, lang).lower(), t, (path.name, s["id"]))

    def test_privacy_names_every_service_that_learns_which_candidate_is_checked(self):
        # review F5: every enabled source that is asked about a checked candidate (its repository and skill names)
        # is named in the privacy sentence: the rating services, the skills.sh skill pages, GitHub and the reviews
        from uaslib.search.providers_extra import RATING_SOURCES
        every = json.loads((SKILL_DIR / "data" / "sources.json").read_text("utf-8"))["sources"]
        asked = set(RATING_SOURCES) | {"skills_sh_pages", "github"} | {s["id"] for s in every if s["tier"] == "reviews"}
        self.assertIn("claudepluginhub", RATING_SOURCES)
        for path, (lang, marker) in readmes(("en", "names of the candidates being checked"),
                                            ("ru", "имена проверяемых кандидатов")):
            line = next(x for x in path.read_text("utf-8").splitlines() if marker in x).lower()
            for s in enabled_sources():
                if s["id"] in asked:
                    self.assertIn(human_name(s, lang).lower(), line, (path.name, s["id"]))
            self.assertIn("data/sources.json", line, path.name)

    def test_readmes_name_disabled_sources_only_in_their_own_section(self):
        # owner decision 2026-12-06: the README lists the sources that are built but switched off, in their own
        # section and nowhere else, so no reader takes them for working ones
        every = json.loads((SKILL_DIR / "data" / "sources.json").read_text("utf-8"))["sources"]
        disabled = [s for s in every if not s.get("enabled")]
        self.assertTrue(disabled)
        for path, lang in readmes("en", "ru"):
            t = path.read_text("utf-8")
            head = OFF_HEADING[lang]
            self.assertIn(head, t, path.name)
            start = t.index(head)
            end = min(i for i in (t.find("\n## ", start), t.find("\n### ", start + len(head)), len(t)) if i >= 0)
            off, rest = t[start:end].lower(), (t[:start] + t[end:]).lower()
            for s in disabled:
                if s["id"] not in OFF_NAME_BY_ID:
                    raise AssertionError("no README name for disabled source %r: add it to OFF_NAME_BY_ID" % s["id"])
                name = OFF_NAME_BY_ID[s["id"]][lang].lower()
                self.assertIn(name, off, (path.name, s["id"]))
                if s["id"] != "skills_sh":  # the skills.sh catalog itself is on: only its search API is off
                    stem = name[:-len(".com")] if name.endswith(".com") else name  # "SkillsMP" counts too
                    self.assertNotIn(stem, rest, (path.name, s["id"]))

    def test_readmes_do_not_say_reviews_come_from_comments(self):
        for path, words in readmes(("comment",), ("комментари",)):
            t = path.read_text("utf-8").lower()
            for w in words:
                self.assertNotIn(w, t, (path.name, w))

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
            self.assertIn("Copyright (c) 2026 Unrealprorok (Tony Shvyikovskiy)", self.text(f), f)
        self.assertIn("Third-party", self.text("NOTICE"))

    def test_the_readme_says_which_version_is_the_official_one(self):  # against a copy with harmful code under this name
        t = self.text("README.md")
        part = t[t.index("## The official version"):t.index("## Install")]
        for words in ("(https://github.com/unrealprorok-pixel/UltimateAISkill)", "Unrealprorok (Tony Shvyikovskiy)", "another name"):
            self.assertIn(words, part)

    def test_security_policy_exists_without_email(self):
        t = self.text("SECURITY.md")
        self.assertIn("vulnerability", t.lower())
        self.assertNotIn("@", t.replace("@ultimateaiskill", ""))


class TestPublishedDocumentsAreEnglish(unittest.TestCase):
    """Owner decision 2026-12-05: no Russian-language documents on GitHub for now.  The plugin stays bilingual (its
    SKILL.md, references, data and code talk to Russian-speaking users and catch attacks written in Russian) and the
    tests carry Russian samples; every other file in the repository is English."""

    def test_tracked_files_outside_the_plugin_and_tests_have_no_cyrillic(self):
        if shutil.which("git") is None or not (ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        p = subprocess.run(["git", "ls-files", "-z"], cwd=str(ROOT), capture_output=True, shell=False, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        hits = []
        for name in (n for n in p.stdout.decode("utf-8").split("\0") if n):
            if name.startswith(("plugins/", "tests/")):
                continue
            try:
                text = (ROOT / name).read_text("utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if re.search("[Ѐ-ӿ]", text):
                hits.append(name)
        self.assertEqual(hits, [])


class TestCiWorkflow(unittest.TestCase):
    def setUp(self):
        self.t = (ROOT / ".github" / "workflows" / "test.yml").read_text("utf-8")

    def test_matrix_and_command(self):
        for w in ("ubuntu-latest", "macos-26-intel", "windows-latest", "'3.10'", "'3.14'", "fail-fast: false",
                  "python -B -W error -m unittest discover -s tests -t . -v", "contents: read", "timeout-minutes",
                  "PYTHONDONTWRITEBYTECODE"):
            self.assertIn(w, self.t, w)

    def test_macos_runs_every_part_of_the_tests(self):  # one job of all of them took 36 minutes there
        self.assertIn("python -B -W error -m tests.part ${{ matrix.part }} -v", self.t)
        macs = self.t[self.t.index("\n  macos:\n"):]
        for line in ("os: [macos-26-intel]", "python: ['3.10', '3.14']", "part: ['1/2', '2/2']"):
            self.assertIn(line, macs)
        self.assertIn("max-parallel: 2", macs)  # GitHub dropped the jobs that found no free Mac within 15 minutes

    def test_a_version_tag_is_not_checked_a_second_time(self):  # the same commit as on main; Macs are scarce
        self.assertIn("  push:\n    branches: ['**']", self.t)

    def test_actions_pinned_by_sha_and_no_secrets(self):
        import re
        uses = re.findall(r"uses:\s*(\S+)", self.t)
        self.assertTrue(uses)
        for u in uses:
            self.assertRegex(u, r"@[0-9a-f]{40}$", u)
        self.assertNotIn("secrets.", self.t)
