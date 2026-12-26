"""Issue #15: the list's quick check, ``meta`` and the deep check (``fetch``) take a skill's skills.sh install
count from the same place, in the same order, so the author's state (ruling R40) cannot differ between
them: a fresh count in the skills.sh cache (what the list read from the skill's page) first, otherwise the
skill's page (when page reads are on and not stopped after a refusal), which is then kept in that cache.
Another catalog's count (downloads, stars) never stands in for it. No real network: FakeHttp only."""
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS, SKILLS_SH, FakeHttp, github_routes, load_cli, run_cli_inproc

sys.path.insert(0, str(SCRIPTS))
from uaslib import quarantine  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.models import Candidate  # noqa: E402
from uaslib.search import providers_skills_sh as ps  # noqa: E402

NPX = "np" + "x"
PAGE = SKILLS_SH + "/acme/helper/helper"
KEY = "acme/helper/helper"


def skill(body, name="helper"):
    return "---\nname: %s\ndescription: Does a thing.\n---\n\n%s\n" % (name, body)


def page_html(url, installs):
    ld = {"@context": "https://schema.org", "@type": "SoftwareApplication", "name": url.rsplit("/", 1)[1],
          "description": "Does a thing.", "url": url,
          "interactionStatistic": {"@type": "InteractionCounter",
                                   "interactionType": "https://schema.org/InstallAction",
                                   "userInteractionCount": installs}}
    return '<html><body><script type="application/ld+json">%s</script></body></html>' % json.dumps(ld)


class _Base(unittest.TestCase):
    # an old account with few stars: only the installs can make the author established (R40)
    AGE, STARS = 900, 40
    # its own tool without a version (R38b): yellow for an established author, red for the others
    FILES = {"SKILL.md": skill("Run `%s helper check` first." % NPX)}

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        tmp = Path(self._td.name)
        (tmp / "user").mkdir()
        patcher = mock.patch.dict(os.environ, {"UAS_HOME": str(tmp / "home"), "UAS_USER_HOME": str(tmp / "user")})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cli = load_cli()

    def routes(self, files=None, page_installs=3, page=PAGE):
        created = (datetime.now(timezone.utc) - timedelta(days=self.AGE)).strftime("%Y-%m-%dT%H:%M:%SZ")
        routes = github_routes("acme", "helper", files or self.FILES, user_created=created)
        routes["https://api.github.com/repos/acme/helper"]["stargazers_count"] = self.STARS
        if page_installs is not None:
            routes[page] = page_html(page, page_installs)
        return routes

    def listed(self, key=KEY, installs=250_000, blocked_until=0.0):
        """The skills.sh cache as the list leaves it after reading the skill's page."""
        cache = ps.cache_path()
        cache.parent.mkdir(parents=True, exist_ok=True)
        entries = {key: {"i": installs, "it": time.time()}} if key else {}
        cache.write_text(json.dumps({"v": 1, "blocked_until": blocked_until, "entries": entries}), encoding="utf-8")

    def cached(self, key=KEY):
        return ps.DescriptionCache().installs(key)

    def cli_run(self, argv, routes):
        self.http = FakeHttp(routes)
        code, out = run_cli_inproc(self.cli, argv, GitHub(self.http))
        self.assertEqual(code, 0, out)
        return out

    def page_reads(self):
        return [u for u in self.http.requests if u.startswith(SKILLS_SH + "/acme/")]

    def meta(self, routes, link="https://github.com/acme/helper"):
        return self.cli_run(["meta", link], routes)

    def fetch_scan(self, routes, link="https://github.com/acme/helper"):
        f = self.cli_run(["fetch", link], routes)
        s = self.cli_run(["scan", f["quarantine_id"]], routes)
        return f, s


class SameCountTest(_Base):
    def test_meta_and_fetch_take_the_count_the_list_read(self):
        self.listed(installs=250_000)  # the page said 250 000 when the list read it; it says 3 now
        res = self.meta(self.routes(page_installs=3))
        self.assertEqual((res["author"]["installs"], res["author"]["state"], res["mark"]),
                         (250_000, "established", "yellow"))
        f, s = self.fetch_scan(self.routes(page_installs=3))
        self.assertEqual((f["author"]["installs"], f["author"]["state"]), (250_000, "established"))
        self.assertEqual(quarantine.load_meta(f["quarantine_id"]).author["installs"], 250_000)
        self.assertEqual(s["verdict"], "yellow")
        self.assertEqual(self.page_reads(), [])  # the cached count was enough

    def test_a_page_read_is_kept_for_the_next_check(self):
        res = self.meta(self.routes(page_installs=3))
        self.assertEqual((res["author"]["installs"], res["author"]["state"], res["mark"]), (3, "neither", "orange"))
        self.assertEqual(self.cached(), (True, 3))
        f, s = self.fetch_scan(self.routes(page_installs=250_000))  # the page changed in between
        self.assertEqual((f["author"]["installs"], f["author"]["state"], s["verdict"]), (3, "neither", "orange"))
        self.assertEqual(self.page_reads(), [])

    def test_a_folder_link_asks_for_the_skill_not_its_path(self):
        files = {"skills/helper/" + k: v for k, v in self.FILES.items()}
        link = "https://github.com/acme/helper/tree/main/skills/helper"
        res = self.meta(self.routes(files, page_installs=250_000), link)
        self.assertEqual((res["author"]["installs"], res["author"]["state"]), (250_000, "established"))
        self.assertEqual(self.page_reads(), [PAGE])
        f, _s = self.fetch_scan(self.routes(files, page_installs=3), link)
        self.assertEqual(f["author"]["installs"], 250_000)  # from the cache, as the quick check had it

    def test_a_skill_at_the_top_goes_by_its_own_name(self):
        """1.4.2 (full run of 1.4.1): pdf-converter, 9,881 installs in the list, was "pdf-converter-mineru, 55 stars" by its link."""
        for name, want, installs in (("pdf-tools", "pdf-tools", 250_000), ("Not a plain name!", "helper", 3)):
            with self.subTest(name=name):
                files = {"SKILL.md": skill("Tidy the text.", name)}
                self.listed("acme/helper/" + want, installs)
                res = self.meta(self.routes(files, page_installs=None))
                self.assertEqual(res["author"]["installs"], installs)
                self.assertTrue(res["card"]["ru"].startswith(want + " "), res["card"]["ru"])
                f, _s = self.fetch_scan(self.routes(files, page_installs=None))
                self.assertEqual(f["author"]["installs"], installs)
        files = {"skills/one/SKILL.md": skill("Tidy.", "one"), "README.md": "Two skills."}
        self.assertTrue(self.meta(self.routes(files, page_installs=None))["card"]["ru"].startswith("helper "))

    def test_page_reads_switched_off_or_stopped_are_not_made(self):
        for how in ("switch", "refused"):
            with self.subTest(how=how):
                self.listed(key=None, blocked_until=time.time() + 3600 if how == "refused" else 0.0)
                switch = mock.patch.object(ps, "_pages_switch", return_value=how != "switch")
                with switch:
                    res = self.meta(self.routes(page_installs=250_000))
                    self.assertEqual(self.page_reads(), [])
                    f, _s = self.fetch_scan(self.routes(page_installs=250_000))
                    self.assertEqual(self.page_reads(), [])
                self.assertEqual((res["author"]["installs"], f["author"]["installs"]), (None, None))
                self.assertEqual(res["author"]["state"], f["author"]["state"])

    def test_a_refusal_stops_page_reads_for_everyone(self):
        from uaslib.http import HttpError
        routes = self.routes(page_installs=None)
        routes[PAGE] = HttpError("HTTP 429", 429, PAGE)
        self.meta(routes)
        self.assertTrue(ps.DescriptionCache().pages_blocked())


class SlugTest(unittest.TestCase):
    def test_the_name_on_skills_sh(self):
        from uaslib.meta import skills_sh_slug
        cases = [
            (("", "", "helper"), "helper"),  # no path: the repository
            (("helper", "helper", "repo"), "helper"),  # a folder at the root
            (("skills/helper", "skills/helper", "repo"), "helper"),  # a folder link (not "skills/helper")
            (("skills/helper/SKILL.md", "skills/helper", "repo"), "helper"),  # a file link
            (("SKILL.md", "", "repo"), "repo"),  # the file at the root
            (("pdf", "document-skills/pdf-tools", "repo"), "pdf"),  # a skills.sh slug found in another folder
            (("skills/helper", "skills/helper/", "repo"), "helper"),
        ]
        for args, want in cases:
            with self.subTest(args=args):
                self.assertEqual(skills_sh_slug(*args), want)


class SearchListTest(_Base):
    """The list's quick check: the same lookup; another catalog's count does not make the author
    established, so the list's mark is the deep check's verdict."""

    class Fake:
        id = "fake"
        hosts = ()

        def __init__(self, cands):
            self.cands = cands
            self.warnings = []

        def search(self, query, limit):
            return [Candidate(name=c.name, kind="skill", repo=c.repo, subpath=c.subpath, sources=["fake"],
                              installs=c.installs, stars=c.stars) for c in self.cands]

    def search(self, cand, routes):
        with mock.patch.object(self.cli.finder, "build_providers",
                               side_effect=lambda specs, http, gh, tiers, for_apps=None: [self.Fake([cand])] if "main" in tiers else []), \
                mock.patch.object(self.cli, "curated_repos", return_value={}), \
                mock.patch.object(self.cli, "_official_index", return_value={}):
            out = self.cli_run(["search", "helper", "--quick-check", "1"], routes)
        return out["candidates"][0]["quick_check"]["mark"]

    def test_another_catalogs_count_does_not_stand_in(self):
        cand = Candidate(name="helper", kind="skill", repo="acme/helper", installs=99_999, stars=40)
        mark = self.search(cand, self.routes(page_installs=3))
        _f, s = self.fetch_scan(self.routes(page_installs=3))
        self.assertEqual((mark, s["verdict"]), ("orange", "orange"))

    def test_the_skills_sh_count_of_the_list_is_the_one_used(self):
        self.listed(installs=250_000)
        cand = Candidate(name="helper", kind="skill", repo="acme/helper", installs=250_000, stars=40)
        mark = self.search(cand, self.routes(page_installs=3))
        _f, s = self.fetch_scan(self.routes(page_installs=3))
        self.assertEqual((mark, s["verdict"]), ("yellow", "yellow"))


if __name__ == "__main__":
    unittest.main()
