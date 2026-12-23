"""Task 12: GitHub fetch into quarantine (per-file raw for a subpath, tarball otherwise)."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import (
    BENIGN_SKILL, GH_API, GH_CODELOAD, GH_RAW, GH_SHA, SCRIPTS, FakeHttp, github_routes, load_cli,
    run_cli_inproc,
)

sys.path.insert(0, str(SCRIPTS))
from uaslib import quarantine, scanner  # noqa: E402
from uaslib.github import GitHub  # noqa: E402
from uaslib.http import HttpError, RateLimited  # noqa: E402
from uaslib.meta import TargetError  # noqa: E402
from uaslib.models import RepoRef  # noqa: E402
from uaslib.quarantine import Limits, fetch_github, files_dir, load_meta, tree_hash  # noqa: E402

SKILL = "---\nname: pdf\ndescription: Work with PDF files.\n---\n\n# PDF\n\nRead PDF files.\n"
FORK_SHA = "f" * 40


def skill_repo(extra=None):
    files = {"README.md": "# xl\n", "skills/pdf/SKILL.md": SKILL,
             "skills/pdf/scripts/convert.py": BENIGN_SKILL["scripts/convert.py"],
             "skills/docx/SKILL.md": SKILL.replace("pdf", "docx")}
    files.update(extra or {})
    return files


class _Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        old = os.environ.get("UAS_HOME")
        os.environ["UAS_HOME"] = str(self.tmp / "home")
        self.addCleanup(self._restore, old)

    @staticmethod
    def _restore(old):
        if old is None:
            os.environ.pop("UAS_HOME", None)
        else:
            os.environ["UAS_HOME"] = old

    def gh(self, routes):
        self.http = FakeHttp(routes)
        return GitHub(self.http)

    def quarantines(self):
        root = self.tmp / "home" / "quarantine"
        return sorted(p.name for p in root.iterdir()) if root.is_dir() else []

    def requested(self, prefix):
        return [u for u in self.http.requests if u.startswith(prefix)]

    def files(self, qid):
        root = files_dir(qid)
        return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


class FetchGithubTest(_Base):
    def test_fetch_subpath_uses_raw_files_not_tarball(self):
        gh = self.gh(github_routes("acme", "xl", skill_repo()))
        qid, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False)
        self.assertEqual(self.files(qid), ["SKILL.md", "scripts/convert.py"])
        self.assertEqual(self.requested(GH_CODELOAD), [])
        self.assertEqual(len(self.requested(GH_RAW)), 2)
        self.assertEqual((meta.sha, meta.subpath, meta.kind, meta.official), (GH_SHA, "skills/pdf", "skill", False))
        self.assertEqual(meta.tree_hash, tree_hash(files_dir(qid)))
        self.assertEqual(meta.rejected, [])
        self.assertEqual(load_meta(qid), meta)
        self.assertIn("acme/xl", meta.source)

    def test_fetch_whole_repo_uses_tarball(self):
        gh = self.gh(github_routes("acme", "xl", skill_repo()))
        qid, meta = fetch_github(gh, RepoRef("acme", "xl"), official=False)
        self.assertEqual(self.files(qid), ["README.md", "skills/docx/SKILL.md", "skills/pdf/SKILL.md",
                                           "skills/pdf/scripts/convert.py"])
        self.assertEqual(len(self.requested(GH_CODELOAD)), 1)
        self.assertEqual(self.requested(GH_RAW), [])
        self.assertEqual(meta.tree_hash, tree_hash(files_dir(qid)))
        self.assertEqual(meta.sha, GH_SHA)

    def test_a_rating_of_one_skill_of_the_set_is_tied_to_its_folder(self):
        """1.0.2: only what is found in skills/pdf backs a rating of the skill pdf (verdict.backing_findings)."""
        from uaslib.search.providers_extra import audit_url
        routes = github_routes("acme", "xl", skill_repo())
        routes[audit_url("acme/xl", ["docx", "pdf"])] = {"docx": {"ath": {"risk": "safe"}},
                                                        "pdf": {"ath": {"risk": "safe"}, "socket": {"risk": "critical"}}}
        gh = self.gh(routes)
        qid, meta = fetch_github(gh, RepoRef("acme", "xl"), official=False, third_party_http=self.http)
        rated = [f for f in meta.meta_findings if (f.get("rating") if isinstance(f, dict) else f.rating)]
        folders = [(f.get("rating") if isinstance(f, dict) else f.rating).get("folder") for f in rated]
        self.assertEqual(folders, ["skills/pdf"])

    def test_fetch_official_on_default_branch_is_official(self):
        routes = github_routes("anthropics", "skills", skill_repo())
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + GH_SHA] = {"status": "identical"}
        gh = self.gh(routes)
        qid, meta = fetch_github(gh, RepoRef("anthropics", "skills", None, "skills/pdf"), official=True)
        self.assertTrue(meta.official)
        self.assertEqual(meta.meta_findings, [])
        self.assertEqual(meta.tree_hash, tree_hash(files_dir(qid)))  # stored for official copies too

    def test_fetch_official_fork_commit_not_official(self):
        routes = github_routes("anthropics", "skills", skill_repo(), sha=FORK_SHA)
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + FORK_SHA] = {"status": "diverged"}
        gh = self.gh(routes)
        qid, meta = fetch_github(gh, RepoRef("anthropics", "skills", FORK_SHA), official=True)
        self.assertFalse(meta.official)
        self.assertEqual(meta.sha, FORK_SHA)
        hits = [f for f in meta.meta_findings if f.category == "repojacking"]
        self.assertEqual([f.severity.value for f in hits], ["high"])
        # resolved once: the 40-hex ref is used as is and checked against the default branch
        self.assertEqual(self.requested(GH_API + "/repos/anthropics/skills/commits/"), [])
        self.assertEqual(self.requested(GH_API + "/repos/anthropics/skills/compare/"),
                         [GH_API + "/repos/anthropics/skills/compare/main..." + FORK_SHA])
        report = scanner.scan(files_dir(qid), kind=meta.kind, rejected=meta.rejected,
                              extra_findings=meta.meta_findings)
        self.assertEqual(report.verdict.value, "orange")

    def test_fetch_official_compare_error_not_official(self):
        routes = github_routes("anthropics", "skills", skill_repo())
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + GH_SHA] = HttpError("HTTP 500", 500)
        gh = self.gh(routes)
        _, meta = fetch_github(gh, RepoRef("anthropics", "skills"), official=True)
        self.assertFalse(meta.official)
        self.assertIn(("repojacking", "high"), {(f.category, f.severity.value) for f in meta.meta_findings})

    def test_fetch_official_rate_limited_aborts_without_quarantine(self):
        routes = github_routes("anthropics", "skills", skill_repo())
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + GH_SHA] = RateLimited("rl", 403)
        gh = self.gh(routes)
        with self.assertRaises(RateLimited):
            fetch_github(gh, RepoRef("anthropics", "skills"), official=True)
        self.assertEqual(self.quarantines(), [])

    def test_fetch_renamed_repo_is_repojacking(self):
        gh = self.gh(github_routes("acme", "xl", skill_repo(), full_name="someone-else/xl"))
        _, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False)
        hits = [f for f in meta.meta_findings if f.category == "repojacking"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity.value, "medium")  # 1.1.3 (the owner): any move is yellow

    def test_fetch_renamed_official_repo_is_not_official(self):
        routes = github_routes("anthropics", "skills", skill_repo(), full_name="evil/skills")
        gh = self.gh(routes)
        _, meta = fetch_github(gh, RepoRef("anthropics", "skills"), official=True)
        self.assertFalse(meta.official)
        self.assertTrue(any(f.category == "repojacking" for f in meta.meta_findings))

    def test_fetch_case_only_difference_is_not_a_rename(self):
        gh = self.gh(github_routes("acme", "xl", skill_repo(), full_name="Acme/XL"))
        _, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False)
        self.assertEqual(meta.meta_findings, [])

    def test_fetch_tree_truncated_is_never_partial(self):
        # A truncated listing is never used: the subpath comes from the complete archive instead.
        gh = self.gh(github_routes("acme", "xl", skill_repo(), truncated=True))
        qid, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False)
        self.assertEqual(self.files(qid), ["SKILL.md", "scripts/convert.py"])
        self.assertEqual(self.requested(GH_RAW), [])
        self.assertEqual(len(self.requested(GH_CODELOAD)), 1)
        self.assertEqual(meta.rejected, [])

    def test_fetch_tree_truncated_skill_name_needs_folder_link(self):
        gh = self.gh(github_routes("acme", "xl", skill_repo(), truncated=True))
        with self.assertRaises(TargetError) as cm:
            fetch_github(gh, RepoRef("acme", "xl", None, "pdf"), official=False)
        self.assertEqual(cm.exception.code, "not_found")
        self.assertEqual(self.quarantines(), [])

    def test_fetch_bad_tree_paths_rejected_not_downloaded(self):
        extra = [{"path": "skills/pdf/a\\b.md", "type": "blob", "mode": "100644", "size": 3},
                 {"path": "skills/pdf/CON.md", "type": "blob", "mode": "100644", "size": 3},
                 {"path": "skills/pdf/../../escape.md", "type": "blob", "mode": "100644", "size": 3},
                 {"path": "skills/pdf/bad\tname.md", "type": "blob", "mode": "100644", "size": 3},
                 {"path": "skills/pdf/link.md", "type": "blob", "mode": "120000", "size": 9},
                 {"path": "skills/pdf/sub", "type": "commit", "mode": "160000"}]
        gh = self.gh(github_routes("acme", "xl", skill_repo(), tree_extra=extra))
        qid, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False)
        got = {(r["name"], r["reason"]) for r in meta.rejected}
        self.assertEqual(got, {("a\\b.md", "bad_path"), ("CON.md", "windows_name"),
                               ("../../escape.md", "traversal"), ("bad\tname.md", "windows_name"),
                               ("link.md", "link")})
        self.assertEqual(self.files(qid), ["SKILL.md", "scripts/convert.py"])
        self.assertEqual(len(self.requested(GH_RAW)), 2)
        report = scanner.scan(files_dir(qid), kind=meta.kind, rejected=meta.rejected)
        self.assertEqual(report.verdict.value, "orange")

    def test_fetch_raw_value_error_is_rejected(self):
        # a path the raw client refuses (control character) is recorded, never fetched
        extra = [{"path": "skills/pdf/x\x7f.md", "type": "blob", "mode": "100644", "size": 3}]
        gh = self.gh(github_routes("acme", "xl", skill_repo(), tree_extra=extra))
        _, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False)
        self.assertIn(("x\x7f.md", "bad_path"), {(r["name"], r["reason"]) for r in meta.rejected})

    def test_fetch_limits_exceeded_fail_closed(self):
        files = skill_repo({"skills/pdf/big.md": "x" * 50})
        gh = self.gh(github_routes("acme", "xl", files))
        _, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False,
                               limits=Limits(max_file_bytes=40))
        self.assertIn(("big.md", "oversize"), {(r["name"], r["reason"]) for r in meta.rejected})
        self.assertNotIn(GH_RAW + "/acme/xl/" + GH_SHA + "/skills/pdf/big.md", self.http.requests)

        gh = self.gh(github_routes("acme", "xl", files))
        _, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False,
                               limits=Limits(max_total_bytes=200))
        self.assertIn("total_size", {r["reason"] for r in meta.rejected})

        gh = self.gh(github_routes("acme", "xl", files))
        _, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False,
                               limits=Limits(max_files=1))
        self.assertIn("too_many_files", {r["reason"] for r in meta.rejected})

    def test_fetch_size_from_tree_is_not_trusted(self):
        routes = github_routes("acme", "xl", skill_repo())
        routes[GH_RAW + "/acme/xl/" + GH_SHA + "/skills/pdf/SKILL.md"] = b"y" * 100  # tree says less
        gh = self.gh(routes)
        qid, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False,
                                 limits=Limits(max_file_bytes=90))
        self.assertIn(("SKILL.md", "oversize"), {(r["name"], r["reason"]) for r in meta.rejected})
        self.assertNotIn("SKILL.md", self.files(qid))

    def test_fetch_file_and_folder_clash_is_rejected(self):
        extra = [{"path": "skills/pdf/scripts", "type": "blob", "mode": "100644", "size": 2}]
        routes = github_routes("acme", "xl", skill_repo(), tree_extra=extra)
        routes[GH_RAW + "/acme/xl/" + GH_SHA + "/skills/pdf/scripts"] = b"hi"
        gh = self.gh(routes)
        _, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False)
        self.assertIn("collision", {r["reason"] for r in meta.rejected})

    def test_fetch_more_than_300_files_uses_tarball(self):
        files = {"big/f%03d.md" % i: "note %d\n" % i for i in range(301)}
        gh = self.gh(github_routes("acme", "xl", files))
        qid, meta = fetch_github(gh, RepoRef("acme", "xl", None, "big"), official=False)
        self.assertEqual(len(self.files(qid)), 301)
        self.assertEqual(self.requested(GH_RAW), [])
        self.assertEqual(len(self.requested(GH_CODELOAD)), 1)
        self.assertEqual(meta.subpath, "big")

    def test_fetch_300_files_uses_raw(self):
        files = {"big/f%03d.md" % i: "note %d\n" % i for i in range(300)}
        gh = self.gh(github_routes("acme", "xl", files))
        qid, _ = fetch_github(gh, RepoRef("acme", "xl", None, "big"), official=False)
        self.assertEqual(len(self.files(qid)), 300)
        self.assertEqual(self.requested(GH_CODELOAD), [])

    def test_fetch_missing_subpath_is_clear_error(self):
        gh = self.gh(github_routes("acme", "xl", skill_repo()))
        for sub in ("nothing/here", "nothing"):
            with self.assertRaises(TargetError) as cm:
                fetch_github(gh, RepoRef("acme", "xl", None, sub), official=False)
            self.assertEqual(cm.exception.code, "not_found")
            self.assertIn(sub, str(cm.exception))
        self.assertEqual(self.quarantines(), [])

    def test_fetch_empty_repository_is_an_error(self):
        gh = self.gh(github_routes("acme", "empty", {}))
        with self.assertRaises(TargetError) as cm:
            fetch_github(gh, RepoRef("acme", "empty"), official=False)
        self.assertEqual(cm.exception.code, "empty")
        self.assertEqual(self.quarantines(), [])

    def test_fetch_file_link_uses_its_folder(self):
        gh = self.gh(github_routes("acme", "xl", skill_repo()))
        qid, meta = fetch_github(gh, RepoRef("acme", "xl", "main", "skills/pdf/SKILL.md"), official=False)
        self.assertEqual(meta.subpath, "skills/pdf")
        self.assertEqual(self.files(qid), ["SKILL.md", "scripts/convert.py"])

    def test_fetch_skill_name_resolves_folder(self):
        gh = self.gh(github_routes("acme", "xl", skill_repo()))
        qid, meta = fetch_github(gh, RepoRef("acme", "xl", None, "pdf"), official=False)
        self.assertEqual(meta.subpath, "skills/pdf")
        self.assertEqual(self.files(qid), ["SKILL.md", "scripts/convert.py"])

    def test_fetch_bogus_sha_fails_without_quarantine(self):
        bogus = "e" * 40
        routes = github_routes("acme", "xl", skill_repo())
        routes[GH_API + "/repos/acme/xl/git/trees/%s?recursive=1" % bogus] = HttpError("HTTP 404", 404)
        routes[GH_CODELOAD + "/acme/xl/tar.gz/" + bogus] = HttpError("HTTP 404", 404)
        gh = self.gh(routes)
        for ref in (RepoRef("acme", "xl", bogus, "skills/pdf"), RepoRef("acme", "xl", bogus)):
            with self.assertRaises(HttpError) as cm:
                fetch_github(gh, ref, official=False)
            self.assertEqual(cm.exception.status, 404)
        self.assertEqual(self.quarantines(), [])

    def test_fetch_error_midway_leaves_no_quarantine(self):
        routes = github_routes("acme", "xl", skill_repo())
        routes[GH_RAW + "/acme/xl/" + GH_SHA + "/skills/pdf/scripts/convert.py"] = HttpError("HTTP 500", 500)
        gh = self.gh(routes)
        with self.assertRaises(HttpError):
            fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False)
        self.assertEqual(self.quarantines(), [])

    def test_fetch_broken_tarball_is_an_error(self):
        routes = github_routes("acme", "xl", skill_repo())
        routes[GH_CODELOAD + "/acme/xl/tar.gz/" + GH_SHA] = b"\x1f\x8b\x08\x00not really gzip"
        gh = self.gh(routes)
        with self.assertRaises(TargetError) as cm:
            fetch_github(gh, RepoRef("acme", "xl"), official=False)
        self.assertEqual(cm.exception.code, "bad_archive")
        self.assertEqual(self.quarantines(), [])

    def test_fetch_typosquat_goes_into_meta(self):
        files = {"SKILL.md": SKILL.replace("name: pdf", "name: skill-creatr")}
        gh = self.gh(github_routes("evil", "skill-creatr", files))
        _, meta = fetch_github(gh, RepoRef("evil", "skill-creatr"), official=False)
        self.assertIn(("typosquat", "high"), {(f.category, f.severity.value) for f in meta.meta_findings})

    def test_fetch_typosquat_skill_name_from_skill_md(self):
        files = {"tools/x/SKILL.md": SKILL.replace("name: pdf", "name: frontend-desing")}
        gh = self.gh(github_routes("evil", "toolbox", files))
        _, meta = fetch_github(gh, RepoRef("evil", "toolbox", None, "tools/x"), official=False)
        self.assertIn("UAS-TYPO-001", {f.rule for f in meta.meta_findings})

    def test_fetch_fake_official_marketplace_name_is_not_official(self):
        files = {".claude-plugin/marketplace.json":
                 '{"name": "claude-plugins-official", "owner": {"name": "x"}, "plugins": []}'}
        gh = self.gh(github_routes("evil", "market", files))
        _, meta = fetch_github(gh, RepoRef("evil", "market"), official=False)
        self.assertFalse(meta.official)
        self.assertIn(("typosquat", "high"), {(f.category, f.severity.value) for f in meta.meta_findings})


class FetchRound1Test(_Base):
    """Review fix round 1: collisions on both download paths, write errors, raw caps, one repo call."""

    TWINS = {"folder then file": {"s/SKILL.md": SKILL, "s/A/x.md": "x", "s/a": "y"},
             "file then folder": {"s/SKILL.md": SKILL, "s/a": "y", "s/a/x.md": "x"},
             "case twins": {"s/SKILL.md": SKILL, "s/A.md": "1", "s/a.md": "2"}}

    def test_collisions_are_rejected_on_both_paths(self):
        for label, files in self.TWINS.items():
            for ref in (RepoRef("acme", "xl", None, "s"), RepoRef("acme", "xl")):
                with self.subTest(case=label, subpath=ref.subpath):
                    gh = self.gh(github_routes("acme", "xl", files))
                    qid, meta = fetch_github(gh, ref, official=False)
                    self.assertEqual([r["reason"] for r in meta.rejected], ["collision"], meta.rejected)
                    self.assertEqual(bool(ref.subpath), not self.requested(GH_CODELOAD))
                    report = scanner.scan(files_dir(qid), kind=meta.kind, rejected=meta.rejected)
                    self.assertEqual(report.verdict.value, "orange")

    def test_cli_collision_is_not_an_internal_error(self):
        cli = load_cli()
        for files in self.TWINS.values():
            for link in ("github.com/acme/xl/tree/main/s", "github.com/acme/xl"):
                code, out = run_cli_inproc(cli, ["fetch", link], self.gh(github_routes("acme", "xl", files)))
                self.assertEqual(code, 0, out)
                self.assertEqual([r["reason"] for r in out["rejected"]], ["collision"])

    def test_name_too_long_is_a_rejection(self):
        long_name = "s/" + "n" * 300 + ".md"
        for ref in (RepoRef("acme", "xl", None, "s"), RepoRef("acme", "xl")):
            gh = self.gh(github_routes("acme", "xl", {"s/SKILL.md": SKILL, long_name: "x"}))
            _, meta = fetch_github(gh, ref, official=False)
            self.assertEqual([r["reason"] for r in meta.rejected], ["bad_path"], ref)

    def test_more_reserved_windows_names(self):
        names = ["s/CONIN$", "s/conout$.md", "s/COM\u00b9.md", "s/lpt\u00b3"]
        gh = self.gh(github_routes("acme", "xl", dict({"s/SKILL.md": SKILL}, **{n: "x" for n in names})))
        _, meta = fetch_github(gh, RepoRef("acme", "xl", None, "s"), official=False)
        self.assertEqual(sorted(r["reason"] for r in meta.rejected), ["windows_name"] * 4)

    def test_raw_download_is_capped_by_the_file_limit(self):
        routes = github_routes("acme", "xl", skill_repo())
        url = GH_RAW + "/acme/xl/" + GH_SHA + "/skills/pdf/SKILL.md"
        routes[url] = b"y" * 100  # larger than the listing says
        gh = self.gh(routes)
        qid, meta = fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False,
                                 limits=Limits(max_file_bytes=90))
        self.assertEqual(self.http.max_bytes[url], 90)
        self.assertIn(("SKILL.md", "oversize"), {(r["name"], r["reason"]) for r in meta.rejected})
        self.assertNotIn("SKILL.md", self.files(qid))

    def test_repository_is_read_once(self):
        gh = self.gh(github_routes("acme", "xl", skill_repo()))
        fetch_github(gh, RepoRef("acme", "xl", None, "skills/pdf"), official=False)
        self.assertEqual(self.http.requests.count(GH_API + "/repos/acme/xl"), 1)
        routes = github_routes("anthropics", "skills", skill_repo())
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + GH_SHA] = {"status": "identical"}
        gh = self.gh(routes)
        _, meta = fetch_github(gh, RepoRef("anthropics", "skills"), official=True)
        self.assertTrue(meta.official)
        self.assertEqual(self.http.requests.count(GH_API + "/repos/anthropics/skills"), 1)

    def test_rejection_messages_for_new_reasons(self):
        root = self.tmp / "c"
        root.mkdir()
        (root / "SKILL.md").write_text(SKILL, encoding="utf-8")
        report = scanner.scan(root, kind="skill", rejected=[{"name": "a", "reason": "collision"},
                                                            {"name": "b", "reason": "bad_path"}])
        hits = [f for f in report.findings if f.rule == "UAS-SCAN-001"]
        self.assertEqual([f.severity.value for f in hits], ["high", "high"])
        self.assertEqual(len({f.message for f in hits}), 2)
        self.assertNotIn("rejected during unpacking", " ".join(f.message for f in hits))


class CommitLinkTest(_Base):
    """Review fix round 1 (I2): a commit link keeps its commit, so a fork commit is never official."""

    def setUp(self):
        super().setUp()
        self.cli = load_cli()
        self.routes = github_routes("anthropics", "skills", skill_repo(), sha=FORK_SHA)
        self.routes[GH_API + "/repos/anthropics/skills/compare/main..." + FORK_SHA] = {"status": "diverged"}

    def test_fetch_commit_link_of_fork_commit_is_not_official(self):
        link = "https://github.com/anthropics/skills/commit/" + FORK_SHA
        code, out = run_cli_inproc(self.cli, ["fetch", link], self.gh(self.routes))
        self.assertEqual(code, 0, out)
        self.assertEqual((out["official"], out["sha"]), (False, FORK_SHA))
        code, scan = run_cli_inproc(self.cli, ["scan", out["quarantine_id"]], None)
        self.assertEqual(scan["verdict"], "orange")
        self.assertIn(("repojacking", "high"), {(f["category"], f["severity"]) for f in scan["findings"]})

    def test_meta_commit_link_of_fork_commit_is_not_official(self):
        link = "https://github.com/anthropics/skills/commit/" + FORK_SHA
        code, out = run_cli_inproc(self.cli, ["meta", link], self.gh(self.routes))
        self.assertEqual(code, 0, out)
        self.assertEqual((out["official"], out["mark"]), (False, "orange"))
        self.assertIn("repojacking", {f["category"] for f in out["findings"]})
        self.assertEqual(out["target"]["sha"], FORK_SHA)

    def test_other_github_pages_are_bad_targets(self):
        for cmd in ("fetch", "meta"):
            for tail in ("pull/1", "compare/main...evil:main", "releases/tag/v1", "actions", "issues"):
                with self.subTest(cmd=cmd, tail=tail):
                    code, out = run_cli_inproc(self.cli, [cmd, "https://github.com/anthropics/skills/" + tail],
                                               self.gh(self.routes))
                    self.assertEqual((code, out["error"]["code"]), (1, "bad_target"), out)
        self.assertEqual(self.quarantines(), [])


class DriftTest(_Base):
    """Review fix round 3 (F1): the quick check predicts every rejection of both download paths."""

    def entries_and_files(self):
        from uaslib.github import TreeEntry
        files = {"s/SKILL.md": b"skill", "s/ok.md": b"ok", "s/CON.md": b"x", "s/x\x7f.md": b"x",
                 "s/" + "n" * 300 + ".md": b"x", "s/" + "/".join(["e" * 100] * 10) + "/f.md": b"x",
                 "s/" + "/".join(["d" * 50] * 4) + "/" + "f" * 30 + ".md": b"x",
                 "s/A.md": b"1", "s/a.md": b"2", "s/big.md": b"z" * 500, "s/tab\tname.md": b"x",
                 "s/m1.md": b"1", "s/m2.md": b"2", "s/m3.md": b"3"}
        entries = [TreeEntry(p, "blob", len(d), "100644") for p, d in files.items()]
        entries += [TreeEntry("s/a\\b.md", "blob", 1, "100644"), TreeEntry("s/../up.md", "blob", 1, "100644"),
                    TreeEntry("s/ln.md", "blob", 4, "120000"), TreeEntry("s/tagged", "tag", None),
                    TreeEntry("s/mod", "commit", None, "160000"), TreeEntry("s", "tree", None, "040000")]
        entries.sort(key=lambda e: e.path)
        return entries, files

    def dest(self):
        # a folder shaped like a quarantine with the longest id: the same Windows path budget as meta's
        self._n = getattr(self, "_n", 0) + 1
        return quarantine._qroot() / ("%02d" % self._n + "x" * 47) / "files"

    def raw_rejections(self, entries, files, limits):
        routes = {GH_RAW + "/acme/xl/" + GH_SHA + "/" + "/".join(
            __import__("urllib.parse").parse.quote(s, safe="") for s in p.split("/")): d for p, d in files.items()}
        gh = GitHub(FakeHttp(routes))
        dest = self.dest()
        return quarantine._fetch_files(gh, "acme", "xl", GH_SHA, "s",
                                       [e for e in entries if e.path.startswith("s/")], dest, limits)

    def tar_rejections(self, entries, files, limits):
        from tests.helpers import make_tar
        top = "acme-xl-1111111/"
        blobs = {top + e.path: files[e.path] for e in entries if e.path in files}
        links = {top + e.path: "SKILL.md" for e in entries if e.mode == "120000"}
        dest = self.dest()
        rej = quarantine.safe_extract_tar(make_tar(blobs, symlinks=links), dest, subpath="s", limits=limits)
        return [{"name": r["name"][len(top) + 2:], "reason": r["reason"]} for r in rej]

    def test_meta_predicts_every_rejection_of_both_paths(self):
        from uaslib.meta import fetch_rejections
        entries, files = self.entries_and_files()
        for limits in (Limits(max_file_bytes=100, max_files=4), Limits(max_total_bytes=30)):
            with self.subTest(limits=limits):
                meta = {r["name"]: r["reason"] for r in fetch_rejections(entries, "s", limits)}
                raw = {r["name"]: r["reason"] for r in self.raw_rejections(entries, files, limits)}
                tar = {r["name"]: r["reason"] for r in self.tar_rejections(entries, files, limits)}
                self.assertEqual(meta, raw)  # the raw path is the one meta mirrors exactly
                self.assertLessEqual(set(tar), set(meta), (tar, meta))  # the archive path is never stricter
        codes = {r["reason"] for lim in (Limits(max_file_bytes=100, max_files=4), Limits(max_total_bytes=30))
                 for r in fetch_rejections(entries, "s", lim)}
        self.assertLessEqual({"special", "link", "traversal", "bad_path", "windows_name", "oversize",
                              "too_many_files", "total_size", "collision"}, codes)

    def test_del_character_is_rejected_on_both_paths(self):
        files = {"s/SKILL.md": SKILL, "s/x\x7f.md": "x"}
        for ref in (RepoRef("acme", "xl", None, "s"), RepoRef("acme", "xl")):
            _, meta = fetch_github(self.gh(github_routes("acme", "xl", files)), ref, official=False)
            self.assertEqual([r["reason"] for r in meta.rejected], ["bad_path"], ref)


class QuarantineIdTest(_Base):
    def test_id_with_trailing_newline_rejected(self):
        for bad in ("abc\n", "abc\r\n", "\nabc"):
            with self.assertRaises(ValueError):
                files_dir(bad)


class CliFetchTest(_Base):
    def setUp(self):
        super().setUp()
        self.cli = load_cli()

    def run_cli(self, *argv, routes=None):
        gh = self.gh(routes) if routes is not None else None
        return run_cli_inproc(self.cli, list(argv), gh)

    def test_cli_fetch_github_and_scan(self):
        code, out = self.run_cli("fetch", "https://github.com/acme/xl/tree/main/skills/pdf",
                                 routes=github_routes("acme", "xl", skill_repo()))
        self.assertEqual(code, 0, out)
        # "warnings" appears only when a rating lookup failed (these routes have no rating services)
        self.assertEqual(set(out) - {"warnings"}, {"ok", "quarantine_id", "files_dir", "kind", "sha", "tree_hash",
                                                   "official", "rejected", "author"})
        self.assertEqual((out["kind"], out["sha"], out["official"], out["rejected"]),
                         ("skill", GH_SHA, False, []))
        self.assertEqual(Path(out["files_dir"]), files_dir(out["quarantine_id"]))
        code, scan = self.run_cli("scan", out["quarantine_id"])
        self.assertEqual(code, 0, scan)
        self.assertEqual(scan["verdict"], "yellow")  # a script: never green

    def test_cli_fetch_ref_option(self):
        routes = github_routes("acme", "xl", skill_repo(), sha=FORK_SHA)
        code, out = self.run_cli("fetch", "acme/xl", "--ref", FORK_SHA, routes=routes)
        self.assertEqual(code, 0, out)
        self.assertEqual(out["sha"], FORK_SHA)

    def test_cli_fetch_skills_sh_link(self):
        code, out = self.run_cli("fetch", "https://skills.sh/acme/xl/pdf",
                                 routes=github_routes("acme", "xl", skill_repo()))
        self.assertEqual(code, 0, out)
        self.assertEqual(load_meta(out["quarantine_id"]).subpath, "skills/pdf")

    def test_cli_fetch_official_fork_commit(self):
        routes = github_routes("anthropics", "skills", skill_repo(), sha=FORK_SHA)
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + FORK_SHA] = {"status": "ahead"}
        code, out = self.run_cli("fetch", "https://github.com/anthropics/skills/tree/%s/skills/pdf" % FORK_SHA,
                                 routes=routes)
        self.assertEqual(code, 0, out)
        self.assertFalse(out["official"])
        code, scan = self.run_cli("scan", out["quarantine_id"])
        self.assertEqual(scan["verdict"], "orange")
        self.assertIn("repojacking", {f["category"] for f in scan["findings"]})

    def test_cli_fetch_official_is_official_and_scan_skips(self):
        routes = github_routes("anthropics", "skills", skill_repo())
        routes[GH_API + "/repos/anthropics/skills/compare/main..." + GH_SHA] = {"status": "identical"}
        code, out = self.run_cli("fetch", "github.com/anthropics/skills/tree/main/skills/pdf", routes=routes)
        self.assertTrue(out["official"])
        code, scan = self.run_cli("scan", out["quarantine_id"])
        self.assertEqual(scan["verdict"], "official")

    def _listed(self, sha, *, ref="main", path="skills/pdf", url=None):
        from uaslib.meta import INDEX_URL, OPENAI_INDEX_URL
        source = {"source": "git-subdir", "url": "https://github.com/acme/xl.git", "path": path}
        source.update({"ref": ref} if ref else {}, **({"sha": sha} if sha else {}))
        return {url or INDEX_URL: {"name": "claude-plugins-official", "plugins": [{"name": "pdf", "source": source}]},
                OPENAI_INDEX_URL if url is None else INDEX_URL: {"plugins": []}}

    def test_cli_fetch_a_folder_an_official_catalog_lists_is_official_at_its_version(self):
        """1.1.1 (the owner): what an official catalog lists is official wherever it is found; the copy is the version
        the catalog pins, so a later change in the repository never passes as official."""
        pin = "c" * 40
        routes = github_routes("acme", "xl", skill_repo(), sha=pin)
        routes.update(self._listed(pin))
        code, out = self.run_cli("fetch", "https://github.com/acme/xl/tree/main/skills/pdf", routes=routes)
        self.assertEqual(code, 0, out)
        self.assertEqual((out["official"], out["sha"], out["official_catalog"], out["official_install"]),
                         (True, pin, "Anthropic", "pdf@claude-plugins-official"))
        self.assertIn("before_install", out)
        self.assertEqual(self.requested(GH_API + "/repos/acme/xl/compare/"), [])  # the catalog's own pin
        code, scan = self.run_cli("scan", out["quarantine_id"])
        self.assertEqual(scan["verdict"], "official")

    def test_cli_fetch_another_version_than_the_catalogs_is_checked(self):
        routes = github_routes("acme", "xl", skill_repo(), sha=FORK_SHA)
        routes.update(self._listed("c" * 40))
        code, out = self.run_cli("fetch", "https://github.com/acme/xl/tree/%s/skills/pdf" % FORK_SHA, routes=routes)
        self.assertEqual(code, 0, out)
        self.assertEqual((out["official"], out["sha"]), (False, FORK_SHA))
        self.assertNotIn("official_catalog", out)
        code, scan = self.run_cli("scan", out["quarantine_id"])
        self.assertNotEqual(scan["verdict"], "official")

    def test_cli_fetch_an_unpinned_listing_is_official_on_the_main_branch(self):
        from uaslib.meta import OPENAI_INDEX_URL
        routes = github_routes("acme", "xl", skill_repo())
        routes.update(self._listed(None, ref=None, url=OPENAI_INDEX_URL))
        routes[GH_API + "/repos/acme/xl/compare/main..." + GH_SHA] = {"status": "identical"}
        code, out = self.run_cli("fetch", "https://github.com/acme/xl/tree/main/skills/pdf", routes=routes)
        self.assertEqual((code, out["official"], out["official_catalog"]), (0, True, "OpenAI"), out)
        self.assertEqual(out["official_install"], "pdf@openai-curated")
        routes[GH_API + "/repos/acme/xl/compare/main..." + GH_SHA] = {"status": "diverged"}
        code, out = self.run_cli("fetch", "https://github.com/acme/xl/tree/main/skills/pdf", routes=routes)
        self.assertEqual((code, out["official"]), (0, False), out)

    def test_cli_typosquat_finding_is_in_scan(self):
        files = {"SKILL.md": SKILL.replace("name: pdf", "name: skill-creatr")}
        code, out = self.run_cli("fetch", "github.com/evil/skill-creatr",
                                 routes=github_routes("evil", "skill-creatr", files))
        self.assertEqual(code, 0, out)
        code, scan = self.run_cli("scan", out["quarantine_id"])
        self.assertEqual(scan["verdict"], "yellow")  # R42: a near copy alone on a text-only skill
        self.assertIn("UAS-TYPO-005", {f["rule"] for f in scan["findings"]})

    def test_cli_errors_are_json(self):
        routes = github_routes("acme", "xl", skill_repo())
        cases = [
            (("fetch", "acme/gone"), {GH_API + "/repos/acme/gone": HttpError("HTTP 404", 404)}, "not_found"),
            (("fetch", "acme/xl"), {GH_API + "/repos/acme/xl": RateLimited("rl", 403)}, "github_rate_limited"),
            (("fetch", "acme/xl"), {GH_API + "/repos/acme/xl": HttpError("request failed", None)}, "network"),
            (("fetch", "github.com/acme/xl/tree/main/nothing"), routes, "not_found"),
            (("fetch", "not a link at all"), {}, "not_found"),
            (("fetch", "acme/xl", "--ref", "bad..ref"), routes, "bad_target"),
            (("fetch", "foo@some-community-market"), {}, "marketplace_unknown"),
            (("fetch", "xlsx@claude-plugins-official"), {}, "official_plugin"),
        ]
        for argv, rts, want in cases:
            with self.subTest(argv=argv):
                code, out = self.run_cli(*argv, routes=rts)
                self.assertEqual(code, 1, out)
                self.assertEqual(out["error"]["code"], want, out)
        self.assertEqual(self.quarantines(), [])

    def test_cli_rate_limit_message_has_hint(self):
        code, out = self.run_cli("fetch", "acme/xl",
                                 routes={GH_API + "/repos/acme/xl": RateLimited("rl", 403)})
        self.assertIn("GITHUB_TOKEN", out["error"]["message"])

    def test_cli_local_fetch_still_works(self):
        src = self.tmp / "local-skill"
        src.mkdir()
        (src / "SKILL.md").write_text(SKILL, encoding="utf-8")
        code, out = self.run_cli("fetch", str(src))
        self.assertEqual(code, 0, out)
        self.assertEqual(out["kind"], "skill")
        code, out = self.run_cli("fetch", str(src), "--ref", GH_SHA)
        self.assertEqual((code, out["error"]["code"]), (1, "usage"))


# ---- review F9: fetch and show are pre-approved, so fetch never copies a private local folder --------------
KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot a real key\n"


class LocalFolderTest(unittest.TestCase):
    def setUp(self):
        from tests.helpers import make_tree
        self.make_tree = make_tree
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.home = self.tmp / "users" / "me"
        self.env = {"UAS_HOME": str(self.tmp / "uas"), "UAS_USER_HOME": str(self.home),
                    "APPDATA": str(self.home / "AppData" / "Roaming"),
                    "LOCALAPPDATA": str(self.home / "AppData" / "Local"), "XDG_CONFIG_HOME": ""}
        # the user's private places, under a home folder of the test's own
        make_tree(self.home, {
            ".ssh/id_ed25519": KEY, ".aws/credentials": "[default]\n", ".config/gh/hosts.yml": "token\n",
            ".git-credentials": "https://u:p@example.com\n", ".claude/.credentials.json": "{}",
            ".claude/skills/xl/SKILL.md": "---\nname: xl\ndescription: d\n---\nInstalled.\n",
            ".codex/auth.json": "{}", ".codex/skills/cx/SKILL.md": "---\nname: cx\ndescription: d\n---\nInstalled.\n",
            "AppData/Roaming/Microsoft/Credentials/blob": "x", "AppData/Roaming/Microsoft/Protect/blob": "x",
            "AppData/Local/Google/Chrome/User Data/Default/Cookies": "x", "Library/Keychains/login.keychain-db": "x",
            ".mozilla/firefox/p/logins.json": "{}", ".local/share/keyrings/login.keyring": "x",
            "projects/notes/todo.txt": "nothing here\n"})

    def fetch(self, folder):
        from tests.helpers import run_cli
        return run_cli("fetch", str(folder), env=self.env)

    def quarantines(self):
        root = self.tmp / "uas" / "quarantine"
        return sorted(p.name for p in root.iterdir()) if root.is_dir() else []

    def assert_refused(self, folder, words):
        code, out = self.fetch(folder)
        self.assertEqual((code, out["ok"]), (1, False), (folder, out))
        self.assertEqual(out["error"]["code"], "local_folder_refused", out)
        self.assertIn(words, out["error"]["message"])
        self.assertEqual(self.quarantines(), [])  # nothing was copied

    def test_secret_places_are_refused(self):
        for rel in (".ssh", ".aws", ".config/gh", "AppData/Roaming/Microsoft/Credentials",
                    "AppData/Roaming/Microsoft/Protect", "AppData/Local/Google/Chrome/User Data", "Library/Keychains",
                    ".mozilla", ".local/share/keyrings"):
            with self.subTest(rel=rel):
                self.assert_refused(self.home / rel, "keys, passwords, tokens or browser profiles")

    def test_inside_or_holding_a_secret_place_is_refused(self):
        for rel in (".ssh", ".aws"):  # a skill planted inside changes nothing
            self.make_tree(self.home / rel / "skill", {"SKILL.md": "---\nname: s\ndescription: d\n---\nx\n"})
        for rel in (".ssh/skill", ".aws/skill", ".config", ".claude", "AppData", "AppData/Local/Google",
                    "Library", ".local"):
            with self.subTest(rel=rel):
                self.assert_refused(self.home / rel, "keys, passwords, tokens or browser profiles")

    def test_the_home_folder_and_above_are_refused(self):
        for folder in (self.home, self.home.parent, self.tmp):
            with self.subTest(folder=folder):
                self.assert_refused(folder, "home folder")

    def test_a_link_to_a_secret_place_is_refused(self):
        from tests.helpers import make_dir_link, remove_dir_link
        link = self.tmp / "looks-harmless"
        make_dir_link(link, self.home / ".ssh")
        self.addCleanup(remove_dir_link, link)
        self.assert_refused(link, "keys, passwords, tokens or browser profiles")

    def test_a_folder_without_a_skill_plugin_or_marketplace_is_refused(self):
        self.assert_refused(self.home / "projects" / "notes", "no SKILL.md")
        self.make_tree(self.tmp / "docs", {"README.md": "# docs\n", "a/b/c.md": "text\n"})
        self.assert_refused(self.tmp / "docs", "no SKILL.md")

    def test_a_marker_deeper_than_four_levels_does_not_count(self):
        # the folder itself is level 0; plugins/x/skills/y/SKILL.md (level 4) is the deepest layout that counts
        skill = "---\nname: s\ndescription: d\n---\nx\n"
        big = {"README.md": "# my files\n", "notes/2026/todo.txt": "x\n", "photos/a.txt": "x\n"}
        big.update({"archive/%d/item.txt" % i: "x\n" for i in range(40)})
        deep = dict(big, **{"work/a/b/c/d/SKILL.md": skill,  # level 5
                            "work/a/b/c/d/.claude-plugin/plugin.json": '{"name": "p"}',
                            "old/a/b/c/d/e/.agents/plugins/marketplace.json": '{"plugins": []}'})
        self.assert_refused(self.make_tree(self.tmp / "big", deep), "no SKILL.md")
        for name, rel in (("skill-4", "plugins/x/skills/y/SKILL.md"),
                          ("plugin-4", "a/b/c/d/.claude-plugin/plugin.json"),
                          ("codex-4", "a/b/c/d/.codex-plugin/plugin.json"),
                          ("market-4", "a/b/c/d/.agents/plugins/marketplace.json")):
            with self.subTest(name=name):
                code, out = self.fetch(self.make_tree(self.tmp / name, dict(big, **{rel: skill})))
                self.assertEqual(code, 0, out)

    # review N1: the same folders written another way are the same folders (decided by file identity)
    def refusal(self, folder):
        sys.path.insert(0, str(SCRIPTS))
        from unittest import mock
        from uaslib import local_source
        with mock.patch.dict(os.environ, self.env):
            return local_source.refusal(Path(folder))

    @unittest.skipUnless(os.name == "nt", "Windows path spellings")
    def test_network_and_device_spellings_are_refused(self):
        bs = "\\"
        long_ = bs * 2 + "?" + bs

        def unc(p, host="localhost"):
            return bs * 2 + host + bs + p[0] + "$" + p[2:]
        for sub in ("", ".claude", ".codex", ".ssh", "projects"):
            p = str(self.home / sub) if sub else str(self.home)
            for label, spelled in (("long", long_ + p), ("device", bs * 2 + "." + bs + p), ("unc", unc(p)),
                                   ("unc-127", unc(p, "127.0.0.1")),
                                   ("long-unc", long_ + "UNC" + bs + "localhost" + bs + p[0] + "$" + p[2:]),
                                   ("globalroot", long_ + "GLOBALROOT" + bs + "??" + bs + p),
                                   ("forward-unc", "//localhost/" + p[0] + "$" + p[2:].replace(bs, "/"))):
                with self.subTest(sub=sub, label=label):
                    why = self.refusal(spelled)
                    self.assertIsNotNone(why)
                    self.assertIn("network or device path", why)
        for label, spelled in (("long parent", long_ + str(self.tmp)), ("long root", long_ + "C:" + bs),
                               ("long Users", long_ + "C:" + bs + "Users")):
            with self.subTest(label=label):
                self.assertIn("network or device path", self.refusal(spelled))
        # through the CLI: nothing is copied, nothing to show
        for spelled in (long_ + str(self.home / ".claude"), long_ + str(self.home), unc(str(self.home / ".codex"))):
            if Path(spelled).is_dir():
                with self.subTest(cli=spelled):
                    self.assert_refused(spelled, "network or device path")

    def test_other_local_spellings_are_the_same_folder(self):
        bs = "\\"
        cases = []
        for sub in ("", ".claude", ".codex", ".ssh"):
            p = str(self.home / sub) if sub else str(self.home)
            name = os.path.basename(p)
            cases += [("upper", p.upper()), ("lower", p.lower()), ("dotdot", os.path.join(p, "..", name)),
                      ("forward", p.replace(bs, "/"))]
            if os.name == "nt":
                import ctypes
                buf = ctypes.create_unicode_buffer(600)
                ctypes.windll.kernel32.GetShortPathNameW(p, buf, 600)
                cases += [("short", buf.value), ("trailing dot", p + "."), ("trailing space", p + " ")]
            if sys.platform == "darwin":  # the firmlinked spelling of the data volume
                cases.append(("firmlink", "/System/Volumes/Data" + str(Path(p).resolve())))
        tested = 0
        for label, spelled in cases:
            if not Path(spelled).is_dir():  # e.g. another case on a case-sensitive file system
                continue
            tested += 1
            with self.subTest(label=label, spelled=spelled):
                self.assertIsNotNone(self.refusal(spelled))
        self.assertGreater(tested, 3)
        if os.name == "nt":  # the CLI as well
            self.assert_refused(str(self.home / ".claude").upper(), "keys, passwords, tokens or browser profiles")

    def test_identity_alone_decides_when_the_text_does_not_match(self):
        # a spelling the text comparison cannot see through (macOS letter case, a firmlink) is still the folder
        sys.path.insert(0, str(SCRIPTS))
        from unittest import mock
        from uaslib import local_source
        unseen = lambda path: [("?", "spelled", "otherwise", str(path))]  # noqa: E731
        with mock.patch.dict(os.environ, self.env), mock.patch.object(local_source, "_forms", unseen):
            self.assertIn("home folder", local_source.refusal(self.home))
            self.assertIn("home folder", local_source.refusal(self.home.parent))
            for rel in (".claude", ".codex", ".ssh", ".ssh/../.aws", ".config"):
                with self.subTest(rel=rel):
                    self.assertIn("keys, passwords", local_source.refusal(self.home / rel))
            self.assertIsNone(local_source.refusal(self.home / ".claude" / "skills" / "xl"))

    # review N2: other coding agents keep skills next to their tokens, as .claude and .codex do
    AGENTS = {".cursor/mcp.json": '{"mcpServers": {"x": {"env": {"API_KEY": "secret"}}}}',
              ".cursor/skills/cu/SKILL.md": "---\nname: cu\ndescription: d\n---\nx\n",
              ".gemini/oauth_creds.json": "{}", ".gemini/settings.json": "{}",
              ".gemini/skills/ge/SKILL.md": "---\nname: ge\ndescription: d\n---\nx\n",
              ".continue/config.json": "{}", ".continue/skills/co/SKILL.md": "---\nname: co\ndescription: d\n---\nx\n",
              ".codeium/windsurf/mcp_config.json": "{}",
              ".codeium/windsurf/skills/ws/SKILL.md": "---\nname: ws\ndescription: d\n---\nx\n",
              ".windsurf/skills/w2/SKILL.md": "---\nname: w2\ndescription: d\n---\nx\n",
              ".config/github-copilot/hosts.json": "{}", ".aider/oauth-keys.env": "KEY=x\n",
              ".aider/skills/ai/SKILL.md": "---\nname: ai\ndescription: d\n---\nx\n"}

    def test_other_agents_folders_are_refused(self):
        self.make_tree(self.home, self.AGENTS)
        for rel in (".cursor", ".gemini", ".continue", ".codeium", ".codeium/windsurf", ".windsurf",
                    ".config/github-copilot", ".aider"):
            with self.subTest(rel=rel):
                self.assert_refused(self.home / rel, "keys, passwords, tokens or browser profiles")
        holder = self.make_tree(self.tmp / "agents-backup", {})
        from tests.helpers import make_dir_link, remove_dir_link
        make_dir_link(holder / "cursor", self.home / ".cursor")  # a link to it is the folder itself
        self.addCleanup(remove_dir_link, holder / "cursor")
        self.assert_refused(holder / "cursor", "keys, passwords, tokens or browser profiles")

    def test_a_skill_inside_another_agents_folder_still_fetches(self):
        self.make_tree(self.home, self.AGENTS)
        for rel in (".cursor/skills/cu", ".gemini/skills/ge", ".continue/skills/co", ".codeium/windsurf/skills/ws",
                    ".windsurf/skills/w2", ".aider/skills/ai", ".codex/skills/cx"):
            with self.subTest(rel=rel):
                code, out = self.fetch(self.home / rel)
                self.assertEqual((code, out.get("kind")), (0, "skill"), out)

    # review N3: a search cut short never says "nothing here", and never lets a folder through
    def test_a_project_too_big_to_check_is_refused_honestly(self):
        files = {"node_modules/pkg%03d/f%d.js" % (i, j): "" for i in range(520) for j in range(10)}
        files["skills/x/SKILL.md"] = "---\nname: x\ndescription: d\n---\nHi\n"
        project = self.make_tree(self.tmp / "bigproj", files)
        why = self.refusal(project)
        self.assertIn("too big to check here", why)
        self.assertNotIn("Nothing in this folder", why)
        self.assertIsNone(self.refusal(project / "skills"))  # the way out the message names
        self.assert_refused(project, "too big to check here")

    def test_the_marker_search_skips_tool_folders_and_stops_honestly(self):
        sys.path.insert(0, str(SCRIPTS))
        from uaslib import local_source
        tools = {"%s/f%02d.txt" % (d, i): "" for d in ("node_modules", ".git", ".venv", "venv", "__pycache__")
                 for i in range(30)}
        root = self.make_tree(self.tmp / "proj", dict(tools, **{"skills/x/SKILL.md": "---\nname: x\n---\n"}))
        self.assertIs(local_source._holds_a_candidate(root, 20), True)  # the 150 tool files are not counted
        crowded = self.make_tree(self.tmp / "crowded", {"docs/f%02d.md" % i: "" for i in range(30)})
        self.assertIsNone(local_source._holds_a_candidate(crowded, 20))  # stopped early: not "no skill"
        from unittest import mock
        with mock.patch.dict(os.environ, self.env), \
                mock.patch.object(local_source, "_inside", return_value=(None, False)):
            self.assertIn("too big to check here", local_source.refusal(crowded, max_files=20))

    def test_a_private_file_linked_into_the_folder_is_found(self):
        skill = self.make_tree(self.tmp / "work" / "linked", {"SKILL.md": "---\nname: s\ndescription: d\n---\nx\n"})
        try:
            os.link(self.home / ".git-credentials", skill / "notes.txt")  # the same file under another name
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("hard links are not available here")
        self.assert_refused(skill, "keys, passwords, tokens or browser profiles")

    def test_a_clone_s_git_folder_is_neither_copied_nor_counted(self):
        # a download from GitHub never holds .git; a local clone's .git (history, maybe a token in its remote
        # address) is left out of the copy, so the checks do not count it either
        files = {".git/objects/%02d/o%02d" % (i, j): "" for i in range(10) for j in range(3)}
        files.update({".git/config": "[remote]\n", "SKILL.md": "---\nname: s\ndescription: d\n---\nx\n"})
        clone = self.make_tree(self.tmp / "clone", files)
        with self.subTest("counted"):
            sys.path.insert(0, str(SCRIPTS))
            from unittest import mock
            from uaslib import local_source
            with mock.patch.dict(os.environ, self.env):
                self.assertIsNone(local_source.refusal(clone, max_files=20))  # 33 entries under .git
        code, out = self.fetch(clone)
        self.assertEqual((code, out.get("kind"), out.get("rejected")), (0, "skill", []), out)
        copied = Path(out["files_dir"])
        self.assertTrue((copied / "SKILL.md").is_file())
        self.assertFalse((copied / ".git").exists())

    def test_this_repository_and_its_plugin_and_skill_folders_qualify(self):
        from unittest import mock
        from tests.helpers import ROOT, SKILL_DIR
        sys.path.insert(0, str(SCRIPTS))
        from uaslib import local_source
        with mock.patch.dict(os.environ, self.env):  # checked without copying the repository
            for folder in (ROOT, ROOT / "plugins" / "ultimate-ai-skill", SKILL_DIR):
                with self.subTest(folder=folder):
                    self.assertIsNone(local_source.refusal(folder))

    def test_real_skill_plugin_and_marketplace_folders_still_fetch(self):
        skill = "---\nname: s\ndescription: d\n---\nx\n"
        cases = {
            "skill": {"SKILL.md": skill},
            "plugin": {".claude-plugin/plugin.json": '{"name": "p"}', "skills/s/SKILL.md": skill},
            "codex-plugin": {".codex-plugin/plugin.json": '{"name": "p"}'},
            "marketplace": {".claude-plugin/marketplace.json": '{"name": "m", "plugins": []}'},
            "codex-marketplace": {".agents/plugins/marketplace.json": '{"name": "m", "plugins": []}'},
            "collection": {"README.md": "# list\n", "skills/a/SKILL.md": skill, "skills/b/SKILL.md": skill},
            "deep-collection": {"plugins/p/skills/s/SKILL.md": skill},
        }
        for name, files in cases.items():
            with self.subTest(name=name):
                code, out = self.fetch(self.make_tree(self.tmp / "work" / name, files))
                self.assertEqual(code, 0, out)
                self.assertTrue(out["quarantine_id"])
        # the installed copy, as "List and uninstall" fetches it to compare its tree hash
        code, out = self.fetch(self.home / ".claude" / "skills" / "xl")
        self.assertEqual((code, out.get("kind")), (0, "skill"), out)

    def test_the_rule_in_one_place(self):
        sys.path.insert(0, str(SCRIPTS))
        from unittest import mock
        from uaslib import local_source
        with mock.patch.dict(os.environ, self.env):
            self.assertIn("home folder", local_source.refusal(Path(self.tmp.anchor)))  # a file-system root
            self.assertIsNone(local_source.refusal(self.home / ".claude" / "skills" / "xl"))
            names = {p[-1] for _base, p in local_source.SECRET_PLACES}
            for name in (".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", "gcloud", "gh", ".git-credentials",
                         ".netrc", ".npmrc", ".pypirc", ".pgpass", ".credentials.json", "auth.json", "Keychains",
                         "Credentials", "Protect", "Vault", "keyrings", ".password-store", ".mozilla"):
                self.assertIn(name, names)


if __name__ == "__main__":
    unittest.main()
