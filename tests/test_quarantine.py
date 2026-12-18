import os
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS, make_tar, make_tree

sys.path.insert(0, str(SCRIPTS))
from uaslib.models import Finding, RepoRef, Severity  # noqa: E402
from uaslib.quarantine import (  # noqa: E402
    Limits, QuarantineMeta, copy_local, files_dir, load_meta, new_quarantine,
    safe_extract_tar, save_meta, tree_hash,
)


def can_symlink():
    with tempfile.TemporaryDirectory() as d:
        try:
            os.symlink(str(Path(d) / "a"), str(Path(d) / "b"))
            return True
        except (OSError, NotImplementedError):
            return False


class QuarantineBase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.dest = self.tmp / "dest"
        self.dest.mkdir()
        self._old = os.environ.get("UAS_HOME")
        os.environ["UAS_HOME"] = str(self.tmp / "home")
        self.addCleanup(self._restore)

    def _restore(self):
        if self._old is None:
            os.environ.pop("UAS_HOME", None)
        else:
            os.environ["UAS_HOME"] = self._old


class ExtractTests(QuarantineBase):
    def test_rejects_traversal_absolute_links_devices(self):
        data = make_tar({"r/../../evil": b"x", "/abs": b"x", "r/ok.md": b"hi"},
                        symlinks={"r/ln": "/etc/passwd"},
                        hardlinks={"r/hl": "r/ok.md"}, fifo=["r/p"])
        rej = safe_extract_tar(data, self.dest)
        self.assertEqual({r["reason"] for r in rej},
                         {"traversal", "absolute", "link", "special"})
        self.assertTrue((self.dest / "ok.md").exists())
        self.assertFalse((self.tmp / "evil").exists())

    def test_windows_drive_and_backslash_absolute(self):
        rej = safe_extract_tar(make_tar({"C:/x": b"x", "\\\\srv\\s": b"x"}), self.dest)
        self.assertEqual([r["reason"] for r in rej], ["absolute", "absolute"])

    def test_windows_reserved_names_rejected(self):
        rej = safe_extract_tar(make_tar({"r/CON.md": b"x", "r/a:b.txt": b"x"}), self.dest)
        self.assertEqual([r["reason"] for r in rej], ["windows_name", "windows_name"])

    def test_windows_trailing_dot_and_control(self):
        rej = safe_extract_tar(
            make_tar({"r/a.": b"x", "r/b ": b"x", "r/c\x01": b"x", "r/lpt1": b"x"}),
            self.dest)
        self.assertEqual([r["reason"] for r in rej], ["windows_name"] * 4)

    def test_oversize_file_rejected_not_skipped_silently(self):
        rej = safe_extract_tar(make_tar({"r/big.bin": b"0" * 11}), self.dest,
                               limits=Limits(max_file_bytes=10))
        self.assertEqual(rej, [{"name": "r/big.bin", "reason": "oversize"}])
        self.assertFalse((self.dest / "big.bin").exists())

    def test_too_many_files_and_total_size(self):
        data = make_tar({"r/a": b"1", "r/b": b"1", "r/c": b"1"})
        rej = safe_extract_tar(data, self.dest, limits=Limits(max_files=2))
        self.assertEqual(rej, [{"name": "r/c", "reason": "too_many_files"}])
        d2 = self.tmp / "d2"
        d2.mkdir()
        rej = safe_extract_tar(make_tar({"r/a": b"123", "r/b": b"456"}), d2,
                               limits=Limits(max_total_bytes=4))
        self.assertEqual(rej, [{"name": "r/b", "reason": "total_size"}])

    def test_subpath_only_and_github_prefix_stripped(self):
        data = make_tar({"repo-abc123/skills/pdf/SKILL.md": b"x",
                         "repo-abc123/other.md": b"y"})
        safe_extract_tar(data, self.dest, subpath="skills/pdf")
        self.assertEqual(sorted(p.name for p in self.dest.rglob("*")), ["SKILL.md"])

    def test_nested_dirs_created(self):
        rej = safe_extract_tar(make_tar({"r/a/b/c.txt": b"x"}), self.dest)
        self.assertEqual(rej, [])
        self.assertEqual((self.dest / "a" / "b" / "c.txt").read_bytes(), b"x")


class CollisionTests(QuarantineBase):
    """Names one file system treats as the same are rejected, never merged, overwritten or crashed on."""

    def extract(self, files):
        dest = Path(tempfile.mkdtemp(dir=self.tmp))
        rej = safe_extract_tar(make_tar(files), dest)
        return {(r["name"], r["reason"]) for r in rej}, dest

    def test_folder_then_file_case_twin(self):
        got, dest = self.extract({"r/s/A/x.md": b"x", "r/s/a": b"y"})
        self.assertEqual(got, {("r/s/a", "collision")})
        self.assertEqual((dest / "s" / "A" / "x.md").read_bytes(), b"x")

    def test_file_then_folder(self):
        got, _ = self.extract({"r/s/a": b"y", "r/s/a/x.md": b"x"})
        self.assertEqual(got, {("r/s/a/x.md", "collision")})

    def test_case_twins(self):
        got, dest = self.extract({"r/A.md": b"1", "r/a.md": b"2"})
        self.assertEqual(got, {("r/a.md", "collision")})
        self.assertEqual(sorted(p.name for p in dest.iterdir()), ["A.md"])

    def test_folder_case_merge_keeps_both_files(self):
        got, dest = self.extract({"r/D/x.md": b"1", "r/d/y.md": b"2"})
        self.assertEqual(got, set())
        self.assertEqual(len([p for p in dest.rglob("*") if p.is_file()]), 2)

    def test_more_reserved_windows_names(self):
        got, _ = self.extract({"r/CONIN$": b"x", "r/conout$.md": b"x", "r/COM¹.md": b"x",
                               "r/lpt³": b"x", "r/LPT².txt": b"x"})
        self.assertEqual({why for _, why in got}, {"windows_name"})
        self.assertEqual(len(got), 5)

    def test_name_too_long_is_rejected_not_raised(self):
        got, _ = self.extract({"r/" + "n" * 300 + ".md": b"x", "r/ok.md": b"y"})
        self.assertEqual(got, {("r/" + "n" * 300 + ".md", "bad_path")})


class PathProblemTests(QuarantineBase):
    """Review fix round 3 (F1): what the file system or the raw client refuses is known before writing."""

    def test_controls_lengths_and_budget(self):
        from uaslib import quarantine as q
        cases = {"a/x\x7f.md": "bad_path", "a/x\x85.md": "bad_path", "a/x\x9f": "bad_path",
                 "a/" + "n" * 256: "bad_path", "a/" + "\u00e9" * 128: "bad_path",
                 "a/" + "n" * 255: None, "a/" + "\u00e9" * 127: None, "a/tab\there.md": "windows_name",
                 "/".join(["e" * 100] * 10) + "/f.md": "bad_path", "a/../b": "traversal", "a\\b": "bad_path",
                 "a//b": "bad_path", "a/CON": "windows_name", "a/b.md": None}
        for rel, want in cases.items():
            self.assertEqual(q.path_problem(rel), want, repr(rel[:40]))
        self.assertEqual(q.path_problem("x.md", full="r/" * 500 + "x.md"), "bad_path")
        self.assertEqual(q.path_problem("d" * 50 + "/f.md", budget=40), "too_long")  # 1.0.2
        self.assertIsNone(q.path_problem("d/f.md", budget=40))

    def test_windows_budget(self):
        from unittest import mock
        from uaslib import quarantine as q
        with mock.patch.object(q, "_WINDOWS", False):
            self.assertIsNone(q.path_budget(self.dest))
            self.assertIsNone(q.path_budget())
        with mock.patch.object(q, "_WINDOWS", True):
            here = q.path_budget(self.dest)
            self.assertEqual(here, 247 - len(str(self.dest.resolve())) - 1)
            # the quick check predicts the longest quarantine folder, so it is never more lenient
            predicted = q.path_budget()
            self.assertEqual(predicted, 247 - len(str((q._qroot() / ("x" * 49) / "files").resolve())) - 1)

    def test_tar_rejects_before_writing(self):
        from unittest import mock
        from uaslib import quarantine as q
        rej = safe_extract_tar(make_tar({"r/x\x7f.md": b"x", "r/" + "n" * 300 + ".md": b"x", "r/ok.md": b"y"}),
                               self.dest)
        self.assertEqual(sorted(r["reason"] for r in rej), ["bad_path", "bad_path"])
        d2 = self.tmp / "d2"
        with mock.patch.object(q, "_WINDOWS", True):
            long_rel = "/".join(["d" * 50] * 4) + "/" + "f" * 30 + ".md"
            rej = safe_extract_tar(make_tar({"r/" + long_rel: b"x", "r/ok.md": b"y"}), d2)
        self.assertEqual(rej, [{"name": "r/" + long_rel, "reason": "too_long"}])  # 1.0.2
        self.assertEqual(sorted(p.name for p in d2.rglob("*") if p.is_file()), ["ok.md"])


class HashTests(QuarantineBase):
    def test_tree_hash_stable_and_content_sensitive(self):
        a = make_tree(self.tmp / "a", {"x.md": "1", "d/y.md": "2"})
        b = make_tree(self.tmp / "b", {"d/y.md": "2", "x.md": "1"})
        (b / "empty").mkdir()
        self.assertEqual(tree_hash(a), tree_hash(b))
        (b / "x.md").write_text("changed", encoding="utf-8")
        self.assertNotEqual(tree_hash(a), tree_hash(b))
        c = make_tree(self.tmp / "c", {"z.md": "1", "d/y.md": "2"})
        self.assertNotEqual(tree_hash(a), tree_hash(c))


class CopyLocalTests(QuarantineBase):
    def test_copy_regular_and_limits(self):
        src = make_tree(self.tmp / "src", {"a.md": "hi", "d/b.md": "yo", "CON.md": "x",
                                           "big": "0" * 20})
        rej = copy_local(src, self.dest, limits=Limits(max_file_bytes=10))
        self.assertEqual({(r["name"], r["reason"]) for r in rej},
                         {("CON.md", "windows_name"), ("big", "oversize")})
        self.assertEqual((self.dest / "d" / "b.md").read_text(encoding="utf-8"), "yo")

    def test_copy_local_rejects_paths_over_the_budget(self):
        # fix round 4: a path too long for the destination is a rejection, not a crash on writing
        from unittest import mock
        from uaslib import quarantine as q
        src = make_tree(self.tmp / "src", {"a.md": "hi", "d/b.md": "yo", "d/a-long-file-name.md": "x",
                                           "a-long-folder-name/c.md": "x", "x\x7f.md": "x"})
        with mock.patch.object(q, "path_budget", return_value=12) as budget:
            rej = copy_local(src, self.dest)
        budget.assert_called_once_with(self.dest.resolve())
        self.assertEqual({(r["name"], r["reason"]) for r in rej},
                         {("d/a-long-file-name.md", "too_long"), ("a-long-folder-name", "too_long"),
                          ("x\x7f.md", "bad_path")})  # 1.0.2: too long for Windows here, a reason of its own
        self.assertEqual(sorted(p.relative_to(self.dest).as_posix() for p in self.dest.rglob("*")),
                         ["a.md", "d", "d/b.md"])

    @unittest.skipUnless(can_symlink(), "symlinks unavailable")
    def test_copy_local_skips_symlinks(self):
        src = make_tree(self.tmp / "src", {"a.md": "hi"})
        outside = make_tree(self.tmp / "outside", {"s.txt": "secret"})
        os.symlink(str(outside / "s.txt"), str(src / "ln"))
        os.symlink(str(outside), str(src / "dlink"), target_is_directory=True)
        rej = copy_local(src, self.dest)
        self.assertEqual({(r["name"], r["reason"]) for r in rej},
                         {("ln", "link"), ("dlink", "link")})
        self.assertEqual(sorted(p.name for p in self.dest.rglob("*")), ["a.md"])


class MetaTests(QuarantineBase):
    def test_new_quarantine_and_files_dir(self):
        qid, files = new_quarantine("Owner/My Repo__X")
        self.assertRegex(qid, r"^owner-my-repo-x-[0-9a-f]{8}$")
        self.assertTrue(files.is_dir())
        self.assertEqual(files, files_dir(qid))
        self.assertEqual(files.parent.parent.name, "quarantine")
        long_id, _ = new_quarantine("a" * 100)
        self.assertEqual(len(long_id), 40 + 1 + 8)

    def test_files_dir_rejects_bad_ids(self):
        for bad in ("../x", "a/b", "A", "", "a b", "..", "a\\b"):
            with self.assertRaises(ValueError):
                files_dir(bad)

    def test_meta_roundtrip(self):
        qid, _ = new_quarantine("x")
        meta = QuarantineMeta(
            id=qid, source="o/r", kind="skill", repo=RepoRef("o", "r", "main", "s"),
            sha="abc", subpath="s", official=False, tree_hash="h", fetched_at="t",
            rejected=[{"name": "n", "reason": "link"}], patches=[{"p": 1}],
            meta_findings=[Finding("UAS-X-001", Severity.HIGH, "cat", "msg", "f", 3, "ev")],
            agent_raise={"a": 1})
        save_meta(qid, meta)
        self.assertEqual(load_meta(qid), meta)
        meta2 = QuarantineMeta(id=qid, source="p", kind="local", repo=None, sha=None,
                               subpath="", official=False, tree_hash="h", fetched_at="t",
                               rejected=[], patches=[], meta_findings=[], agent_raise=None)
        save_meta(qid, meta2)
        self.assertEqual(load_meta(qid), meta2)


if __name__ == "__main__":
    unittest.main()
