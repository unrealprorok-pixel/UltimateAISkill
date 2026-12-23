import errno
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS, ledger_lock_code, ledger_locked_elsewhere

sys.path.insert(0, str(SCRIPTS))
from uaslib import ledger as ledger_mod  # noqa: E402
from uaslib.ledger import InstallError, Ledger, LedgerEntry  # noqa: E402

HASH = "a" * 64


class _Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.home = self.tmp / "home"
        self.home.mkdir()
        patcher = mock.patch.dict(os.environ, {"UAS_HOME": str(self.tmp / "uas"),
                                               "UAS_USER_HOME": str(self.home)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.path = self.tmp / "uas" / "installed.json"

    def entry(self, name="xl", targets=None, **kw):
        if targets is None:
            targets = [{"app": "claude", "scope": "user",
                        "path": str(self.home / ".claude" / "skills" / name),
                        "installed_at": "2026-12-01T00:00:00Z"}]
        targets = [t if "real_path" in t or not isinstance(t, dict) else dict(t, real_path=t.get("path"))
                   for t in targets]
        fields = dict(name=name, kind="skill", source="https://github.com/o/r/tree/%s" % ("1" * 40),
                      repo="o/r", sha="1" * 40, subpath="", tree_hash=HASH, patches=[],
                      verdict="green", override_red=None, installed_at="2026-12-01T00:00:00Z",
                      targets=targets)
        fields.update(kw)
        return LedgerEntry(**fields)

    def write_raw(self, obj):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = obj if isinstance(obj, str) else json.dumps(obj)
        self.path.write_text(text, encoding="utf-8")
        return self.path.read_bytes()

    def assert_corrupt(self, obj):
        before = self.write_raw(obj)
        L = Ledger(self.path)
        for call in (L.entries, lambda: L.get("xl"), lambda: L.upsert(self.entry("other")),
                     lambda: L.remove("xl")):
            with self.assertRaises(InstallError) as e:
                call()
            self.assertEqual(e.exception.code, "ledger_corrupt")
        self.assertEqual(self.path.read_bytes(), before)  # never overwritten

    def raw_entry(self, **kw):
        return json.loads(json.dumps({**self.entry().__dict__, **kw}))


class LedgerBasicsTest(_Base):
    def test_missing_file_is_empty_and_not_created(self):
        L = Ledger(self.path)
        self.assertEqual(L.entries(), [])
        self.assertIsNone(L.get("xl"))
        self.assertFalse(self.path.exists())

    def test_upsert_get_remove_roundtrip(self):
        L = Ledger(self.path)
        e = self.entry()
        L.upsert(e)
        again = Ledger(self.path)
        self.assertEqual(again.get("xl"), e)
        self.assertEqual([x.name for x in again.entries()], ["xl"])
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], 1)
        self.assertIsInstance(data["entries"][0]["targets"][0]["path"], str)
        again.remove("xl")
        self.assertEqual(Ledger(self.path).entries(), [])

    def test_upsert_replaces_entry_of_same_name(self):
        L = Ledger(self.path)
        L.upsert(self.entry())
        L.upsert(self.entry(verdict="yellow"))
        self.assertEqual([(x.name, x.verdict) for x in L.entries()], [("xl", "yellow")])

    def test_remove_unknown_name_is_noop(self):
        L = Ledger(self.path)
        L.upsert(self.entry())
        L.remove("nope")
        self.assertEqual(len(L.entries()), 1)

    def test_write_is_atomic_tmp_then_replace(self):
        L = Ledger(self.path)
        L.upsert(self.entry())
        before = self.path.read_bytes()
        with mock.patch.object(ledger_mod.os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                L.upsert(self.entry("second"))
        self.assertEqual(self.path.read_bytes(), before)
        # no temporary file is left; the lock file (issue #21) stays, empty
        self.assertEqual(sorted(p.name for p in self.path.parent.iterdir()), ["installed.json", "installed.json.lock"])

    def test_paths_with_spaces_and_cyrillic(self):
        home = self.tmp / "Иван Петров"
        home.mkdir()
        uas = home / ".ultimateaiskill"
        with mock.patch.dict(os.environ, {"UAS_HOME": str(uas), "UAS_USER_HOME": str(home)}):
            path = uas / "installed.json"
            e = self.entry(targets=[{"app": "codex", "scope": "user",
                                     "path": str(home / ".agents" / "skills" / "xl"),
                                     "installed_at": "2026-12-01T00:00:00Z"}],
                           override_red="понимаю риск")
            Ledger(path).upsert(e)
            self.assertEqual(Ledger(path).get("xl"), e)
            self.assertIn("Иван Петров", path.read_text(encoding="utf-8"))

    def test_project_scope_layout_is_accepted(self):
        proj = self.tmp / "my project"
        e = self.entry(targets=[
            {"app": "claude", "scope": "project", "path": str(proj / ".claude" / "skills" / "xl"),
             "installed_at": "2026-12-01T00:00:00Z"},
            {"app": "codex", "scope": "project", "path": str(proj / ".agents" / "skills" / "xl"),
             "installed_at": "2026-12-01T00:00:00Z"}])
        L = Ledger(self.path)
        L.upsert(e)
        self.assertEqual(Ledger(self.path).get("xl"), e)

    def test_upsert_validates_the_new_entry(self):
        L = Ledger(self.path)
        bad = self.entry(targets=[{"app": "claude", "scope": "user", "path": str(self.tmp / "victim"),
                                   "installed_at": "x"}])
        with self.assertRaises(InstallError) as e:
            L.upsert(bad)
        self.assertEqual(e.exception.code, "ledger_corrupt")
        self.assertFalse(self.path.exists())


class LedgerCorruptTest(_Base):
    def test_invalid_json(self):
        self.assert_corrupt("{not json")

    def test_not_utf8(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b"\xff\xfe{")
        before = self.path.read_bytes()
        with self.assertRaises(InstallError) as e:
            Ledger(self.path).entries()
        self.assertEqual(e.exception.code, "ledger_corrupt")
        self.assertEqual(self.path.read_bytes(), before)

    def test_wrong_root_shapes(self):
        for obj in ([], {"version": 1}, {"version": 1, "entries": {}}, {"version": 2, "entries": []},
                    {"version": 1, "entries": [1]}):
            with self.subTest(obj=obj):
                self.assert_corrupt(obj)

    def test_missing_or_mistyped_fields(self):
        good = self.raw_entry()
        cases = []
        for key in good:
            broken = dict(good)
            del broken[key]
            cases.append(broken)
        cases += [dict(good, extra=1), dict(good, targets="x"), dict(good, tree_hash=5),
                  dict(good, verdict="purple"), dict(good, patches={}), dict(good, override_red=3),
                  dict(good, targets=[]), dict(good, targets=[{"app": "claude"}])]
        for broken in cases:
            with self.subTest(keys=sorted(broken)):
                self.assert_corrupt({"version": 1, "entries": [broken]})

    def test_bad_names_and_duplicates(self):
        for name in ("XL", "..", "a/b", "x" * 65, "xl\n", "", "con"):
            with self.subTest(name=name):
                self.assert_corrupt({"version": 1, "entries": [self.raw_entry(name=name)]})
        self.assert_corrupt({"version": 1, "entries": [self.raw_entry(), self.raw_entry()]})

    def test_tampered_paths(self):
        victim = self.tmp / "victim"
        skills = self.home / ".claude" / "skills"
        bad_targets = [
            {"app": "claude", "scope": "user", "path": str(victim)},                 # outside
            {"app": "claude", "scope": "user", "path": str(skills / "other")},       # other name
            {"app": "claude", "scope": "user", "path": str(skills / ".." / "xl")},   # dot-dot
            {"app": "claude", "scope": "user", "path": str(skills)},                 # the dir itself
            {"app": "codex", "scope": "user", "path": str(skills / "xl")},           # wrong app dir
            {"app": "claude", "scope": "user", "path": "relative/.claude/skills/xl"},
            {"app": "claude", "scope": "user", "path": str(self.tmp / "elsewhere" / ".claude" / "skills" / "xl")},
            {"app": "claude", "scope": "project", "path": str(victim / ".claude" / "other" / "xl")},
            {"app": "codex", "scope": "project", "path": str(victim / ".claude" / "skills" / "xl")},
            {"app": "cursor", "scope": "user", "path": str(skills / "xl")},
            {"app": "claude", "scope": "global", "path": str(skills / "xl")},
            {"app": "claude", "scope": "user", "path": None},
            {"app": "claude", "scope": "user", "path": str(skills / "xl"), "real_path": "relative/xl"},
            {"app": "claude", "scope": "user", "path": str(skills / "xl"), "real_path": None},
            {"app": "claude", "scope": "user", "path": str(skills / "xl"), "real_path": str(skills / ".." / "xl")},
        ]
        for t in bad_targets:
            t = dict({"real_path": t["path"]}, **t, installed_at="2026-12-01T00:00:00Z")
            with self.subTest(target=t):
                self.assert_corrupt({"version": 1, "entries": [self.raw_entry(targets=[t])]})

    def test_ledger_file_that_is_a_link_is_refused(self):
        real = self.tmp / "real.json"
        real.write_text(json.dumps({"version": 1, "entries": []}), encoding="utf-8")
        self.path.parent.mkdir(parents=True)
        try:
            os.symlink(str(real), str(self.path))
        except (OSError, NotImplementedError) as e:
            self.skipTest("cannot create a file symlink here: %s" % e)
        with self.assertRaises(InstallError) as e:
            Ledger(self.path).upsert(self.entry())
        self.assertEqual(e.exception.code, "unsafe_path")
        self.assertEqual(json.loads(real.read_text(encoding="utf-8")), {"version": 1, "entries": []})



class LedgerLinkedFoldersTest(_Base):
    """R25a: the app and skills folders may be the user's own links; paths are checked resolved."""

    def link(self, at, to):
        from tests.helpers import make_dir_link, remove_dir_link
        Path(at).parent.mkdir(parents=True, exist_ok=True)
        make_dir_link(at, to)
        self.addCleanup(remove_dir_link, at)

    def test_linked_app_folder_is_not_corrupt(self):
        dot = self.tmp / "dotfiles" / "claude"
        (dot / "skills").mkdir(parents=True)
        self.link(self.home / ".claude", dot)
        e = self.entry()
        Ledger(self.path).upsert(e)
        self.assertEqual(Ledger(self.path).get("xl"), e)

    def test_other_spelling_of_the_same_skills_folder_is_accepted(self):
        alias = self.tmp / "alias-home"
        self.link(alias, self.home)  # e.g. an 8.3 short name or a linked profile folder
        e = self.entry(targets=[{"app": "claude", "scope": "user",
                                 "path": str(alias / ".claude" / "skills" / "xl"),
                                 "installed_at": "2026-12-01T00:00:00Z"}])
        Ledger(self.path).upsert(e)
        self.assertEqual(Ledger(self.path).get("xl"), e)

    def test_path_resolving_outside_the_skills_folder_is_corrupt(self):
        victim = self.tmp / "victim"
        (victim / "skills").mkdir(parents=True)
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        self.link(elsewhere / ".claude", victim)  # right layout, but it leads to another folder
        t = {"app": "claude", "scope": "user", "path": str(elsewhere / ".claude" / "skills" / "xl"),
             "real_path": str(victim / "skills" / "xl"), "installed_at": "2026-12-01T00:00:00Z"}
        self.assert_corrupt({"version": 1, "entries": [self.raw_entry(targets=[t])]})


_HOLDER = r"""
import os, sys, time
sys.path.insert(0, sys.argv[1])
from uaslib.ledger import Ledger
lock = Ledger(sys.argv[2]).locked()
lock.__enter__()
print("locked", flush=True)
sys.stdin.read()  # held until the test closes stdin or kills this process
os._exit(0)  # never released by our code: only the system frees it
"""


class LedgerLockTest(_Base):
    """Issue #21: an install or removal holds the ledger's lock, so parallel runs do not lose each
    other's entries; a lock left by a run that died never blocks, and waiting has an end."""

    def holder(self):
        proc = subprocess.Popen([sys.executable, "-B", "-c", _HOLDER, str(SCRIPTS), str(self.path)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

        def stop():
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdin.close()
            proc.stdout.close()

        self.addCleanup(stop)
        self.assertEqual(proc.stdout.readline().strip(), b"locked")
        return proc

    def test_a_second_holder_waits_then_gives_up(self):
        with ledger_locked_elsewhere(self.path):
            start = time.monotonic()
            with self.assertRaises(InstallError) as e:
                with Ledger(self.path, lock_wait=0.3).locked():
                    pass
            self.assertGreaterEqual(time.monotonic() - start, 0.25)
        self.assertEqual(e.exception.code, "ledger_busy")
        with Ledger(self.path, lock_wait=0).locked():  # free again once the first one is done
            pass

    def test_the_lock_is_reentrant_within_a_thread_for_any_ledger_of_the_file(self):
        # review: a second Ledger of the same file in the same thread re-enters instead of waiting 60 s
        L = Ledger(self.path, lock_wait=0)
        with L.locked():
            with L.locked():
                Ledger(self.path, lock_wait=0).upsert(self.entry())
            with Ledger(Path(str(self.path.parent) + os.sep + "." + os.sep + self.path.name), lock_wait=0).locked():
                Ledger(self.path, lock_wait=0).remove("xl")
            self.assertEqual(ledger_lock_code(self.path), "ledger_busy")  # other threads still wait
        self.assertIsNone(ledger_lock_code(self.path))
        self.assertEqual(L.entries(), [])
        self.assertEqual(ledger_mod._HOLDERS, {})

    def test_upsert_and_remove_take_the_lock(self):
        Ledger(self.path).upsert(self.entry())
        before = self.path.read_bytes()
        with ledger_locked_elsewhere(self.path):
            for call in (lambda L: L.upsert(self.entry("other")), lambda L: L.remove("xl")):
                with self.assertRaises(InstallError) as e:
                    call(Ledger(self.path, lock_wait=0))
                self.assertEqual(e.exception.code, "ledger_busy")
        self.assertEqual(self.path.read_bytes(), before)

    def test_a_remove_with_nothing_recorded_creates_nothing(self):
        Ledger(self.path).remove("xl")
        self.assertFalse(self.path.parent.exists())

    def test_a_lock_file_that_cannot_be_opened_is_refused_clearly(self):
        # review: not a raw PermissionError ("the install failed and was undone")
        lock = self.path.with_name("installed.json.lock")
        lock.mkdir(parents=True)  # a folder where the lock file goes
        with self.assertRaises(InstallError) as e:
            Ledger(self.path).upsert(self.entry())
        self.assertEqual(e.exception.code, "ledger_unavailable")
        self.assertIn("installed.json.lock", e.exception.message)
        lock.rmdir()
        with mock.patch.object(ledger_mod.Path, "mkdir", side_effect=PermissionError(13, "read-only")):
            with self.assertRaises(InstallError) as e:
                Ledger(self.tmp / "read-only" / "installed.json").upsert(self.entry())
        # full run of 1.1.2 (Codex, 5.9 and 5.10): a removal in its sandbox said only that the lock file cannot be opened
        self.assertEqual(e.exception.code, "no_write_access")
        for words in ("same command again", "permission", "UAS_HOME"):
            self.assertIn(words, e.exception.message)
        self.assertEqual(ledger_mod._HOLDERS, {})

    def test_a_leftover_lock_file_does_not_block(self):
        lock = self.path.with_name("installed.json.lock")
        lock.parent.mkdir(parents=True)
        lock.write_text("12345 2026-01-01T00:00:00Z\n", encoding="utf-8")  # left behind by an old run
        L = Ledger(self.path, lock_wait=0)
        with L.locked():
            pass
        L.upsert(self.entry())
        self.assertEqual([e.name for e in L.entries()], ["xl"])

    def test_a_live_holder_in_another_process_blocks_and_a_killed_one_does_not(self):
        proc = self.holder()
        with self.assertRaises(InstallError) as e:
            Ledger(self.path, lock_wait=0.3).upsert(self.entry())
        self.assertEqual(e.exception.code, "ledger_busy")
        self.assertFalse(self.path.exists())
        proc.kill()  # the holder dies without releasing anything
        proc.wait()
        Ledger(self.path, lock_wait=10).upsert(self.entry())
        self.assertEqual([x.name for x in Ledger(self.path).entries()], ["xl"])

    def test_parallel_upserts_keep_every_entry(self):
        # without the lock the second writer reads the ledger before the first one saves, and its save
        # drops the first one's entry
        real_save, loaded = Ledger._save, threading.Event()

        def slow_save(ledger, entries):
            loaded.set()
            time.sleep(0.3)
            return real_save(ledger, entries)

        def second():
            loaded.wait(5)
            Ledger(self.path).upsert(self.entry("second"))

        with mock.patch.object(Ledger, "_save", slow_save):
            t = threading.Thread(target=second)
            t.start()
            Ledger(self.path).upsert(self.entry("first"))
            t.join(10)
        self.assertEqual(sorted(e.name for e in Ledger(self.path).entries()), ["first", "second"])

    def test_a_lock_file_that_is_a_link_is_refused(self):
        self.path.parent.mkdir(parents=True)
        lock = self.path.with_name("installed.json.lock")
        target = self.tmp / "elsewhere.txt"
        target.write_text("keep", encoding="utf-8")
        try:
            os.symlink(str(target), str(lock))
        except (OSError, NotImplementedError) as e:
            self.skipTest("cannot create a file symlink here: %s" % e)
        with self.assertRaises(InstallError) as e:
            with Ledger(self.path).locked():
                pass
        self.assertEqual(e.exception.code, "unsafe_path")
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_a_file_system_without_locks_works_as_before(self):
        with mock.patch.object(ledger_mod, "_lock_file", side_effect=OSError(errno.ENOLCK, "no locks")):
            L = Ledger(self.path, lock_wait=0)
            L.upsert(self.entry())
            self.assertEqual([e.name for e in L.entries()], ["xl"])


class LedgerLoadEdgeTest(_Base):
    """Fix round 1, M2: odd files are ledger_corrupt (never an internal error) and stay unchanged."""

    def test_deeply_nested_json(self):
        self.assert_corrupt('{"version": 1, "entries": ' + "[" * 200000 + "]" * 200000 + "}")

    def test_version_must_be_the_integer_one(self):
        for text in ('{"version": true, "entries": []}', '{"version": 1.0, "entries": []}',
                     '{"version": "1", "entries": []}', '{"version": NaN, "entries": []}'):
            with self.subTest(text=text):
                self.assert_corrupt(text)

    def test_oversized_file(self):
        good = json.dumps({"version": 1, "entries": [self.raw_entry()]})
        with mock.patch.object(ledger_mod, "_MAX_BYTES", len(good) - 1):
            self.assert_corrupt(good)
        with mock.patch.object(ledger_mod, "_MAX_BYTES", len(good)):
            self.assertEqual([e.name for e in Ledger(self.path).entries()], ["xl"])

    def test_cap_is_ten_megabytes(self):
        self.assertEqual(ledger_mod._MAX_BYTES, 10 * 1024 * 1024)


class LedgerWriteRetryTest(_Base):
    """Review F4: on Windows the write that replaces installed.json fails while anything (``list``, a parallel
    ``clean``, an antivirus) has the file open; the write tries again, with the delays of safefs.rename."""

    def test_a_reader_that_lets_go_in_a_moment_does_not_fail_the_write(self):
        L = Ledger(self.path)
        L.upsert(self.entry("first"))
        reader = open(self.path, "rb")  # what `list` does for a moment
        timer = threading.Timer(0.15, reader.close)
        timer.start()
        self.addCleanup(timer.cancel)
        self.addCleanup(reader.close)
        L.upsert(self.entry("second"))
        timer.join()
        self.assertEqual([e.name for e in L.entries()], ["first", "second"])
        self.assertEqual([p.name for p in self.path.parent.iterdir() if p.name.endswith(".tmp")], [])

    def test_the_replace_is_tried_again_on_a_permission_error_only(self):
        real = os.replace
        calls = []

        def flaky(src, dst):
            calls.append(src)
            if len(calls) < 3:
                raise PermissionError(13, "Access is denied")
            return real(src, dst)
        L = Ledger(self.path)
        with mock.patch.object(ledger_mod.os, "replace", side_effect=flaky), \
                mock.patch.object(ledger_mod.safefs.time, "sleep") as slept:
            L.upsert(self.entry())
        self.assertEqual(len(calls), 3)
        self.assertEqual([c.args[0] for c in slept.call_args_list], [0.05, 0.2])
        self.assertEqual([e.name for e in L.entries()], ["xl"])

    def test_a_lasting_permission_error_fails_and_leaves_no_temporary_file(self):
        L = Ledger(self.path)
        L.upsert(self.entry("first"))
        before = self.path.read_bytes()
        with mock.patch.object(ledger_mod.os, "replace", side_effect=PermissionError(13, "Access is denied")), \
                mock.patch.object(ledger_mod.safefs.time, "sleep") as slept:
            with self.assertRaises(PermissionError):
                L.upsert(self.entry("second"))
        self.assertEqual(len(slept.call_args_list), 3)  # three more tries, then the error
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual([p.name for p in self.path.parent.iterdir() if p.name.endswith(".tmp")], [])

    def test_other_errors_are_not_retried(self):
        L = Ledger(self.path)
        with mock.patch.object(ledger_mod.os, "replace", side_effect=OSError(28, "No space left")), \
                mock.patch.object(ledger_mod.safefs.time, "sleep") as slept:
            with self.assertRaises(OSError):
                L.upsert(self.entry())
        slept.assert_not_called()


if __name__ == "__main__":
    unittest.main()
