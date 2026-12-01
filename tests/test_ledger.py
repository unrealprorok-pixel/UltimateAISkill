import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import SCRIPTS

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
        self.assertEqual(sorted(p.name for p in self.path.parent.iterdir()), ["installed.json"])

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


if __name__ == "__main__":
    unittest.main()
