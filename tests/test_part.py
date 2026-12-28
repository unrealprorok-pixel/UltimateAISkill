"""The tests are run in parts on macOS: together the parts are every test, and a part that fails says so."""
import subprocess
import sys
import unittest

from tests.helpers import ROOT


def run(*args):
    return subprocess.run([sys.executable, "-B", "-W", "error", "-m", "tests.part", *args], cwd=str(ROOT),
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, text=True, encoding="utf-8",
                          errors="replace")


class PartsTest(unittest.TestCase):
    def test_the_parts_together_are_every_test_file_once(self):
        from tests import part
        every = sorted("tests." + p.stem for p in (ROOT / "tests").glob("test*.py"))
        for of in (1, 2, 3):
            shared = [name for k in range(1, of + 1) for name in part.modules(k, of)]
            self.assertEqual(sorted(shared), every, of)
            self.assertEqual(len(set(shared)), len(shared), of)

    def test_no_test_file_lies_where_the_parts_do_not_look(self):
        found = [p for p in (ROOT / "tests").rglob("test*.py") if p.parent != ROOT / "tests"
                 and (p.parent / "__init__.py").is_file()]
        self.assertEqual(found, [])

    def test_a_wrong_part_is_refused(self):
        for bad in ("0/2", "3/2", "1", "a/b", "1/0", ""):
            r = run(bad)
            self.assertEqual(r.returncode, 2, (bad, r.stdout[-300:]))
            self.assertNotIn("Traceback", r.stdout, bad)
        self.assertEqual(run().returncode, 2)

    def test_the_result_of_a_part_is_its_exit_code(self):
        from tests import part
        n = len(part.modules(1, 1))
        k = part.modules(1, 1).index("tests.test_part") + 1
        r = run("%d/%d" % (k, n), "-k", "test_the_parts_together")
        self.assertEqual(r.returncode, 0, r.stdout[-600:])
        self.assertIn("Ran 1 test", r.stdout)


if __name__ == "__main__":
    unittest.main()
