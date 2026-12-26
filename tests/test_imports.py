"""Every module of the plugin can be the first one that is loaded: no two of them wait for each other (1.4.0: the full
suite found that ``quarantine`` could not be, a circle through ``targets`` and ``osv``)."""
import subprocess
import sys
import unittest

from tests.helpers import SCRIPTS

LOAD_EACH = """
import importlib, pathlib, sys
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root))
names = [".".join(p.relative_to(root).with_suffix("").parts) for p in sorted((root / "uaslib").rglob("*.py"))]
for name in names[int(sys.argv[2])::4]:
    name = name.removesuffix(".__init__")
    for old in [m for m in sys.modules if m.split(".")[0] == "uaslib"]:
        del sys.modules[old]
    try:
        importlib.import_module(name)
    except ImportError as e:
        print(name, "->", e)
print(len(names[int(sys.argv[2])::4]), "modules")
"""


class Imports(unittest.TestCase):
    def test_every_module_can_be_loaded_first(self):
        parts = [subprocess.Popen([sys.executable, "-X", "utf8", "-B", "-c", LOAD_EACH, str(SCRIPTS), str(i)], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, encoding="utf-8") for i in range(4)]
        seen = 0
        for p in parts:
            out, err = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0, err)
            lines = out.splitlines()
            self.assertEqual(lines[:-1], [])
            seen += int(lines[-1].split()[0])
        self.assertGreater(seen, 30)


if __name__ == "__main__":
    unittest.main()
