import ast
import re
import unittest
from collections import defaultdict

from tests.helpers import SCRIPTS

UASLIB = SCRIPTS / "uaslib"
ID_RE = re.compile(r"^UAS-[A-Z]+-\d{3}$")
SEVERITIES = {"low", "medium", "high", "critical"}
# UAS-SCAN-006 is reused on purpose: a scan-wide and a per-file failure, both high and unscannable.
ALLOWED_REUSE = {"UAS-SCAN-006"}


def _member(value):
    if (isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name)
            and value.value.id == "Severity" and value.attr.lower() in SEVERITIES):
        return value.attr.lower()
    return None


def _aliases(tree):
    """Module-level names bound to a Severity member: ``H = Severity.HIGH`` or ``C, H = ...``."""
    out = {}
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
            continue
        target, value = node.targets[0], node.value
        if isinstance(target, ast.Name) and _member(value):
            out[target.id] = _member(value)
        elif isinstance(target, ast.Tuple) and isinstance(value, ast.Tuple):
            for name, val in zip(target.elts, value.elts):
                if isinstance(name, ast.Name) and _member(val):
                    out[name.id] = _member(val)
    return out


def _severities(node, aliases):
    found = set()
    for sub in ast.walk(node):
        if (isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name)
                and sub.value.id == "Severity" and sub.attr.lower() in SEVERITIES):
            found.add(sub.attr.lower())
        elif isinstance(sub, ast.Name) and sub.id in aliases:
            found.add(aliases[sub.id])
    return found


def collect():
    """rule id -> {severity: [file, ...]} for every id literal whose severity is written next to it."""
    result = defaultdict(lambda: defaultdict(list))
    files = list(UASLIB.glob("*.py")) + list((UASLIB / "scanner").glob("*.py")) + [SCRIPTS / "uas.py"]
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        aliases = _aliases(tree)
        parents = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)
                    and ID_RE.match(node.value)):
                continue
            holder = parents.get(node)
            if isinstance(holder, ast.Dict) and node in holder.keys:
                scope = holder.values[holder.keys.index(node)]
            else:
                while holder is not None and not isinstance(holder, (ast.Tuple, ast.Call)):
                    holder = parents.get(holder)
                scope = holder
            if scope is None:
                continue
            for sev in _severities(scope, aliases):
                result[node.value][sev].append(path.name)
    return result


class RuleIdUniquenessTest(unittest.TestCase):
    def test_every_rule_id_has_one_severity(self):
        found = collect()
        self.assertGreater(len(found), 50, "the collector found too few rule ids")
        self.assertIn("UAS-SCAN-006", found)
        clashes = {rid: dict(sev) for rid, sev in found.items()
                   if len(sev) > 1 and rid not in ALLOWED_REUSE}
        self.assertEqual(clashes, {}, "one rule id with several severities")
        self.assertEqual(set(found["UAS-SCAN-006"]), {"high"})
        # R45: too big to check in full is medium; every other rejected file stays high
        self.assertEqual(set(found["UAS-SCAN-010"]), {"medium"})
        self.assertEqual(set(found["UAS-SCAN-001"]), {"high"})
        # R46 and round 3 (H1): the memory-file rules
        self.assertEqual(set(found["UAS-PERSIST-009"]), {"high"})
        self.assertEqual(set(found["UAS-PERSIST-010"]), {"medium"})
        self.assertEqual(set(found["UAS-PERSIST-011"]), {"medium"})
        # issue #24: a command or a settings file that points a package manager at another index
        self.assertEqual(set(found["UAS-PKG-020"]), {"high"})
        # A2 review, item 4 (R40): the narrower index forms are medium and never back a rating
        self.assertEqual(set(found["UAS-PKG-021"]), {"medium"})
        import sys
        if str(SCRIPTS) not in sys.path:
            sys.path.insert(0, str(SCRIPTS))
        from uaslib.verdict import NON_CORROBORATING
        self.assertIn("UAS-PKG-021", NON_CORROBORATING)
        self.assertNotIn("UAS-PKG-020", NON_CORROBORATING)
        # A-fix2: a crontab install named in a sentence is medium and never backs a rating either
        self.assertEqual(set(found["UAS-PERSIST-012"]), {"medium"})
        self.assertIn("UAS-PERSIST-012", NON_CORROBORATING)
        # A1 review, item 1: a runtime name with an address in prose is medium; the command stays critical
        self.assertEqual(set(found["UAS-EXEC-010"]), {"medium"})
        self.assertEqual(set(found["UAS-EXEC-006"]), {"critical"})


if __name__ == "__main__":
    unittest.main()
