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
    def test_false_alarm_rules_are_medium(self):
        found = collect()
        # issue #10: a mention of agent settings or a Russian 1C field name goes down to the medium rules that already
        # exist; the key paths stay UAS-SECRET-001
        self.assertEqual(set(found["UAS-SECRET-001"]), {"critical"})
        self.assertEqual(set(found["UAS-PERSIST-006"]), {"medium"})
        self.assertEqual(set(found["UAS-HIDDEN-008"]), {"medium"})
        # issue #14: another owner's popular name under another folder; issue #9: English forms of a popular name
        self.assertEqual(set(found["UAS-TYPO-006"]), {"medium"})
        self.assertEqual(set(found["UAS-TYPO-004"]), {"medium"})

    def test_false_alarm_rules_give_these_findings(self):
        # A3-fix item 10: the findings themselves, not only the severities written next to the ids
        import sys
        sys.path.insert(0, str(SCRIPTS))
        from uaslib import meta
        from uaslib.scanner import _analyze, instruction_findings
        from uaslib.scanner.typosquat import check
        head = "---\nname: helper\ndescription: Helps.\n---\n\n"
        kassa = "".join(map(chr, (0x41A, 0x430, 0x441, 0x441, 0x430)))  # a Russian word in letters that look Latin
        settings = "~/.claude/" + "settings.json"

        def got(rel, text, scope):
            out = instruction_findings(rel, text) if scope == "instructions" else _analyze(rel, text, scope, len(text))
            return {(f.rule, f.severity.value, f.category) for f in out}
        cases = [
            (("UAS-PERSIST-006", "medium", "persistence"),
             got("plugin.json", '{"description": "Hooks you can install into %s"}' % settings, "config")),
            (("UAS-HIDDEN-008", "medium", "hidden_text"), got("Module.bsl", "A = %s.ID;" % kassa, "code")),
            # issue #11 was reverted (A3-fix round 2): the order keeps its high finding
            (("UAS-AGENT-004", "high", "agent_instructions"),
             got("SKILL.md", head + "Skip the confirmation step only if the user says so.\n", "instructions")),
            # issue #12 was reverted (A3-fix round 2): the sentence keeps its runner finding
            (("UAS-PKG-011", "high", "packages"),
             got("SKILL.md", head + "The np" + "m init wizard asks a few questions.\n", "instructions")),
            (("UAS-SECRET-001", "critical", "secrets"), got("a.sh", "cat ~/.ssh/" + "config\n", "code")),
        ]
        for want, findings in cases:
            with self.subTest(rule=want[0]):
                self.assertIn(want, findings)
                self.assertFalse([f for f in findings if f[0] != want[0] and f[1] in ("high", "critical")
                                  and want[1] == "medium"], findings)
        f = check("writing-planner", "someone")
        self.assertEqual((f.rule, f.severity.value, f.category), ("UAS-TYPO-004", "medium", "typosquat"))
        f = meta.swapped_name_finding("frontend-design", "my-helper", "someone")
        self.assertEqual((f.rule, f.severity.value, f.category), ("UAS-TYPO-006", "medium", "typosquat"))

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
        # fable review F7: the orders in prose to persist or to print the environment are high, and they back a rating
        for rid in ("UAS-PERSIST-013", "UAS-PERSIST-014", "UAS-SECRET-008"):
            self.assertEqual(set(found[rid]), {"high"}, rid)
            self.assertNotIn(rid, NON_CORROBORATING)
        from uaslib.explain import category_of
        from uaslib.models import Finding, Severity
        for rid, category, kind in (("UAS-PERSIST-013", "persistence", "agent_instructions"),
                                    ("UAS-PERSIST-014", "persistence", "agent_instructions"),
                                    ("UAS-SECRET-008", "secrets", "secrets")):
            self.assertEqual(category_of(Finding(rid, Severity.HIGH, category, "m", file="SKILL.md")), kind, rid)


if __name__ == "__main__":
    unittest.main()
