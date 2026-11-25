import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.targets import parse_target  # noqa: E402

CASES = {
    "https://github.com/acme/xl": ("repo", "acme/xl", None, ""),
    "github.com/acme/xl/tree/main/skills/pdf": ("repo", "acme/xl", "main", "skills/pdf"),
    "acme/xl": ("repo", "acme/xl", None, ""),
    "npx skills add acme/xl --skill pdf": ("repo", "acme/xl", None, "pdf"),
    "claude plugin marketplace add acme/mkt": ("repo", "acme/mkt", None, ""),
    "codex plugin marketplace add acme/mkt --ref v1": ("repo", "acme/mkt", "v1", ""),
    "https://skills.sh/acme/xl/pdf": ("repo", "acme/xl", None, "pdf"),
    "https://github.com/acme/xl.git": ("repo", "acme/xl", None, ""),
    "npx skills add https://github.com/acme/xl": ("repo", "acme/xl", None, ""),
}


class TargetsTest(unittest.TestCase):
    def test_parse_cases(self):
        for text, (kind, full, ref, sub) in CASES.items():
            t = parse_target(text)
            self.assertEqual((t.kind, t.repo and t.repo.full, t.repo and t.repo.ref,
                              t.repo and t.repo.subpath), (kind, full, ref, sub), text)
            self.assertEqual(t.raw, text)

    def test_plugin_ref(self):
        t = parse_target("claude plugin install excel-pro@acme-mkt")
        self.assertEqual((t.kind, t.plugin, t.marketplace), ("plugin_ref", "excel-pro", "acme-mkt"))

    def test_local_path(self):
        with tempfile.TemporaryDirectory() as d:
            t = parse_target(d)
            self.assertEqual(t.kind, "local")
            self.assertEqual(Path(t.path), Path(d))

    def test_garbage_is_unknown(self):
        for text in ["установи это", "", "   ", "\x00\x01", "a/b/c d", "https://example.com/x", "@@@", "a" * 5000]:
            t = parse_target(text)
            self.assertEqual(t.kind, "unknown", text[:20])
            self.assertEqual(t.raw, text)

    def test_nonexistent_path_is_unknown(self):
        self.assertEqual(parse_target("/no/such/dir/anywhere/xyz").kind, "unknown")


if __name__ == "__main__":
    unittest.main()
