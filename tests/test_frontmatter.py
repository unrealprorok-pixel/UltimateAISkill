import sys
import unittest

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.frontmatter import parse  # noqa: E402


class FrontmatterTest(unittest.TestCase):
    def test_block_scalar_and_list(self):
        meta, body = parse("---\nname: x\ndescription: >\n  a\n  b\nallowed-tools:\n  - Read\n---\nBody")
        self.assertEqual(meta, {"name": "x", "description": "a b", "allowed-tools": ["Read"]})
        self.assertEqual(body.strip(), "Body")

    def test_no_frontmatter(self):
        self.assertEqual(parse("just text"), ({}, "just text"))

    def test_quoted_strings(self):
        meta, _ = parse('---\na: "x: y"\nb: \'it\'\'s\'\n---\n')
        self.assertEqual(meta, {"a": "x: y", "b": "it's"})

    def test_literal_block_keeps_newlines(self):
        meta, _ = parse("---\nd: |\n  a\n  b\n---\nB")
        self.assertEqual(meta["d"], "a\nb")

    def test_crlf_and_bom(self):
        meta, body = parse("\ufeff---\r\nname: x\r\n---\r\nBody")
        self.assertEqual(meta, {"name": "x"})
        self.assertEqual(body.strip(), "Body")

    def test_unterminated_frontmatter_is_text(self):
        text = "---\nname: x\nno end"
        self.assertEqual(parse(text), ({}, text))


if __name__ == "__main__":
    unittest.main()
