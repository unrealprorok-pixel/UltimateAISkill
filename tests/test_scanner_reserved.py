"""R35b: the example domains and media file names are not hosts; real TLDs and look-alikes stay hosts."""
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import BENIGN_SKILL, SCRIPTS, make_tree

sys.path.insert(0, str(SCRIPTS))
from uaslib.scanner import scan  # noqa: E402
from uaslib.scanner.network import network_findings  # noqa: E402


class TestReservedAndMedia(unittest.TestCase):
    def code(self, url):
        found, hosts = network_findings("a.py", 'import requests\nrequests.get("%s")\n' % url, "code")
        return sorted(f.rule for f in found), hosts

    def test_example_domains_are_reserved_as_whole_names(self):
        for url in ("https://example.com/x", "https://example.org/x", "https://example.net/x",
                    "https://api.example.com/v1", "http://www.example.org/x", "https://a.b.example.net/",
                    "https://EXAMPLE.COM/x"):
            with self.subTest(url=url):
                self.assertEqual(self.code(url), ([], []))

    def test_a_name_that_only_starts_with_an_example_domain_is_still_a_host(self):
        for url, host in (("https://example.com.evil.io/x", "example.com.evil.io"),
                          ("https://example.org.attacker.dev/x", "example.org.attacker.dev"),
                          ("https://notexample.com/x", "notexample.com"),
                          ("https://example.community/x", "example.community")):
            with self.subTest(url=url):
                rules, hosts = self.code(url)
                self.assertEqual((rules, hosts), (["UAS-NET-001"], [host]))

    def test_media_file_names_are_not_hosts(self):
        for ext in "mp3 mp4 wav jpg jpeg png gif webp svg webm ogg flac m4a".split():
            for url in ("https://file.%s" % ext, "https://clip1.%s/x" % ext, "https://your-image.%s" % ext.upper()):
                with self.subTest(url=url):
                    self.assertEqual(self.code(url), ([], []))

    def test_delegated_tlds_that_look_like_files_stay_flagged(self):
        for ext in ("zip", "mov", "md", "py", "sh", "rs", "ai", "app"):
            with self.subTest(ext=ext):
                rules, hosts = self.code("https://file.%s/x" % ext)
                self.assertEqual((rules, hosts), (["UAS-NET-001"], ["file." + ext]))

    def test_the_capabilities_list_leaves_both_out(self):
        files = {"SKILL.md": BENIGN_SKILL["SKILL.md"],
                 "scripts/a.py": 'import requests\nrequests.get("https://example.com/a")\n'
                                 'requests.get("https://clip1.mp4")\nrequests.get("https://api.real-site.dev/v1")\n'}
        with tempfile.TemporaryDirectory() as td:
            r = scan(make_tree(Path(td) / "t", files), kind="skill")
        self.assertEqual(r.capabilities.network, ["api.real-site.dev"])


if __name__ == "__main__":
    unittest.main()
