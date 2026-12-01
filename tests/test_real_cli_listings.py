r"""Our ``marketplace list`` reader against REAL output of the CLIs (claude 2.1.334, codex-cli 0.172.0,
captured 2026-12-02; home paths anonymised to ``C:\Users\fakeuser``, other people's marketplaces renamed).
No CLI is started here."""
import re
import sys
import unittest
from pathlib import Path

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib import plugin_installer  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "cli"
OUR_ROOT = Path(r"C:\Users\fakeuser\.ultimateaiskill\marketplace")  # the folder shown in the *_with_local files
WITH_LOCAL = ("claude_marketplace_list_with_local.txt", "codex_marketplace_list_with_local.txt")
BEFORE = ("claude_marketplace_list_before.txt", "codex_marketplace_list_before.txt")


def read(name):
    return (DATA / name).read_text(encoding="utf-8")


class RealListingTest(unittest.TestCase):
    def test_ours_after_the_add(self):
        for name in WITH_LOCAL:
            with self.subTest(name):
                self.assertEqual(plugin_installer._listing_state(read(name), OUR_ROOT), "ours")

    def test_main_marketplace_is_listed_next_to_ours_and_is_not_it(self):
        # "ultimateaiskill" (this repository added as a folder) sits next to "ultimateaiskill-local"
        for name in WITH_LOCAL:
            with self.subTest(name):
                text = read(name)
                self.assertRegex(text, r"(?m)^\s*(?:\u276f )?ultimateaiskill(?:\s|$)")
                self.assertEqual(plugin_installer._listing_state(text, OUR_ROOT), "ours")

    def test_absent_before_the_add(self):
        for name in BEFORE:
            for root in (OUR_ROOT, Path(r"C:\Users\fakeuser\src\UltimateAISkill")):
                with self.subTest(name=name, root=str(root)):
                    self.assertEqual(plugin_installer._listing_state(read(name), root), "absent")

    def test_our_name_with_another_folder_reads_as_other(self):
        other = Path(r"C:\Users\fakeuser\elsewhere\marketplace")
        for name in WITH_LOCAL:
            with self.subTest(name):
                state, folder = plugin_installer._read_listing(read(name), other)
                self.assertEqual((state, folder), ("other", r"C:\Users\fakeuser\.ultimateaiskill\marketplace"))

    def test_fixtures_hold_no_personal_data(self):
        for f in DATA.glob("*.txt"):
            text = f.read_text(encoding="utf-8")
            self.assertNotIn("Admin", text, f.name)
            self.assertIsNone(re.search(r"Users[\/](?!fakeuser)", text), f.name)


if __name__ == "__main__":
    unittest.main()
