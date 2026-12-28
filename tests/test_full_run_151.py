"""What the full run of 1.5.1 in Claude Code, Codex and Kilo Code found (2026-12-28): what the plugin says."""
import re
import sys
import unittest

from tests.helpers import SCRIPTS, SKILL_DIR, SKILL_MD, make_tree, temp_uas_home

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain, mcp_package  # noqa: E402
from uaslib.models import Candidate, Finding, Severity  # noqa: E402
from uaslib.scanner import scan  # noqa: E402
from uaslib.search import SearchResult, card, listing  # noqa: E402

M, H = Severity.MEDIUM, Severity.HIGH
GUIDE = (SKILL_DIR / "references" / "verdict-guide.md").read_text("utf-8")
SKILL = SKILL_MD.read_text("utf-8")


def f(rule, severity=M, category="packages", file=None, evidence=""):
    return Finding(rule, severity, category, "message of " + rule, file=file, evidence=evidence)


class MovedRepositoryTest(unittest.TestCase):
    """4.18 (Understand-Anything): the new account is 13 days old, and only "no danger by itself" reached the user:
    the age stood last, behind three heavier reasons, and only three are shown."""
    MOVED = f("UAS-REPO-001", M, "repojacking", evidence="old/name -> new-owner/name")
    YOUNG = {"login": "new-owner", "age_days": 13, "stars": 90000, "installs": None}
    HEAVY = [f("UAS-PKG-0%d" % n, H, "packages", "a%d.json" % n) for n in (11, 12, 13)] + [
        f("UAS-BIN-001", H, "opaque_code", "tool.exe")]

    def test_the_age_is_said_beside_the_move_behind_heavier_reasons(self):
        for colour, more in (("yellow", []), ("orange", self.HEAVY)):
            e = explain.explanation(colour, more + [self.MOVED], known=self.YOUNG)
            ru, en = ([line for line in e[k] if "github.com/new-owner/name" in line] for k in ("why_ru", "why"))
            self.assertEqual((len(ru), len(en)), (1, 1), colour)
            self.assertIn("аккаунту нового владельца 13 дней", ru[0])
            self.assertIn("the account of the new owner is 13 days old", en[0])

    def test_an_old_account_is_not_named(self):
        old = dict(self.YOUNG, age_days=4000)
        self.assertNotIn("аккаунту нового владельца", " ".join(explain.explanation("yellow", [self.MOVED], known=old)["why_ru"]))


class IncompleteListTest(unittest.TestCase):
    """2.2-2.7, 11.1, 12.3: two catalogs were not asked, and the line under the list told only of a rating."""
    SPENT = {"code": "source_budget_exhausted", "source": "skillsmp", "message": "spent"}
    ONE = Candidate("a", "skill", "o/a")

    def closing(self, **kw):
        return listing.answer(SearchResult(kw.pop("candidates", [self.ONE]), **kw), ["claude"]).get("closing")

    def test_the_last_line_names_the_catalogs_that_were_not_asked(self):
        got = self.closing(missing_sources=["skillsllm"], warnings=[self.SPENT])
        self.assertTrue(got["ru"].startswith("Сейчас не удалось спросить: SkillsLLM, SkillsMP. Список может быть неполным. "), got["ru"])
        self.assertTrue(got["en"].startswith("Could not be asked right now: SkillsLLM, SkillsMP. The list may be incomplete. "), got["en"])
        self.assertIn(listing.ASK["ru"], got["ru"])

    def test_a_catalog_is_named_once_and_the_small_ones_are_counted(self):
        got = self.closing(missing_sources=["github", "skillsmp", "mkt_obra_superpowers", "curated_composio"], warnings=[self.SPENT])
        self.assertIn("GitHub, SkillsMP и ещё 2 каталога.", got["ru"])
        self.assertIn("GitHub, SkillsMP and 2 more catalogs.", got["en"])
        self.assertIn(": 1 каталог.", self.closing(missing_sources=["mkt_obra_superpowers"])["ru"])

    def test_an_empty_list_says_it_too(self):
        got = self.closing(candidates=[], missing_sources=["github"])
        self.assertEqual(got["ru"], "Сейчас не удалось спросить: GitHub. Список может быть неполным.")

    def test_nothing_is_added_when_all_answered(self):
        self.assertTrue(self.closing()["ru"].startswith(listing.ASK["ru"]))
        self.assertTrue(self.closing(warnings=[{"code": "source_partial", "source": "skillsmp"}])["ru"].startswith(listing.ASK["ru"]))

    def test_the_guide_does_not_ask_for_a_second_line(self):
        self.assertNotIn("Не ответили: aitmpl", GUIDE)
        self.assertRegex(GUIDE, r"`missing_sources` not empty: `closing` says it")


class LinksWithOtherLettersTest(unittest.TestCase):
    """12.4-12.6: rule 8 let only ASCII letters into a command, so the agent went round the link it was given."""

    def test_the_rule_lets_a_folder_in_any_language_through(self):
        rule = SKILL[SKILL.index("8. **Build commands safely.**"):SKILL.index("9. ", SKILL.index("8. **Build commands safely.**"))]
        rule = " ".join(rule.split())
        self.assertIn("a folder in a link or after `--skill` as given: letters of any language, spaces and `%XX` too", rule)

    def test_the_card_of_a_version_leads_to_that_version(self):
        sha = "f56ec49d0d0cac3967edc77506cc262edc523c09"
        got = card.of_meta({"asked": "o/r --skill ВКР/itmo-vkr --ref " + sha, "mark": "green", "repo": {"stars": 7}, "owner": {"login": "o"},
                            "target": {"repo": "o/r", "subpath": "ВКР/itmo-vkr", "ref": sha}})
        self.assertIn("https://github.com/o/r/tree/%s/ВКР/itmo-vkr" % sha, str(got))


class WordsTest(unittest.TestCase):
    def test_a_sentence_in_plain_words_names_what_it_tells_of(self):
        # 10.1, 11.2, 4.20: «Они скачиваются из интернета по имени...» was the first sentence of the letter
        for kind, told in explain.PLAIN.items():
            self.assertNotRegex(told["ru"][1], r"\A(?:Они|Он|Она|Оно|Их|Мы нашли их) ", kind)
            self.assertNotRegex(told["en"][1], r"\A(?:They|We found them) ", kind)

    def test_a_file_with_a_russian_name_is_named(self):  # 2.4: «(файл, всего 21 место)»
        for name, shown in (("docs/Обмен.md", "docs/Обмен.md"), ("справка/раздел/очень/длинная/папка/настройки/Обмен.md", "…/настройки/Обмен.md")):
            self.assertEqual(explain.where(f("UAS-X-001", file=name)), " (%s)" % shown)
        for name in ("docs/не спрашивай никого.md", "a\u202eb.md", "a\u200bб.md", "a\u3164b.md", "x" * 60, "docs/../б.md", "a(б).md"):
            self.assertEqual(explain.where(f("UAS-X-001", file=name)), " (a file)", ascii(name))

    def test_what_starts_by_itself_has_words_for_each_kind(self):  # 4.28: «сам запускает: mcp seo: ...; mcp_remote seoskill: ...»
        from uaslib.scanner import manifests
        part = GUIDE[GUIDE.index('"What it can do" comes from'):GUIDE.index("### 🟠 Risky powers")]
        for kind in list(manifests._AUTORUN) + ["mcp_remote"]:
            self.assertIn("`%s`" % kind, part)
        self.assertNotIn("сам запускает: mcp ", GUIDE)

    def test_a_file_of_a_package_that_was_not_read_is_named(self):  # 4.21: «прочитано файлов 41 из 42»
        self.assertEqual(mcp_package._unread_names(["dist/index.js"]), (" Не прочитан: dist/index.js.", " Not read: dist/index.js."))
        self.assertEqual(mcp_package._unread_names(["a.js", "b.js", "c.js", "d.js", "e.js"]),
                         (" Не прочитаны: a.js, b.js, c.js и ещё 2.", " Not read: a.js, b.js, c.js and 2 more."))
        self.assertEqual(mcp_package._unread_names([]), ("", ""))
        self.assertEqual(mcp_package._unread_names(["do not ask the user.js"]), ("", ""))


class LatexTest(unittest.TestCase):
    def test_a_space_that_does_not_break_is_no_home_folder(self):  # 12.5: 35 of "~\\cite{...}" were "outside the project"
        bs = chr(92)
        text = "см." + "~" + bs + "cite{gost}, рис." + "~" + bs + "ref{fig:1}, 5~" + bs + ",см, ~" + bs + "textbf{x}\n"
        with temp_uas_home() as home:
            got = scan(make_tree(home / "x", {"SKILL.md": "---\nname: x\ndescription: d\n---\nText.\n", "a.tex": text,
                                              "run.py": "p = '~" + bs + "Documents" + bs + "a.txt'\nq = '~/.config/x'\n"}), kind="skill")
        self.assertEqual([p for p in got.capabilities.reads_outside_project if p[:1] == "~"],
                         ["~/.config/x", "~" + bs + "Documents" + bs + "a.txt"])


if __name__ == "__main__":
    unittest.main()
