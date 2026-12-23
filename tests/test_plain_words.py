"""Full run of 1.1.2: phrases of the cards that a reader could not make out (Kilo Code, Codex), and a name that was
called a possible fake because it has "claude" in it."""
import sys
import unittest

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain, why_ru  # noqa: E402
from uaslib.models import Finding, Severity  # noqa: E402
from uaslib.scanner import REJECT_MESSAGES, rejected_finding  # noqa: E402
from uaslib.scanner.typosquat import check, load_popular  # noqa: E402
from uaslib.search import card  # noqa: E402

M, H = Severity.MEDIUM, Severity.HIGH
SLLM = Finding("UAS-EXT-001", H, "third_party", "SkillsLLM catalog scan (FAILED, 2026-11-11) rates this skill as high "
               "risk", rating={"service": "skillsllm", "level": "high", "malicious": False})


class SkillsLlmTest(unittest.TestCase):
    """«чужая проверка SkillsLLM catalog scan: высокий риск»: an English phrase inside Russian lines."""

    def test_a_russian_line_names_the_service_only(self):
        e = explain.explanation("yellow", [SLLM])
        self.assertIn("(SkillsLLM) оценивает", e["why_ru"][0])
        self.assertIn("(SkillsLLM catalog scan) rates", e["why"][0])
        en, ru = explain.catalog_ratings_line([("skillsllm", "high")])
        self.assertIn("(SkillsLLM)", ru)
        self.assertIn("(SkillsLLM catalog scan)", en)
        lines = card.of_meta({"mark": "yellow", "asked": "https://github.com/o/r", "explanation": e, "findings": [
            {"rating": SLLM.rating}]})
        self.assertIn("чужая проверка SkillsLLM: высокий риск", lines["ru"].splitlines())
        self.assertIn("another audit: SkillsLLM catalog scan high risk", lines["en"].splitlines())

    def test_their_own_status_keeps_its_name_and_date_and_is_explained(self):
        # SkillsLLM asks for this name and the date next to its status, in every language
        for value, ru in (("WARNING, 2026-12-14", "есть предупреждение (WARNING), 2026-12-14"),
                          ("FAILED", "не пройдена (FAILED)"), ("ODD, 2026-12-14", "ODD, 2026-12-14")):
            with self.subTest(value=value):
                rows = card._lines("x", {"ru": "", "en": ""}, "green", "", {}, {"skillsllm_scan": value}, None, False)
                self.assertIn("проверка каталога SkillsLLM (SkillsLLM catalog scan): " + ru, rows["ru"].splitlines())
                self.assertIn("SkillsLLM catalog scan: " + value, rows["en"].splitlines())


class LinkTest(unittest.TestCase):
    """«Ссылка отклонена и не проверена» read as a web address that was refused."""

    def test_the_line_says_what_kind_of_link_it_is(self):
        f = rejected_finding(".claude/skills/xl", "link")
        for words in ("symbolic link", "not checked or installed"):
            self.assertIn(words, f.message)
        ru = why_ru.line(f.rule, f.message)
        for words in ("символическая ссылка", "другой файл или папку", "не проверено и не установлено"):
            self.assertIn(words, ru)
        self.assertTrue(REJECT_MESSAGES["link"].isascii())

    def test_the_short_reason_says_what_could_not_be_checked(self):
        # «Почему 🟡: Часть скилла не удалось проверить.» with no word on which part
        e = explain.explanation("red", [rejected_finding(".claude/skills/xl", "link")])
        self.assertEqual(e["categories"], ["unchecked"])
        self.assertIn("символическая ссылка", e["short"]["ru"])
        self.assertIn(".claude/skills/xl", e["short"]["ru"])
        self.assertIn("symbolic link", e["short"]["en"])

    def test_the_short_reason_of_another_kind_stays(self):
        e = explain.explanation("red", [Finding("UAS-SECRET-001", H, "secrets", "Reads keys", file="a.sh"),
                                        rejected_finding(".claude/skills/xl", "link")])
        self.assertNotIn("short", e)


class LetterTest(unittest.TestCase):
    def test_the_letter_uses_the_words_of_the_card(self):
        self.assertIn("«чужая проверка»", explain.PLAIN["third_party_rating"]["ru"][1])
        self.assertNotIn("основные группы", explain.PLAIN["other"]["ru"][1])


class SharedPlatformWordTest(unittest.TestCase):
    """AgriciDaniel/claude-ads (12k stars) was "a possible fake" of claude-api: only the word "claude", which half of
    the community uses, is the same."""

    def setUp(self):
        self.names, self.brands = load_popular()

    def rule(self, name, owner="someone"):
        f = check(name, owner, self.names, self.brands)
        return f and f.rule

    def test_another_short_word_next_to_claude_is_another_name(self):
        for name in ("claude-ads", "claude-seo", "claude-gui"):
            with self.subTest(name=name):
                self.assertIsNone(self.rule(name))

    def test_a_typo_next_to_claude_is_still_found(self):
        self.assertEqual(self.rule("claude-apl"), "UAS-TYPO-001")
        self.assertEqual(self.rule("claude-apis"), "UAS-TYPO-004")
        self.assertEqual(self.rule("claude-ap1"), "UAS-TYPO-001")

    def test_a_name_with_a_word_of_its_own_is_still_similar(self):
        self.assertEqual(self.rule("hyperframes-api"), "UAS-TYPO-004")

    def test_a_copy_of_the_word_itself_is_still_found(self):
        for name in ("claud-ads", "cIaude-ads".lower().replace("i", "1"), "сlaude-ads"):  # the last with a Cyrillic letter
            with self.subTest(name=name):
                self.assertIsNotNone(self.rule(name))


if __name__ == "__main__":
    unittest.main()
