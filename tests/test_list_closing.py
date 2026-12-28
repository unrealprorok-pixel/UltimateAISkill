"""The last line of a list: one question, and the words that show more (self-test of 0.3.5).

Every list ended with several questions at once («Показать ещё 5?», «скрыто N — показать?», «Какой проверить и
установить?»), and a bare "yes" could answer any of them. Codex showed a tool the user already had instead of the
list. The search answer now gives that line ready, in both languages, and says to end with it."""
import sys
import unittest

from tests.helpers import SCRIPTS
from tests.test_listing import cand

sys.path.insert(0, str(SCRIPTS))
from uaslib.search import SearchResult, listing  # noqa: E402

ASK_RU = "Какой проверить и установить?"
ASK_EN = "Which one should I check and install?"


def answer(shown=7, red=0, unproven=0, others=()):
    result = SearchResult([cand(i) for i in range(shown)], [], [], red, unproven, [], len(others),
                          [cand(100 + i, fits=list(fits)) for i, fits in enumerate(others)])
    return listing.answer(result, None)


class ClosingTest(unittest.TestCase):
    def test_one_question_and_the_words_for_more(self):
        out = answer(unproven=47, others=[("claude", "codex"), ("codex",), ("claude",)])
        self.assertEqual(out["closing"]["ru"], ASK_RU + " Ещё можно написать: «ещё» — следующие 5; «скрытые» — 47 новых "
                         "или малоизвестных (мало установок и оценок); «другие приложения» — 3 для Claude Code и Codex.")
        self.assertEqual(out["closing"]["en"], ASK_EN + ' You can also say: "more" for the next 5; "hidden" for 47 new '
                         'or little-known ones (few installs and ratings); "other apps" for 3 made for Claude Code and Codex.')
        for text in out["closing"].values():
            self.assertEqual(text.count("?"), 1)

    def test_after_a_list_of_more_its_own_words_are_gone(self):  # full run of 1.0.3: the old numbers again
        out = answer(unproven=47, red=2, others=[("codex",)])
        after = out["closing_after"]
        self.assertEqual(set(after), {"hidden", "risky", "other_apps"})
        self.assertEqual(after["hidden"]["ru"], ASK_RU + " Ещё можно написать: «ещё» — следующие 5; «с риском» — 2 "
                         "скрытых с признаками риска; «другие приложения» — 1 для Codex.")
        self.assertNotIn("«с риском»", after["risky"]["ru"])
        self.assertIn("«скрытые» — 47", after["risky"]["ru"])
        self.assertNotIn('"other apps"', after["other_apps"]["en"])
        self.assertIn("closing_after", listing.HOW_TO_SHOW)
        self.assertNotIn("closing_after", answer(shown=3))  # nothing more to show: no such line

    def test_a_short_list_with_nothing_hidden_asks_only_which_one(self):
        self.assertEqual(answer(shown=3)["closing"], {"ru": ASK_RU, "en": ASK_EN})

    def test_hidden_risky_ones_of_a_category(self):
        out = answer(shown=4, red=2)
        self.assertEqual(out["closing"]["ru"], ASK_RU + " Ещё можно написать: «с риском» — 2 скрытых с признаками риска.")
        self.assertEqual(out["closing"]["en"], ASK_EN + ' You can also say: "risky" for 2 hidden with risk signs.')

    def test_one_hidden_is_said_in_the_singular(self):  # run of 1.0.0: «с риском» — 1 скрытых
        out = answer(shown=4, red=1, unproven=21)
        self.assertEqual(out["closing"]["ru"], ASK_RU + " Ещё можно написать: «скрытые» — 21 новый или малоизвестный "
                         "(мало установок и оценок); «с риском» — 1 скрытый с признаками риска.")
        self.assertIn('"hidden" for 21 new or little-known ones', out["closing"]["en"])
        out = answer(shown=4, red=11, unproven=1)
        self.assertIn("«скрытые» — 1 новый или малоизвестный (", out["closing"]["ru"])
        self.assertIn("«с риском» — 11 скрытых с признаками риска.", out["closing"]["ru"])
        self.assertIn('"hidden" for 1 new or little-known one (', out["closing"]["en"])

    def test_nothing_popular_found_offers_the_hidden_ones_without_a_question_to_say_yes_to(self):
        out = answer(shown=0, unproven=12)
        self.assertEqual(out["closing"]["ru"], "Скиллов с заметной популярностью не нашлось. Можно написать: «скрытые» — 12 "
                         "новых или малоизвестных (мало установок и оценок).")
        self.assertEqual(out["closing"]["en"], 'No skill with noticeable popularity was found. You can say: "hidden" for 12 '
                         'new or little-known ones (few installs and ratings).')

    def test_a_hidden_list_says_how_many_of_them_it_shows(self):  # full run of 1.0.3: «скрытые — 260», 20 shown
        result = SearchResult([cand(i) for i in range(7)], [], [], 11, 260, [cand(50 + i) for i in range(20)], 30,
                              [cand(100 + i, fits=["codex"]) for i in range(10)], [],
                              [cand(200 + i) for i in range(11)])
        out = listing.answer(result, None)
        named = len(out["unproven"])
        self.assertIn("«скрытые» — %d из 260 новых или малоизвестных (мало" % named, out["closing"]["ru"])
        self.assertIn('"hidden" for %d of 260 new or little-known ones (' % named, out["closing"]["en"])
        self.assertIn("«с риском» — 11 скрытых с признаками риска", out["closing"]["ru"])  # all of them are listed
        self.assertIn("«другие приложения» — %d из 30 для Codex" % len(out["other_app"]), out["closing"]["ru"])
        self.assertIn('"other apps" for %d of 30 made for Codex' % len(out["other_app"]), out["closing"]["en"])

    def test_three_apps_are_named_with_commas(self):
        out = answer(shown=2, others=[("claude", "kilo", "antigravity")])
        self.assertTrue(out["closing"]["ru"].endswith("«другие приложения» — 1 для Claude Code, Kilo Code и Antigravity."))
        self.assertTrue(out["closing"]["en"].endswith('"other apps" for 1 made for Claude Code, Kilo Code and Antigravity.'))

    def test_nothing_at_all_is_said(self):  # 1.5.2: there was no line at all
        self.assertEqual(answer(shown=0)["closing"], {"ru": "Ничего подходящего не нашлось.", "en": "Nothing suitable was found."})

    def test_the_answer_says_to_end_with_it_and_to_show_the_list(self):
        out = answer()
        self.assertEqual(list(out)[-2:], ["closing", "how_to_show"])
        # run of 1.0.2 in Codex: its own finds came after the list, and the closing line was lost both times
        self.assertIn("right under it and before anything of your own", out["how_to_show"])
        for words in ("closing", "word for word", "the only question", "even when a tool they already have",
                      "never pick one or two"):
            self.assertIn(words, out["how_to_show"])


if __name__ == "__main__":
    unittest.main()
