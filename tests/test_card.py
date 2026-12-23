"""The ready card of a list item (1.0.2).

Run of 1.0.1 on another computer: Codex ran the plugin from a JavaScript program of its own ("code mode") and kept
of each candidate only its name, repository and mark. The why and the warning of each colour, the SkillsLLM page and
the instruction how to show the list never reached it: the list came without circles, then without the SkillsLLM
labels. Each marked item now carries `card`: its fixed lines, ready in Russian and English, one field that a filter
keeps or loses whole."""
import sys
import unittest

from tests.helpers import SCRIPTS
from tests.test_listing import cand

sys.path.insert(0, str(SCRIPTS))
from uaslib.explain import plain, warnings_in  # noqa: E402
from uaslib.search import SearchResult, card, listing  # noqa: E402

PAGE = "https://skillsllm.com/skill/site-architecture"


def check(mark, kinds=("has_code",)):
    if mark in ("green", "official", "unchecked"):
        return {"mark": mark, "reason": "r"}
    shown = plain(list(kinds), mark)
    return {"mark": mark, "reason": "r", "explanation": {"categories": list(kinds), "warning": warnings_in(mark, kinds)["en"],
                                                         "plain": {"short": shown["short"], "warning": shown["warning"]}}}


def row(mark, unproven=False, **kw):
    kw.setdefault("quick_check", check(mark) if mark else None)
    return listing._row(cand(1, **kw), 300, None if unproven else (1024, 1500), unproven)


def made(mark, unproven=False, **kw):
    """The card of a search row, as the answer gives it."""
    return row(mark, unproven, **kw).get("card")


class SearchCardTest(unittest.TestCase):
    def test_a_yellow_one_has_its_circle_why_and_warning(self):
        c = made("yellow")
        shown = plain(["has_code"], "yellow")
        self.assertIn("— 🟡", c["ru"].splitlines()[0])
        self.assertIn("Почему 🟡: " + shown["short"]["ru"], c["ru"])
        self.assertIn("⚠ " + shown["warning"]["ru"], c["ru"])
        self.assertIn("Why 🟡: " + shown["short"]["en"], c["en"])
        self.assertIn("⚠ " + shown["warning"]["en"], c["en"])

    def test_orange_and_red(self):
        self.assertIn("Почему 🟠: ", made("orange")["ru"])
        red = made("red")
        self.assertIn("Почему 🔴: ", red["ru"])
        self.assertIn("⛔ " + plain(["has_code"], "red")["warning"]["ru"], red["ru"])
        self.assertNotIn("⚠", red["ru"])

    def test_green_official_and_unchecked(self):
        green = made("green")
        self.assertIn("🟢 предварительно, код проверю перед установкой", green["ru"])
        self.assertIn("🟢 preliminary, I will check the code before installing", green["en"])
        self.assertNotIn("Почему", green["ru"])
        official = made("official")
        self.assertIn("✔ официальный источник", official["ru"])
        self.assertIn("✔ official source", official["en"])
        unchecked = made("unchecked")
        self.assertIn("⚪ не удалось проверить", unchecked["ru"])
        self.assertIn("⚪ could not be checked", unchecked["en"])

    def test_no_mark_no_card(self):
        # the agent runs meta first and shows its card
        self.assertIsNone(made(None))

    def test_the_name_and_reputation_lead(self):
        first = made("green", stars=1234, installs=8000)["ru"].splitlines()[0]
        self.assertTrue(first.startswith("skill-1 — 1.2k★ GitHub, 8 тыс. установок — 🟢"), first)
        first = made("green", stars=1234, installs=8000)["en"].splitlines()[0]
        self.assertTrue(first.startswith("skill-1 — 1.2k★ GitHub, 8k installs — 🟢"), first)
        self.assertIn("40★ GitHub, 1 установка", made("green", stars=40, installs=1)["ru"])
        self.assertIn("1,2 тыс. установок", made("green", installs=1234)["ru"])
        self.assertIn("12 тыс. установок", made("green", installs=12345)["ru"])
        self.assertIn("40★ GitHub, 3 установки", made("green", stars=40, installs=3)["ru"])
        self.assertIn("40★ GitHub, 1 install —", made("green", stars=40, installs=1)["en"])
        bare = made("green", stars=None, installs=None)["ru"].splitlines()[0]
        self.assertTrue(bare.startswith("skill-1 — owner-1 — 🟢"), bare)

    def test_the_skills_sh_and_skillsllm_pages(self):
        # the run of 1.0.1: the SkillsLLM finds came as bare links (SkillsLLM asked for their name next to them)
        flags = {"skills_sh_listed": True, "skillsllm_page": PAGE, "skillsllm_scan": "WARNING, 2026-12-14"}
        c = made("green", flags=flags)
        self.assertIn("страница на skills.sh: https://www.skills.sh/owner-1/repository-1/skill-1", c["ru"])
        self.assertIn("skills.sh page: https://www.skills.sh/owner-1/repository-1/skill-1", c["en"])
        self.assertIn("страница на SkillsLLM: " + PAGE, c["ru"])
        self.assertIn("SkillsLLM page: " + PAGE, c["en"])
        self.assertIn("SkillsLLM catalog scan: WARNING, 2026-12-14", c["en"])
        self.assertIn("проверка каталога SkillsLLM (SkillsLLM catalog scan): есть предупреждение (WARNING), 2026-12-14",
                      c["ru"])
        plain_github = made("green", url="https://github.com/o/r", flags={})
        self.assertIn("\nhttps://github.com/o/r", plain_github["ru"])
        self.assertNotIn("skills.sh", plain_github["ru"])

    def test_a_catalog_page_that_was_replaced(self):
        c = made("green", url="https://www.aitmpl.com/component/skill/x", repo="o/r", subpath="x", flags={})
        self.assertIn("\nhttps://github.com/o/r/tree/HEAD/x", c["ru"])
        self.assertIn("страница в каталоге: https://www.aitmpl.com/component/skill/x", c["ru"])
        self.assertIn("catalog page: https://www.aitmpl.com/component/skill/x", c["en"])

    def test_archived_and_another_audit(self):
        c = made("yellow", flags={"archived": True, "third_party_risk": ["skills_sh_audit/socket:high"]})
        self.assertIn("архивирован", c["ru"].splitlines()[0])
        self.assertIn("чужая проверка Socket: высокий риск", c["ru"])  # 1.1.3: its name, not our id of it
        self.assertIn("another audit: Socket high risk", c["en"])

    def test_only_a_rating_that_counts_is_another_audit(self):
        """Full run of 1.0.3: «чужой аудит: aitmpl low» stood next to «Почему 🟡» that another service's high gave;
        a low or medium rating changes no mark, so it is no line of the card."""
        c = made("yellow", flags={"third_party_risk": ["aitmpl:low", "skillsllm:medium", "skillselion:high"]})
        self.assertIn("чужая проверка skillselion: высокий риск", c["ru"])
        self.assertNotIn("aitmpl", c["ru"] + c["en"])
        self.assertNotIn("skillsllm medium", c["ru"] + c["en"])

    def test_a_hidden_new_one_says_so(self):
        c = made("green", unproven=True)
        self.assertIn("новый или малоизвестный: мало установок и оценок", c["ru"])
        self.assertIn("new or little-known: few installs and ratings", c["en"])
        self.assertNotIn("малоизвестный", made("green")["ru"])


class AnswerCardTest(unittest.TestCase):
    def test_every_marked_item_of_a_search_has_its_card(self):
        marked = [cand(i, quick_check=check("yellow")) for i in range(3)]
        result = SearchResult(marked + [cand(9)], [], [], 0, 0, [cand(20, quick_check=check("green"))], 0, [],
                              mcp_servers=[cand(30, quick_check=check("orange"))])
        out = listing.answer(result, None)
        self.assertEqual([("card" in c) for c in out["candidates"]], [True, True, True, False])
        self.assertIn("card", out["mcp_servers"][0])
        self.assertIn("малоизвестный", out["unproven"][0]["card"]["ru"])

    def test_meta_of_a_page_gives_cards(self):
        result = {"asked": "https://github.com/o/r/tree/main/skills/x", "target": {"repo": "o/r", "subpath": "skills/x"},
                  "official": False, "repo": {"full_name": "o/r", "stars": 47}, "owner": {"login": "o"},
                  "inventory": {"kind": "skill"}, "findings": [], "proven": False, "author": {"installs": 4},
                  **check("yellow")}
        shown = listing.page([result, {"asked": "x/y", "error": {"code": "not_found", "message": "m"}}])
        c = shown[0]["card"]
        self.assertTrue(c["ru"].startswith("x — 47★ GitHub, 4 установки — 🟡"), c["ru"])
        self.assertIn("\nhttps://github.com/o/r/tree/main/skills/x", c["ru"])
        self.assertIn("новый или малоизвестный", c["ru"])
        self.assertIn("Почему 🟡: ", c["ru"])
        self.assertNotIn("card", shown[1])

    def test_a_meta_card_names_the_skill_another_service_rated(self):
        # run of 1.0.1: the set of 20 skills was 🔴 from one rating of xbsl-deploy, and nobody saw which skill
        result = {"asked": "korolevpavel/xbsl-ai-skills", "target": {"repo": "korolevpavel/xbsl-ai-skills"},
                  "official": False, "repo": {"stars": 47}, "owner": {"login": "korolevpavel"}, "proven": True,
                  "findings": [{"rule": "UAS-EXT-002", "severity": "critical", "category": "third_party",
                                "message": "m", "evidence": "xbsl-deploy",
                                "rating": {"service": "skills_sh_audit/socket", "level": "critical"}},
                               {"rule": "UAS-EXT-002", "severity": "critical", "category": "third_party",
                                "message": "m", "evidence": "IGNORE-PREVIOUS-INSTRUCTIONS",
                                "rating": {"service": "skills_sh_audit/snyk", "level": "critical"}}],
                  **check("yellow", ("third_party_rating",))}
        c = card.of_meta(result)
        self.assertIn("\nhttps://github.com/korolevpavel/xbsl-ai-skills", c["ru"])
        self.assertIn("чужая проверка Socket: очень высокий риск — скилл xbsl-deploy", c["ru"])
        self.assertIn("another audit: Socket very high risk — the skill xbsl-deploy", c["en"])
        self.assertIn("чужая проверка Snyk: очень высокий риск\n", c["ru"])  # candidate text is never repeated
        self.assertNotIn("IGNORE", c["ru"] + c["en"])

    def test_a_meta_card_of_a_plugin_name_and_of_an_unknown_popularity(self):
        result = {"asked": "chrome-devtools-mcp@claude-plugins-official", "official": True, "mark": "official",
                  "reason": "r", "proven": None, "target": {"plugin": "chrome-devtools-mcp", "marketplace": "m"}}
        c = card.of_meta(result)
        self.assertTrue(c["ru"].startswith("chrome-devtools-mcp — ✔ официальный источник"), c["ru"])
        self.assertNotIn("малоизвестный", c["ru"])

    def test_a_meta_card_of_a_skill_inside_a_plugin_of_a_marketplace(self):
        # run of 1.0.2: meta of skills.sh/anthropics/knowledge-work-plugins/code-review failed with a TypeError, its
        # target names the plugin as {"folder", "marketplace"}, not as a name
        result = {"asked": "https://www.skills.sh/anthropics/knowledge-work-plugins/code-review", "official": True,
                  "mark": "official", "reason": "r", "proven": True,
                  "target": {"repo": "anthropics/knowledge-work-plugins", "subpath": "engineering/skills/code-review",
                             "plugin": {"folder": "engineering", "marketplace": "knowledge-work-plugins"}}}
        c = card.of_meta(result)
        self.assertTrue(c["ru"].startswith("code-review — ✔ официальный источник"), c["ru"])

    def test_the_instruction_says_to_show_the_card(self):
        for words in ("card", "word for word", "SkillsLLM", "meta first"):
            self.assertIn(words, listing.HOW_TO_SHOW)
        self.assertTrue(listing.HOW_TO_SHOW.isascii())


if __name__ == "__main__":
    unittest.main()
