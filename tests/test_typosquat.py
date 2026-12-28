import sys
import unittest

from tests.helpers import SCRIPTS

sys.path.insert(0, str(SCRIPTS))
from uaslib.models import Severity  # noqa: E402
from uaslib.scanner.typosquat import check, load_popular  # noqa: E402

P = {"frontend-design": "anthropics", "find-skills": "vercel-labs", "agent-browser": "vercel-labs",
     "hyperframes": "heygen-com", "pdf": "anthropics", "docx": "anthropics"}
CYR_C = "\u0441"  # Cyrillic es, looks like a Latin c
GRK_O = "\u03bf"  # Greek omicron, looks like a Latin o


class TyposquatTest(unittest.TestCase):
    def test_one_or_two_edits_from_popular_by_other_owner(self):
        self.assertIsNotNone(check("clawwhub", "x", P))
        self.assertIsNotNone(check("frontend-desing", "x", P))

    def test_same_owner_is_fine(self):
        self.assertIsNone(check("frontend-design", "anthropics", P))
        self.assertIsNone(check("frontend-desing", "Anthropics", P))

    def test_short_names_ignored(self):
        self.assertIsNone(check("pdfs", "x", P))

    def test_brand_with_typo_in_compound(self):
        self.assertIsNotNone(check("polymarket-traiding-bot", "x", P))

    def test_finding_shape(self):
        f = check("frontend-desing", "x", P)
        self.assertEqual((f.category, f.severity), ("typosquat", Severity.HIGH))
        self.assertTrue(f.rule.startswith("UAS-TYPO-"))
        self.assertIn("frontend-design", f.message)
        self.assertIn("anthropics", f.message)
        self.assertEqual(f.evidence, "frontend-desing")

    # R22 clause 1: look-alike folding
    def test_homoglyph_of_popular_name_is_high(self):
        f = check("hyperframes".replace("e", "\u0435"), "x", P)
        self.assertIsNotNone(f)
        self.assertEqual(f.severity, Severity.HIGH)
        self.assertIsNotNone(check("find-skills".replace("i", "\u0456"), "x", P))

    def test_homoglyph_of_brand_and_short_name(self):
        self.assertIsNotNone(check(CYR_C + "laude", "x", P))
        self.assertIsNotNone(check("\u0440df", "x", P))  # short, but a look-alike copy
        self.assertIsNotNone(check("cl" + GRK_O + "ud-" + CYR_C + "laude-helper", "x", P))

    def test_fullwidth_and_nfkc(self):
        self.assertIsNotNone(check("\uff43laude", "x", P))
        self.assertIsNotNone(check("\uff50\uff44\uff46", "x", P))

    def test_same_owner_homoglyph_not_exempt_by_case_only(self):
        self.assertIsNone(check("frontend-design", "ANTHROPICS", P))

    def test_plain_non_latin_name_is_quiet(self):
        self.assertIsNone(check("\u043e\u0442\u0447\u0451\u0442\u044b", "x", P))

    # R22 clause 2: length dependent threshold
    def test_threshold_by_length(self):
        self.assertIsNotNone(check("agent-browsr", "x", P))  # d=1
        self.assertIsNotNone(check("hyperfremes", "x", P))  # d=1
        self.assertIsNotNone(check("hyperfrmaes", "x", P))  # one transposition, len 11
        self.assertIsNone(check("hyperframxyz", "x", P))  # d=3
        self.assertIsNone(check("find-skills", "vercel-labs", P))

    def test_part_distance(self):
        self.assertIsNotNone(check("my-hyperfrmes-tool", "x", P))
        self.assertIsNone(check("my-hyperframes-tool", "x", P))  # exact part of a non-brand name

    def test_two_edits_on_short_part_is_quiet(self):
        self.assertIsNone(check("file-opener", "x", P))  # 6 chars, d=2 from openai
        self.assertIsNone(check("openers", "x", P))

    def test_exact_copy_by_other_owner_is_not_typosquat(self):
        self.assertIsNone(check("frontend-design", "x", P))

    def test_short_parts_not_compared(self):
        self.assertIsNone(check("trading-bot", "x", P))
        self.assertIsNone(check("pdf-tools", "x", P))
        self.assertIsNone(check("docs", "x", P))

    # R22 clause 3: exact vs generic brands
    def test_exact_brand_part_is_high(self):
        self.assertIsNotNone(check("polymarket-trading-bot", "x", P))
        self.assertIsNotNone(check("clawhub-helper", "x", P))
        self.assertIsNone(check("polymarket-trading-bot", "polymarket", P))

    def test_whole_exact_brand_copy_is_quiet(self):
        self.assertIsNone(check("polymarket", "x", P))

    def test_generic_brand_parts_are_quiet(self):
        for name in ("claude-helper", "codex-tools", "openai-cookbook-notes", "claude_notes",
                     "my.codex.kit", "anthropic-notes"):
            self.assertIsNone(check(name, "x", P), name)

    def test_generic_brand_typos_and_lookalikes_are_high(self):
        for name in ("cluade-helper", "antrhopic-skills", CYR_C + "laude", "opnai-tools"):
            self.assertIsNotNone(check(name, "x", P), name)
        self.assertIsNone(check("anthropics-skills", "anthropics", P))

    def test_plural_of_brand_is_medium(self):
        for name in ("anthropics-skills", "anthropics"):
            f = check(name, "x", P)
            self.assertEqual((f.rule, f.severity), ("UAS-TYPO-004", Severity.MEDIUM), name)

    def test_unrelated_names_are_quiet(self):
        for name in ("my-notes-helper", "todo-list-manager", "weather", "code-formatter"):
            self.assertIsNone(check(name, "x", P), name)

    # R22 clause 4: owners
    def test_owner_aliases_and_case(self):
        self.assertIsNone(check("cluade-helper", "Anthropic", P))
        self.assertIsNone(check("cluade-helper", "anthropics", P))
        self.assertIsNotNone(check("cluade-helper", "openai", P))

    def test_data_file(self):
        names, brands = load_popular()
        self.assertEqual(names["frontend-design"], "anthropics")
        self.assertTrue(brands["clawhub"]["exact"])
        self.assertFalse(brands["claude"]["exact"])
        self.assertIsNotNone(check("clawwhub", "x", {}))
        self.assertIsNotNone(check("find-skils", "x", names))

    # fix round 1: suffix variants are medium, everything else stays high
    def test_suffix_names_are_medium(self):
        names, brands = load_popular()
        for name in ("code-reviewer", "frontend-designer", "agent-browsers", "mcp-builders",
                     "plugin-devs", "feature-devs", "session-reports", "code-reviews",
                     "web-design-guideline", "claude-code-setups"):
            f = check(name, "x", names, brands)
            self.assertIsNotNone(f, name)
            self.assertEqual((f.rule, f.severity, f.category),
                             ("UAS-TYPO-004", Severity.MEDIUM, "typosquat"), name)
            self.assertIn("by ", f.message)

    def test_high_beats_medium(self):
        # "agent-browsers" is a plural of one name and a one-letter typo of the other
        p = {"agent-browser": "a", "agent-browsar": "b"}
        self.assertEqual(check("agent-browsers", "x", p, {}).severity, Severity.HIGH)
        self.assertEqual(check("agent-browsers", "x", {"agent-browser": "a"}, {}).severity,
                         Severity.MEDIUM)

    def test_transposition_and_leetspeak_stay_high(self):
        for name in ("antrhopic", "cl4ude", "0penai", "clawhbu", "fidn-skills"):
            f = check(name, "x", P)
            self.assertIsNotNone(f, name)
        for name in ("cl4ude", "0penai", "agent-brwoser"):
            self.assertEqual(check(name, "x", P).severity, Severity.HIGH, name)

    def test_five_char_transposition_is_high(self):
        f = check("pdfxl", "x", {"pdflx": "a"}, {})
        self.assertEqual(f.severity, Severity.HIGH)

    def test_mixed_separators(self):
        self.assertIsNotNone(check("frontend_desing", "x", P))
        self.assertIsNotNone(check("frontend.desing", "x", P))

    def test_degenerate_input(self):
        self.assertIsNone(check("", "x", P))
        self.assertIsNone(check("", None, P))
        self.assertIsNotNone(check("frontend-desing", None, P))
        self.assertIsNotNone(check("frontend-desing", "", P))
        self.assertIsNone(check("a" * 10000, "x", P))
        self.assertIsNone(check("a-" * 5000, "x", P))

    def test_quiet_names_stay_quiet(self):
        names, brands = load_popular()
        for name in ("trading-bot", "claude-helper"):
            self.assertIsNone(check(name, "x", names, brands), name)

    def test_default_data_is_cached(self):
        self.assertIs(load_popular()[0], load_popular()[0])

    # fix round 2 (R22b)
    def test_lookalike_plus_ending_is_high(self):
        for name in (CYR_C + "laudes", "рolymarkets-bot", CYR_C + "luades"):
            f = check(name, "x", P)
            self.assertEqual((f.rule, f.severity), ("UAS-TYPO-002", Severity.HIGH), name)

    def test_exact_brand_with_ending_is_high(self):
        for name in ("polymarkets-bot", "clawhubs", "clawhubs-bot", "polymarketed-bot",
                     "clawhubr"):
            f = check(name, "x", P)
            self.assertEqual((f.rule, f.severity), ("UAS-TYPO-003", Severity.HIGH), name)

    def test_generic_brand_with_ending_is_medium(self):
        for name in ("codexes", "openais", "claudes-helper", "anthropics-skills"):
            f = check(name, "x", P)
            self.assertEqual((f.rule, f.severity), ("UAS-TYPO-004", Severity.MEDIUM), name)

    def test_typo_plus_ending_is_high(self):
        for name in ("cluades", "clawwhubs", "frontend-desings"):
            f = check(name, "x", P)
            self.assertEqual((f.rule, f.severity), ("UAS-TYPO-001", Severity.HIGH), name)
        self.assertIsNone(check("claude-helpers", "x", P))

    # issue #9: ordinary English forms of a popular name are a similar name (medium), not a near copy (high)
    def test_english_forms_of_popular_names_are_medium(self):
        names, brands = load_popular()
        cases = {"writing-planner": "writing-plans", "theme-factories": "theme-factory",
                 "hyperframes-api": "hyperframes-cli", "claude-codes": "codex", "agent-browsing": "agent-browser",
                 "claude-coder": "codex", "my-coded-notes": "codex", "coders-kit": "codex"}
        for name, pop in cases.items():
            with self.subTest(name=name):
                f = check(name, "x", names, brands)
                self.assertIsNotNone(f, name)
                self.assertEqual((f.rule, f.severity, f.category), ("UAS-TYPO-004", Severity.MEDIUM, "typosquat"))
                self.assertIn("'%s'" % pop, f.message)
                self.assertEqual(f.evidence, name)

    def test_a_clause_of_a_contract_is_no_near_copy_of_claude(self):
        # live run of 1.5.0: AlsKozlov/ru-legal ip-clause-review (terms on intellectual property) was orange for it
        for name in ("ip-clause-review", "contract-clauses", "clause-library"):
            self.assertIsNone(check(name, "acme"), name)
        for name in ("clause", "clause-code", "clause-api-helper", "claudee-tools", "cluade-api", "claud3-skills"):
            self.assertEqual(check(name, "acme").severity, Severity.HIGH, name)

    def test_real_typos_next_to_english_forms_stay_high(self):
        names, brands = load_popular()
        for name in ("writing-plams", "writing-plnas", "theme-factroy", "theme-factorie", "hyperframes-cIi",
                     "hyperframes-cl", "hyperframes-clii", "hyperfranes-cli", "codez-helper", "c0dex", "codexx",
                     "skill-creatos", "skill-craetor", "agent-browses", "frontend-desig", "frontend-desine",
                     "cluade-codes", "writing-planz"):
            with self.subTest(name=name):
                f = check(name, "x", names, brands)
                self.assertIsNotNone(f, name)
                self.assertEqual((f.rule, f.severity), ("UAS-TYPO-001", Severity.HIGH), name)

    def test_english_forms_keep_the_high_findings_of_brands_and_lookalikes(self):
        names, brands = load_popular()
        # the ClawHavoc pattern (an exact brand with an ending) and look-alike letters stay high
        for name in ("clawhubbing", "polymarketing-bot", "clawhubs"):
            with self.subTest(name=name):
                f = check(name, "x", names, brands)
                self.assertEqual((f.rule, f.severity), ("UAS-TYPO-003", Severity.HIGH), name)
        for name in ("theme-factor" + "і" + "es", "writing-pl" + "а" + "nner", "claude-c" + GRK_O + "des",
                     "hyperframes-" + "а" + "pi"):
            with self.subTest(name=name):
                f = check(name, "x", names, brands)
                self.assertEqual((f.rule, f.severity), ("UAS-TYPO-002", Severity.HIGH), name)
        # a one-letter ending swap is similar only for a generic brand word, not for a popular skill name
        self.assertEqual(check("skill-creatos", "x", names, brands).severity, Severity.HIGH)
        self.assertEqual(check("codes", "x", {}, {"codex": {"owner": ["openai"], "exact": True}}).severity,
                         Severity.HIGH)

    # A3-fix item 6: the review's list, from bc84991; only the four names of issue #9 (and the Cyrillic look-alike,
    # whose result is the same) changed, everything else must keep its rule and severity
    REVIEW = {"anthropic-skilIs": None, "anthropic-skiIls": None, "antropic": "UAS-TYPO-001:high",
              "anthropis": "UAS-TYPO-001:high", "anthropid-tools": "UAS-TYPO-001:high", "claudr": "UAS-TYPO-001:high",
              "clauds-helper": "UAS-TYPO-001:high", "claudd": "UAS-TYPO-001:high", "claude-c0de": None,
              "pdf": None, "pdfs": None, "xlsx-pro": None, "docx2": None, "frontend-desing": "UAS-TYPO-001:high",
              "frontend-desinger": "UAS-TYPO-001:high", "c0d3-review": "UAS-TYPO-001:high",
              "rncp-builder": "UAS-TYPO-001:high", "vveb-design-guidelines": "UAS-TYPO-001:high",
              "feature-d3v": "UAS-TYPO-001:high", "skill-creaters": "UAS-TYPO-001:high",
              "skill-creater": "UAS-TYPO-001:high", "theme-factorie": "UAS-TYPO-001:high", "writing-plannner": None,
              "codec": "UAS-TYPO-001:high", "clause": "UAS-TYPO-001:high", "hyperframes-c1l": "UAS-TYPO-001:high",
              "rnc-builder": None, "skil-creators": "UAS-TYPO-001:high", "mcp-bilder": "UAS-TYPO-001:high",
              "openaj": "UAS-TYPO-001:high", "opena1": "UAS-TYPO-001:high", "superpower": "UAS-TYPO-004:medium",
              "superpowerz": "UAS-TYPO-001:high", "brainstormers": None, "systematic-debuggers": None,
              "self-improving-agnt": "UAS-TYPO-001:high", "web-artifacts-bilders": "UAS-TYPO-001:high",
              "code-reveiwer": "UAS-TYPO-001:high", "pr-reveiw-toolkit": "UAS-TYPO-001:high",
              "plug1n-dev": "UAS-TYPO-001:high", "plugn-dev": "UAS-TYPO-001:high", "c1aude-api": "UAS-TYPO-001:high",
              "writing-planner": "UAS-TYPO-004:medium", "theme-factories": "UAS-TYPO-004:medium",
              "claude-codes": "UAS-TYPO-004:medium", "hyperframes-api": "UAS-TYPO-004:medium"}

    def test_the_review_list_keeps_its_findings(self):
        for name, want in self.REVIEW.items():
            with self.subTest(name=name):
                f = check(name, "someone")
                self.assertEqual(None if f is None else "%s:%s" % (f.rule, f.severity.value), want)

    def test_ascii_lookalikes_stay_near_copies(self):
        names, brands = load_popular()
        for name in ("c0d3-review", "rncp-builder", "vveb-design-guidelines", "hyperframes-c1l", "hyperframes-cIi",
                     "c0dex", "theme-fact0ry", "wr1ting-plans", "c1aude-codes",
                     # second review: "cl" of the popular name read as "d", and more digits
                     "hyperframes-di", "agent-5d1-dev", "fr0ntend-de5ign"):
            with self.subTest(name=name):
                f = check(name, "x", names, brands)
                self.assertIsNotNone(f, name)
                self.assertEqual(f.severity, Severity.HIGH, name)

    def test_the_owner_of_the_popular_name_is_still_exempt(self):
        names, brands = load_popular()
        self.assertIsNone(check("writing-planner", "obra", names, brands))
        self.assertIsNone(check("hyperframes-api", "heygen-com", names, brands))

    def test_cache_is_not_poisoned(self):
        names, brands = load_popular()
        with self.assertRaises(TypeError):
            names["zzzzzz-skill"] = "q"
        with self.assertRaises(TypeError):
            brands["zzzzzz"] = {}
        self.assertNotIn("zzzzzz-skill", load_popular()[0])
        self.assertIsNotNone(check("frontend-desing", "x", names, brands))


if __name__ == "__main__":
    unittest.main()
