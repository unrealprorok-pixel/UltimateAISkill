"""Task 21b: matching by meaning (R32: tokens, stemming-lite, synonyms, weights) and robots.txt rules."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import RESPONSES, SCRIPTS, SKILL_DIR

sys.path.insert(0, str(SCRIPTS))
from uaslib.robots import parse_robots, robots_allows  # noqa: E402
from uaslib.scanner import scan  # noqa: E402
from uaslib.search.matching import (  # noqa: E402
    FIELDS, load_synonyms, match, prepare, stem, strength, tokens,
)

DATA = SKILL_DIR / "data"


class TokenTest(unittest.TestCase):
    def test_tokens_split_separators_and_camel_case(self):
        self.assertEqual(tokens("VideoClipper-pro_v2.final"), ["video", "clipper", "pro", "v2", "final"])
        self.assertEqual(tokens("PDFToMarkdown"), ["pdf", "to", "markdown"])
        self.assertEqual(tokens("Ёлка  ТАБЛИЦА"), ["елка", "таблица"])
        self.assertEqual(tokens("1С:Предприятие"), ["1с", "предприятие"])
        self.assertEqual(tokens(None), [])
        self.assertLessEqual(len(tokens("a " * 100_000)), 1000)

    def test_stemming_lite(self):
        for word, want in (("tests", "test"), ("testing", "test"), ("tested", "test"), ("tester", "test"),
                           ("spreadsheets", "spreadsheet"), ("libraries", "library"), ("boxes", "box"),
                           ("matches", "match"), ("running", "run"), ("clipper", "clip"), ("videos", "video"),
                           ("status", "status"), ("analysis", "analysis"), ("class", "class"), ("pdf", "pdf"),
                           ("docs", "doc"), ("user", "user")):
            self.assertEqual(stem(word), want, word)
        for a, b in (("parse", "parsing"), ("image", "images"), ("generate", "generating"), ("slide", "slides"),
                     ("browser", "browse"), ("таблица", "таблицы"), ("таблица", "таблицами"),
                     ("презентация", "презентации"), ("документ", "документов"), ("нарезка", "нарезки")):
            self.assertEqual(stem(a), stem(b), (a, b))
        self.assertEqual(stem("1c"), "1c")

    def test_stemming_is_consistent_across_forms(self):
        # fix round 1 (M2): the suffix pass runs to a fixed point, so -er and -ed forms agree
        for group in (("filter", "filtering", "filtered", "filters"), ("render", "rendering", "rendered"),
                      ("order", "ordering", "ordered", "orders"), ("embed", "embedding", "embeddings", "embedded"),
                      ("test", "tester", "testers", "testing"), ("convert", "converter", "converting")):
            self.assertEqual({stem(w) for w in group}, {stem(group[0])}, group)

    def test_exceptions_hold_through_inflections_and_short_roots_agree(self):
        # fix round 2 (NB4)
        for group in (("letter", "lettering", "letters"), ("border", "bordered"), ("number", "numbered", "numbering"),
                      ("master", "mastering"), ("summer", "summering"), ("docker", "dockers"),
                      ("make", "maker", "making", "makes", "makers"), ("code", "coder", "coding", "codes", "coders")):
            self.assertEqual({stem(w) for w in group}, {stem(group[0])}, group)
        for a, b in (("lettering", "let"), ("bordered", "bord"), ("numbered", "numb"), ("mastering", "mast"),
                     ("summering", "sum")):
            self.assertNotEqual(stem(a), stem(b), (a, b))

    def test_stemming_makes_no_false_relatives(self):
        # fix round 1 (M2): a minimum stem length and a few exceptions
        for a, b in (("docker", "dock"), ("string", "str"), ("news", "new"), ("hammer", "ham"),
                     ("почта", "почти"), ("poster", "post"), ("letter", "let"), ("corner", "corn")):
            self.assertNotEqual(stem(a), stem(b), (a, b))


class MatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.syn = load_synonyms()

    def m(self, query, **fields):
        return match(prepare(query, self.syn), fields)

    def test_fields_are_weighted_name_over_keywords_over_description(self):
        name, _f = self.m("excel", name="excel-tools")
        keys, _f = self.m("excel", keywords="excel office")
        desc, _f = self.m("excel", description="Works with Excel files")
        self.assertGreater(name, keys)
        self.assertGreater(keys, desc)
        self.assertGreater(desc, 0)

    def test_synonyms_match_with_less_weight(self):
        direct, fields = self.m("spreadsheet", name="spreadsheet-kit")
        synonym, sfields = self.m("spreadsheet", name="excel-kit")
        self.assertGreater(synonym, 0)
        self.assertGreater(direct, synonym)
        self.assertEqual((fields, sfields), (["name"], ["name"]))
        self.assertGreater(self.m("таблица", description="Edit xlsx files")[0], 0)  # Russian to English
        self.assertGreater(self.m("нарезка видео", name="video-clipper")[0], 0)
        self.assertGreater(self.m("1С", name="bsl-language-server")[0], 0)

    def test_every_word_must_match_and_stopwords_are_skipped(self):
        self.assertEqual(self.m("excel charts", name="excel-tools"), (0.0, []))
        self.assertGreater(self.m("excel charts", name="excel-tools", description="draws charts")[0], 0)
        self.assertGreater(self.m("a skill for excel", name="excel-tools")[0], 0)
        self.assertGreater(self.m("скилл для excel", name="excel-tools")[0], 0)
        self.assertGreater(self.m("skill", name="skill-creator")[0], 0)  # only stopwords: they are kept

    def test_matched_fields_list_every_field_with_a_hit(self):
        _p, fields = self.m("excel", name="excel-tools", repo="acme/excel", description="Excel helper")
        self.assertEqual(fields, ["name", "repo", "description"])
        self.assertTrue(set(fields) <= set(FIELDS))

    def test_a_phrase_counts_in_a_field_only_when_the_field_holds_all_its_words(self):
        # DeepSeek Harness test of 0.3.4: "code graph" counted as a name match of graph-flow-gnn ("graph" in the
        # name, "code" only in the description), and an unrelated official skill took the first place
        _p, fields = self.m("code graph", name="graph-flow-gnn", description="Write dgf code for a graph model")
        self.assertEqual(fields, ["description"])
        _p, fields = self.m("code graph", name="code-review-graph", description="A code graph for reviews")
        self.assertEqual(fields, ["name", "description"])

    def test_a_phrase_spread_over_fields_counts_in_the_weakest(self):
        points, fields = self.m("code graph", name="graph-tools", description="Writes code")
        self.assertGreater(points, 0)
        self.assertEqual(fields, ["description"])

    def test_strength_of_a_phrase(self):
        s = lambda q, **f: strength(prepare(q, self.syn), f)  # noqa: E731
        self.assertEqual(s("code graph", name="code-graph-rag"), 1.0)
        self.assertAlmostEqual(s("code graph", name="graph-flow-gnn", description="code for a graph"), 1 / 3)
        self.assertAlmostEqual(s("spreadsheet", name="excel-kit"), 0.6)
        self.assertAlmostEqual(s("excel", description="tables or CSV files"), 0.2)
        self.assertEqual(s("code graph", name="graph-tools"), 0.0)
        self.assertEqual(strength(None, {"name": "x"}), 0.0)

    def test_whole_phrase_in_the_name_ranks_first(self):
        both, _f = self.m("pdf tools", name="pdf-tools")
        apart, _f = self.m("pdf tools", name="tools-for-pdf")
        self.assertGreater(both, apart)

    def test_no_substring_false_hits(self):
        self.assertEqual(self.m("excel", name="excellent-writer")[0], 0.0)
        self.assertEqual(self.m("go", name="google-docs")[0], 0.0)

    def test_empty_queries(self):
        for q in ("", "   ", "!!!", None, 5):
            self.assertIsNone(prepare(q, self.syn))


class SynonymDataTest(unittest.TestCase):
    def test_shipped_synonyms_are_valid_and_modest(self):
        doc = json.loads((DATA / "synonyms.json").read_text(encoding="utf-8"))
        groups = doc["groups"]
        self.assertTrue(30 <= len(groups) <= 60, len(groups))
        cats = json.loads((DATA / "categories.json").read_text(encoding="utf-8"))
        sub_ids = {s["id"] for g in cats["groups"] for s in g["subcategories"]}
        ids = set()
        for g in groups:
            self.assertNotIn(g["id"], ids)
            ids.add(g["id"])
            self.assertIn(g["category"], sub_ids, g["id"])
            self.assertTrue(g["en"], g["id"])
            for term in g["en"] + g["ru"]:
                self.assertEqual(len(tokens(term)), 1, term)
            for term in g["ru"]:
                self.assertFalse(term.isascii(), term)
        index = load_synonyms()
        self.assertGreaterEqual(len(index), 200)
        # fix round 1 (M3): words that pull in unrelated skills are not synonyms
        terms = {term for g in groups for term in g["en"] + g["ru"]}
        # 0.3.5: "pivot" made "tunneling-and-pivoting" (network tunnels) a name match of "excel"
        for noisy in ("highlights", "cv", "word", "sheet", "support", "post", "store", "pivot"):
            self.assertNotIn(noisy, terms)
        for need in ("office.excel", "video.editing", "video.shorts", "office.pdf", "quality.testing",
                     "devops.ci-cd", "ru.1c", "quality.code-docs"):
            self.assertIn(need, {g["category"] for g in groups})

    def test_a_broken_synonym_file_means_no_synonyms(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.json"
            for text in ("{nope", "[]", '{"groups": 5}', '{"groups": [1, {"id": "x", "en": "excel"}]}',
                         "[" * 100_000):
                path.write_text(text, encoding="utf-8")
                syn = load_synonyms(path)
                self.assertEqual(len(syn), 0, text[:20])
                self.assertEqual(match(prepare("spreadsheet", syn), {"name": "excel-kit"})[0], 0.0)

    def test_the_data_file_is_clean_for_our_own_scanner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "data-only"
            root.mkdir()
            (root / "SKILL.md").write_text("---\nname: data-only\ndescription: data\n---\n", encoding="utf-8")
            (root / "synonyms.json").write_bytes((DATA / "synonyms.json").read_bytes())
            report = scan(root, kind="skill")
        self.assertEqual([f for f in report.findings if f.severity.value != "low"], [])
        self.assertEqual(report.capabilities.network, [])


class RobotsTest(unittest.TestCase):
    def test_the_real_skills_sh_robots_txt(self):
        rules = parse_robots((RESPONSES / "skills_sh_robots.txt").read_text(encoding="utf-8"))
        for path, ok in (("/api/search", False), ("/api/", False), ("/search", False), ("/search?q=x", False),
                         ("/searchlight/x/y", False), ("/internal/x", False), ("/debug-security/a", False),
                         ("/anthropics/skills/xlsx", True), ("/sitemap.xml", True),
                         ("/sitemap-skills-1.xml", True), ("/tele/audit", True), ("/", True), ("/robots.txt", True)):
            self.assertEqual(robots_allows(rules, path), ok, path)

    def test_longest_match_wins_and_allow_wins_a_tie(self):
        rules = parse_robots("User-agent: *\nDisallow: /a\nAllow: /a/b\nDisallow: /a/b/c\n")
        self.assertFalse(robots_allows(rules, "/a/x"))
        self.assertTrue(robots_allows(rules, "/a/b/x"))
        self.assertFalse(robots_allows(rules, "/a/b/c/d"))
        rules = parse_robots("User-agent: *\nDisallow: /x\nAllow: /x\n")
        self.assertTrue(robots_allows(rules, "/x"))
        self.assertTrue(robots_allows(parse_robots("User-agent: *\nDisallow:\n"), "/anything"))

    def test_wildcards(self):
        rules = parse_robots("User-agent: *\nDisallow: /*.xml$\nDisallow: /p*/secret\n")
        self.assertFalse(robots_allows(rules, "/sitemap.xml"))
        self.assertTrue(robots_allows(rules, "/sitemap.xml.html"))
        self.assertFalse(robots_allows(rules, "/pages/a/secret/x"))
        self.assertTrue(robots_allows(rules, "/other/secret"))

    def test_groups_and_our_product_token(self):
        text = ("# comment\nUser-agent: OtherBot\nDisallow: /\n\nUser-agent: *\nDisallow: /private\n"
                "Sitemap: https://example.org/s.xml\n")
        rules = parse_robots(text)
        self.assertTrue(robots_allows(rules, "/public"))
        self.assertFalse(robots_allows(rules, "/private/x"))
        ours = parse_robots("User-agent: *\nDisallow: /\n\nUser-agent: ultimateaiskill\nUser-agent: X\nAllow: /\n")
        self.assertTrue(robots_allows(ours, "/x"))
        self.assertFalse(robots_allows(parse_robots("User-agent: *\nDisallow: /\n"), "/x"))
        self.assertTrue(robots_allows(parse_robots(""), "/x"))

    def test_hostile_robots_txt_fails_closed(self):
        # fix round 1 (I2c): a file past a cap is never half read: everything but robots.txt is disallowed
        text = "User-agent: *\n" + "Disallow: /" + "*a" * 5000 + "\n" + "Disallow: /x\n" * 100_000
        rules = parse_robots(text)
        self.assertLessEqual(len(rules), 1)
        self.assertFalse(robots_allows(rules, "/y" + "a" * 3000))
        self.assertTrue(robots_allows(rules, "/robots.txt"))

    def test_a_rule_after_many_rules_or_lines_still_counts(self):
        # fix round 1 (I2c): RFC 9309 asks for at least 500 KiB to be parsed
        many_allows = "User-agent: *\n" + "".join("Allow: /zz%d\n" % i for i in range(1000)) + "Disallow: /api/\n"
        self.assertFalse(robots_allows(parse_robots(many_allows), "/api/x"))
        many_comments = "User-agent: *\n" + "#\n" * 20_000 + "Disallow: /api/\n"
        self.assertFalse(robots_allows(parse_robots(many_comments), "/api/x"))
        too_many = "User-agent: *\n" + "".join("Allow: /zz%d\n" % i for i in range(20_000)) + "Disallow: /api/\n"
        self.assertFalse(robots_allows(parse_robots(too_many), "/zz5"))  # past the rule cap: closed
        too_long = "User-agent: *\nAllow: /\n" + "#" * 600_000 + "\n"
        self.assertFalse(robots_allows(parse_robots(too_long), "/x"))

    def test_a_byte_order_mark_does_not_hide_the_rules(self):
        # fix round 1 (I2a)
        real = (RESPONSES / "skills_sh_robots.txt").read_text(encoding="utf-8")
        rules = parse_robots("\ufeff" + real)
        self.assertFalse(robots_allows(rules, "/api/x"))
        self.assertTrue(robots_allows(rules, "/sitemap.xml"))

    def test_percent_encoding_is_normalised(self):
        # fix round 1 (I2b), RFC 9309 2.2.2: /foo/bar/%62%61%7A is /foo/bar/baz
        self.assertFalse(robots_allows(parse_robots("User-agent: *\nDisallow: /%61pi/\n"), "/api/x"))
        self.assertFalse(robots_allows(parse_robots("User-agent: *\nDisallow: /api/\n"), "/%61pi/x"))
        self.assertFalse(robots_allows(parse_robots("User-agent: *\nDisallow: /foo/bar/baz\n"), "/foo/bar/%62%61%7A"))
        self.assertFalse(robots_allows(parse_robots("User-agent: *\nDisallow: /%c3%a4/\n"), "/\u00e4/x"))
        # a reserved character stays encoded: %2F is not a path separator
        self.assertTrue(robots_allows(parse_robots("User-agent: *\nDisallow: /a%2Fb\n"), "/a/b"))

    def test_a_long_pattern_in_another_agents_group_is_ignored(self):
        # fix round 2 (NB5): only the groups that apply to us can close everything
        long = "/" + "a" * 3000
        others = "User-agent: OtherBot\nDisallow: %s\n\nUser-agent: *\nDisallow: /api/\n" % long
        rules = parse_robots(others)
        self.assertTrue(robots_allows(rules, "/sitemap.xml"))
        self.assertFalse(robots_allows(rules, "/api/x"))
        ours = "User-agent: *\nDisallow: %s\nAllow: /\n" % long
        self.assertFalse(robots_allows(parse_robots(ours), "/sitemap.xml"))

    def test_our_product_token_with_a_version(self):
        # fix round 1 (M8)
        text = "User-agent: *\nAllow: /\n\nUser-agent: UltimateAISkill/1.0\nDisallow: /\n"
        self.assertFalse(robots_allows(parse_robots(text), "/x"))


if __name__ == "__main__":
    unittest.main()
