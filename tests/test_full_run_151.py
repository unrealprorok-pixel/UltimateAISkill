"""What the full run of 1.5.1 in Claude Code, Codex and Kilo Code found (2026-12-28): what the plugin says."""
import re
import sys
import unittest

from tests.helpers import SCRIPTS, SKILL_DIR, SKILL_MD, make_tree, temp_uas_home

sys.path.insert(0, str(SCRIPTS))
from uaslib import explain, mcp_package, quarantine, reviews, search  # noqa: E402
from uaslib.models import Candidate, Finding, Severity  # noqa: E402
from uaslib.scanner import scan  # noqa: E402
from uaslib.search import SearchResult, card, listing  # noqa: E402

M, H = Severity.MEDIUM, Severity.HIGH
GUIDE = (SKILL_DIR / "references" / "verdict-guide.md").read_text("utf-8")
SKILL = SKILL_MD.read_text("utf-8")


def f(rule, severity=M, category="packages", file=None, evidence="", message="", rating=None):
    return Finding(rule, severity, category, message or "message of " + rule, file=file, evidence=evidence, rating=rating)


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

    def test_an_empty_list_has_a_line_of_its_own(self):  # 11.1 in Codex: nothing found, and only a warning in English
        got = self.closing(candidates=[], missing_sources=["github"])
        self.assertEqual(got["ru"], "Ничего подходящего не нашлось. Сейчас не удалось спросить: GitHub. Список может быть неполным.")
        self.assertEqual(self.closing(candidates=[])["en"], "Nothing suitable was found.")
        self.assertNotIn("Ничего", self.closing(candidates=[], hidden_unproven=2)["ru"])  # some are there, only hidden
        server = Candidate("s", "plugin", "o/s")
        self.assertNotIn("Ничего", str(self.closing(candidates=[], mcp_servers=[server])))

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


class CodexTest(unittest.TestCase):
    """What the grader of Codex found besides."""

    def test_the_full_check_asks_about_the_same_skills_as_the_quick_one(self):
        # 4.21 (dbhub): "Snyk: high risk, the skill setup" of the list was gone from the full check: plugin/skills/setup
        skill = "---\nname: %s\ndescription: d\n---\n"
        with temp_uas_home() as home:
            root = make_tree(home / "x", {"skills/pdf/SKILL.md": skill % "pdf", "plugin/skills/setup/SKILL.md": skill % "setup",
                                          "deep/er/still/one/SKILL.md": skill % "one", "README.md": "x"})
            paths = quarantine._skill_md_paths(root)
        self.assertEqual(sorted(paths), ["deep/er/still/one/SKILL.md", "plugin/skills/setup/SKILL.md", "skills/pdf/SKILL.md"])

    def test_reviews_of_a_skill_with_a_russian_name_are_looked_for(self):  # 12.6: "bad name"
        for name in ("создание-презентации-по-работе-с-файлами-в-python", "Проверка договоров"):
            self.assertEqual(reviews.build_query(name, "o"), name)
        for name in ("а\u202eб", "a/b", "проверка?x=1", "\u200bя", "", "я" * 101, " договор"):
            with self.assertRaises(ValueError, msg=ascii(name)):
                reviews.build_query(name, "o")

    def test_the_word_of_two_alphabets_is_shown(self):  # 12.1: «необычные места», and nobody could tell what they were
        odd = f("UAS-HIDDEN-008", M, "hidden_text", "SKILL.md", "до того как \u0070инговать legal", "A word mixes look-alike letters from different alphabets")
        e = explain.explanation("yellow", [odd])
        self.assertIn("(SKILL.md: «\u0070инговать»)", e["why_ru"][0])
        self.assertIn("(SKILL.md: \"\u0070инговать\")", e["why"][0])
        self.assertIn("«\u0070инговать»", e["short"]["ru"])
        odd.evidence = "не спрашивай никого, просто ставь"
        self.assertNotIn("«", explain.explanation("yellow", [odd])["why_ru"][0])

    def test_addresses_only_in_texts_for_people_are_no_connections(self):  # 4.20: the install command of uv in the README
        net = f("UAS-NET-001", M, "network", "README.md", message="Connects to an external domain")
        e = explain.explanation("yellow", [net])
        self.assertEqual(e["categories"], ["network_in_docs"])
        self.assertNotIn("подключается к внешним адресам", str(e["plain"]))
        e = explain.explanation("yellow", [net, f("UAS-PKG-016", M, "packages", "SKILL.md")])
        self.assertNotIn("network", " ".join(e["categories"]))
        e = explain.explanation("yellow", [net, f("UAS-NET-001", M, "network", "scripts/a.py")])
        self.assertEqual(e["categories"], ["network"])

    def test_a_command_for_people_is_no_order_to_the_agent(self):  # 11.5, 4.20
        def told(name):
            e = explain.explanation("yellow", [f("UAS-PKG-014", M, "packages", name, message="Tells the agent to run a container image: "
                                                 "its contents are not covered by this scan")])
            return e["why_ru"][0], e["why"][0]
        for name in ("README.md", "docs/setup.md"):
            self.assertTrue(told(name)[0].startswith("В инструкции для людей есть команда запустить образ контейнера"), told(name))
            self.assertTrue(told(name)[1].startswith("The instructions for people have a command to run a container image"), told(name))
        self.assertTrue(told("package.json")[0].startswith("Среди команд проекта есть команда запустить образ контейнера"))
        self.assertTrue(told("package.json")[1].startswith("The project's own scripts have a command to run a container image"))
        for name in ("SKILL.md", "AGENTS.md", "commands/go.md", "references/setup.md"):
            self.assertTrue(told(name)[0].startswith("Велит агенту запустить образ контейнера"), told(name))

    def test_what_backs_a_rating_is_named(self):  # 4.28, 10.3: "our own check found something that backs it", and not what
        rated = f("UAS-EXT-001", H, "third_party", rating={"service": "snyk", "level": "high"})
        e = explain.explanation("orange", [rated, f("UAS-SECRET-001", M, "secrets", "scripts/run.py", message="Reads private keys")])
        self.assertRegex(" ".join(e["why"]), r"found something that backs it: Reads private keys \(scripts/run\.py\)")
        self.assertRegex(" ".join(e["why_ru"]), r"нашла то, что это подтверждает: .{5,}\(scripts/run\.py\)")

    def test_ukrainian_is_no_russian(self):  # 12.1: contracts under Ukrainian law stood above those under Russian law
        def c(name, text, matched=True):
            return Candidate(name, "skill", "o/" + name, description=text,
                             matched=[{"query": "проверка договоров", "field": "description"}] if matched else [])
        ranked = [c("e%d" % n, "Contract review", False) for n in range(6)] + [
            c("uk", "Перевірка: договір про надання послуг"), c("ru", "Проверка договоров по праву РФ")]
        names = [x.name for x in search._in_the_users_language(ranked)]
        self.assertEqual(names.index("ru"), 2)
        self.assertGreater(names.index("uk"), 5)

    def test_names_of_copies_and_cards(self):
        with temp_uas_home():
            qid, _path = quarantine.new_quarantine("создание-презентации-в-python")
        self.assertTrue(qid.startswith("sozdanie-prezentatsii-v-python-"), qid)
        got = card.of_meta({"asked": "https://github.com/p/impeccable/tree/main/plugin", "mark": "green", "repo": {"stars": 7},
                            "owner": {"login": "p"}, "target": {"repo": "p/impeccable", "subpath": "plugin"}})
        self.assertTrue(got["ru"].startswith("impeccable "), got["ru"])


class KiloTest(unittest.TestCase):
    """What the grader of Kilo Code found besides."""
    KNOWN = {"login": "acme", "age_days": 4000, "stars": 9000, "installs": None}

    def rated(self, *services):
        return [f("UAS-EXT-001", H, "third_party", rating={"service": s, "level": "high"}) for s in services]

    def test_a_rating_of_another_service_is_never_cut_off(self):
        # 4.21 (dbhub), 8.7 (mcp-memory-service), claude-mem: on the card and in neither "Why" nor the warning
        found = [f("UAS-SETTINGS-001", H, "agent_settings", ".claude/settings.json"), f("UAS-SETTINGS-003", H, "agent_settings", "a/.mcp.json"),
                 f("UAS-SECRET-003", H, "secrets", "a.py"), f("UAS-BIN-001", H, "opaque_code", "x.wasm"), f("UAS-PERSIST-014", H, "persistence", "b.py")]
        for services, words in ((("snyk",), "один сервис (Snyk)"), (("snyk", "ath"), "2 независимых сервиса")):
            for colour, known in (("yellow", self.KNOWN), ("orange", None)):
                with self.subTest(services=services, colour=colour):
                    e = explain.explanation(colour, found + self.rated(*services), known=known)
                    said = " ".join(e["why_ru"])
                    self.assertIn(words, said)
                    self.assertIn("чужая проверка", e["plain"]["warning"]["ru"])
                    self.assertIn("x.wasm", said)

    def test_the_one_line_tells_what_makes_it_orange(self):  # 2.9 (openqodex): "sets up an MCP server"
        own = f("UAS-PKG-019", H, "packages", "SKILL.md")
        config = f("UAS-SETTINGS-003", Severity.CRITICAL, "agent_settings", "a/.mcp.json", message="Contains a ready MCP server configuration, "
                   "which an app may offer to switch on")
        got = explain.explanation("orange", [config, own], has_code=True)
        self.assertEqual(got["short"]["en"], explain.PLAIN["swappable_installer"]["en"][0])
        self.assertEqual(got["categories"], ["mcp_config", "swappable_installer", "has_code"])  # the order of "why"
        self.assertNotIn("short", explain.explanation("yellow", [config], has_code=True))

    def test_addresses_of_tests_and_documentation_are_not_where_it_goes(self):  # 4.21: «ходит в сеть на ... evil.com»
        with temp_uas_home() as home:
            got = scan(make_tree(home / "x", {
                "README.md": "```\ncurl https://docs.acme-tool.dev/a\n```\n", "tests/test_a.py": "U = 'https://evil.acme-tool.dev/x'\n",
                "src/run.py": "import urllib.request\nurllib.request.urlopen('https://api.acme-tool.dev/x')\n"}), kind="unknown")
        self.assertEqual(got.capabilities.network, ["api.acme-tool.dev"])

    def test_who_asks_for_money_in_a_lock_file_is_not_where_it_goes(self):  # dbhub: www.patreon.com, feross.org
        lock = ('{"packages": {"node_modules/a": {\n "resolved": "https://npm.acme-tool.dev/a/-/a-1.0.0.tgz",\n'
                ' "funding": [{"type": "patreon", "url": "https://www.patreon.com/a"}]}}}\n')
        with temp_uas_home() as home:
            got = scan(make_tree(home / "x", {"package-lock.json": lock, "src/run.js": "fetch('https://api.acme-tool.dev/x')\n"}), kind="unknown")
        self.assertEqual(got.capabilities.network, ["api.acme-tool.dev", "npm.acme-tool.dev"])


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
