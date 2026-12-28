"""1.5.1: skills in folders with Russian names or spaces (owner's request of 2026-12-28), and skills whose own name is
Russian or a phrase: found, checked, installed into a folder with a Latin name and removed by it."""
import json
import sys
import unicodedata
import unittest

from tests.helpers import GH_RAW, SCRIPTS, github_routes, load_cli, run_cli_inproc
from tests.test_fetch import _Base as FetchBase
from tests.test_install_skill import CLAUDE, _Base as InstallBase, skill_md

sys.path.insert(0, str(SCRIPTS))
from uaslib import quarantine, targets  # noqa: E402
from uaslib.install_checks import latin_name, skills_inside  # noqa: E402
from uaslib.installer import install_skill, uninstall_preview, uninstall_skill  # noqa: E402
from uaslib.ledger import InstallError  # noqa: E402
from uaslib.meta import TargetError, locate_subpath, resolve_skill_subpath  # noqa: E402
from uaslib.models import Candidate, RepoRef  # noqa: E402
from uaslib.quarantine import fetch_github  # noqa: E402
from uaslib.search import card, listing  # noqa: E402
from uaslib.search.providers_extra import parse_skillsmp  # noqa: E402
from uaslib.search.providers_main import _github_ref  # noqa: E402
from uaslib.search.registry import sanitize_candidate, valid_subpath  # noqa: E402
from uaslib.targets import parse_target, tree_link  # noqa: E402

FOLDER = "ВКР/проверка-договоров"
CODED = "%D0%92%D0%9A%D0%A0/%D0%BF%D1%80%D0%BE%D0%B2%D0%B5%D1%80%D0%BA%D0%B0-%D0%B4%D0%BE%D0%B3%D0%BE%D0%B2%D0%BE%D1%80%D0%BE%D0%B2"


def nfd(text):
    return unicodedata.normalize("NFD", text)


class LinkTest(unittest.TestCase):
    def sub(self, text):
        t = parse_target(text)
        return t.repo.subpath if t.kind == "repo" else None

    def test_a_link_is_read_as_the_browser_copies_it_and_as_people_write_it(self):
        base = "https://github.com/acme/xl/tree/main/"
        self.assertEqual(self.sub(base + CODED), FOLDER)
        self.assertEqual(self.sub(base + FOLDER), FOLDER)
        self.assertEqual(self.sub(base + "AI%20skills/gost-tex-report"), "AI skills/gost-tex-report")
        self.assertEqual(self.sub(base + "%D0%92%D0%9A%D0%A0/SKILL.md?plain=1#L3"), "ВКР/SKILL.md")
        self.assertEqual(self.sub("npx skills add acme/xl --skill проверка-договоров"), "проверка-договоров")
        self.assertEqual(self.sub(base + "skills/%40scope/x"), "skills/@scope/x")
        for text in (base + "技能/合同审查", base + nfd("Отчёт") + "/й"):
            self.assertIsNotNone(self.sub(text), text)

    def test_what_could_lead_astray_or_hide_is_still_refused(self):
        base = "https://github.com/acme/xl/tree/main/"
        for bad in ("%2e%2e/x", "a/%2E%2E/x", "a%2Fb", "a%2F..%2Fb", "a%5Cb", "%5C%5Chost", "a%00b", "a%0Ab", "a%1Bb", "a%7Fb",
                    "%FF%FE", "%D0", "a%zz", "a%2525", "%252e%252e/x", "a%22b", "a%27b", "a%60b", "a%24b", "a%3Bb", "a%26b", "a%7Cb",
                    "a%3Eb", "a%28b", "%20a", "a%20", "a%20/b", "a%20--replace", "a%20-x", "-a", "%2Da",
                    "a%E2%80%8Bb", "a%E2%80%AEb", "a%E2%81%A6b", "a%C2%A0b", "a%C2%ADb", "a%EF%B8%8Fb", "%E3%85%A4", "a%CD%8Fb",
                    "a%E2%80%A8b", "%CC%81a", "a/%CC%81", "a%F3%A0%81%81b", "a%EF%BC%8Fb"):
            t = parse_target(base + bad)
            self.assertEqual((t.kind, t.repo), ("unknown", None), bad)

    def test_owner_and_repository_stay_in_latin_letters(self):
        for text in ("https://github.com/%D0%B0cme/xl/tree/main/a", "https://github.com/аcme/xl/tree/main/a", "acme/хl"):
            self.assertEqual(parse_target(text).kind, "unknown", text)

    def test_the_link_shown_is_readable_and_leads_back_to_the_same_folder(self):
        self.assertEqual(tree_link("acme/xl", FOLDER), "https://github.com/acme/xl/tree/HEAD/" + FOLDER)
        self.assertEqual(tree_link("acme/xl", "AI skills/x"), "https://github.com/acme/xl/tree/HEAD/AI%20skills/x")
        self.assertEqual(tree_link("acme/xl", ""), "https://github.com/acme/xl")
        self.assertEqual(tree_link("acme/xl", "a b", "1" * 40), "https://github.com/acme/xl/tree/%s/a%%20b" % ("1" * 40))
        for sub in (FOLDER, "AI skills/x", "skills/pdf"):
            self.assertEqual(self.sub(tree_link("acme/xl", sub)), sub)


class CatalogTest(unittest.TestCase):
    def test_subpaths_of_catalogs(self):
        for good in (FOLDER, "AI skills/x", "skills/pdf", ""):
            self.assertTrue(valid_subpath(good), good)
        for bad in ("a\u200bb", "../x", " a", "a ", "a\\b", "x" * 201, "a\nb", "a%20b", None):
            self.assertFalse(valid_subpath(bad), bad)
        self.assertEqual(_github_ref("https://github.com/acme/xl/tree/main/" + CODED), ("acme/xl", FOLDER))
        self.assertIsNone(_github_ref("https://github.com/acme/xl/tree/main/a%2F..%2Fb"))

    def test_skillsmp_finds_in_russian_folders_are_kept_under_the_name_of_the_folder(self):
        # their list strips every other letter from a name: "создание-презентации-…-в-python" is "python" there
        def item(name, folder):
            return {"name": name, "description": "Проверка договоров", "stars": 9, "updatedAt": 1790000000, "skillUrl":
                    "https://skillsmp.com/creators/a/b/" + name, "githubUrl": "https://github.com/acme/xl/tree/main/" + folder}
        found = parse_skillsmp({"data": {"skills": [
            item("python", CODED + "-python"), item("itmo-vkr", "%D0%92%D0%9A%D0%A0/itmo-vkr"), item("gost", "AI%20skills/gost")]}}, 9)
        self.assertEqual([(c.name, c.subpath) for c in found], [
            ("проверка-договоров-python", FOLDER + "-python"), ("itmo-vkr", "ВКР/itmo-vkr"), ("gost", "AI skills/gost")])

    def test_the_link_of_a_find_names_its_folder(self):
        for sub in (FOLDER, "AI skills/x"):
            c = sanitize_candidate(Candidate(name="x", kind="skill", repo="acme/xl", subpath=sub, url=tree_link("acme/xl", sub)))
            self.assertEqual(c.url, tree_link("acme/xl", sub))
            page = "https://skillsmp.com/creators/a/b/x"
            self.assertEqual(listing._checkable(page, "acme/xl", sub), (tree_link("acme/xl", sub), page))
        c = sanitize_candidate(Candidate(name="x", kind="skill", repo="acme/xl", subpath=FOLDER, url="https://evil.example/" + FOLDER))
        self.assertEqual(c.url, "https://github.com/acme/xl")  # a stranger's address is replaced as before

    def test_the_card_of_a_checked_find_links_the_folder(self):
        made = card.of_meta({"mark": "green", "asked": "acme/xl --skill x", "target": {"repo": "acme/xl", "subpath": "AI skills/x"}})
        self.assertIn("https://github.com/acme/xl/tree/HEAD/AI%20skills/x", json.dumps(made, ensure_ascii=False))


class FolderTest(FetchBase):
    def test_a_skill_in_a_russian_folder_is_downloaded(self):
        text = "---\nname: договоры\ndescription: Договоры.\n---\n\nПроверь.\n"
        for folder in (FOLDER, "AI skills/x"):
            gh = self.gh(github_routes("acme", "xl", {"README.md": "# xl\n", folder + "/SKILL.md": text, folder + "/a.md": "б\n"}))
            qid, meta = fetch_github(gh, RepoRef("acme", "xl", None, folder), official=False)
            self.assertEqual((meta.subpath, self.files(qid)), (folder, ["SKILL.md", "a.md"]))
            self.assertTrue(all(u.isascii() and " " not in u for u in self.requested(GH_RAW)))
            self.assertNotIn(" ", meta.source)
            self.assertEqual(parse_target(meta.source).repo.subpath, folder)
            self.assertEqual(skills_inside(meta, quarantine.files_dir(qid))["links"], [meta.source])

    def test_the_two_spellings_of_one_letter_are_one_folder(self):
        class E:
            def __init__(self, path):
                self.path, self.type = path, "blob"
        there = nfd("Отчёты/мой-отчёт")  # "ё" and "й" as two signs each, as some computers write them
        entries = [E(there + "/SKILL.md"), E("README.md")]
        self.assertEqual(locate_subpath(entries, "Отчёты/мой-отчёт"), there)
        self.assertEqual(locate_subpath(entries, "Отчёты/мой-отчёт/SKILL.md"), there)
        self.assertEqual(resolve_skill_subpath(entries, "Мой-Отчёт"), there)
        self.assertEqual(resolve_skill_subpath(entries, "другой", lambda folder: nfd("Другой")), there)
        with self.assertRaises(TargetError):
            locate_subpath(entries, "Отчёты/мой")


class NameTest(InstallBase):
    def test_latin_names(self):
        for text, name in (
                ("Проверка договоров по ГК РФ", "proverka-dogovorov-po-gk-rf"), ("создание-презентации-в-python", "sozdanie-prezentatsii-v-python"),
                ("Подъёмный кран: щит, чай & эхо", "podemnyy-kran-shchit-chay-ekho"), ("My Great Skill", "my-great-skill"),
                ("excel_helper", "excel-helper"), ("XL", "xl"), ("Résumé builder", "resume-builder"), ("Звіт її", "zvit-yiyi"),
                (nfd("мой-отчёт"), "moy-otchet")):
            self.assertEqual(latin_name(text), name)
        long = latin_name("Генерация подробного плана и текста презентации по теме работы с файлами в Python")
        self.assertTrue(len(long) <= 64 and long.startswith("generatsiya-podrobnogo-plana") and not long.endswith("-"), long)

    def test_no_name_is_made_of_what_is_no_name(self):
        for bad in ("..", "../evil", "a/b", "a\\b", "xl\n", "con", "Con", "x" * 65, "", "   ", None, ["a"], "合同审查", "x\u200by", "a\u202eb",
                    "$(x)", "a;b", "<b>", "`a`", "a|b", "п" * 300, "%2e", "сode-review", "Прoверка"):  # the last two mix alphabets
            self.assertIsNone(latin_name(bad), bad)

    def test_a_skill_with_a_russian_name_is_installed_and_removed_by_its_latin_name(self):
        said = "Проверка договоров по ГК РФ"
        qid = self.make_q({"SKILL.md": skill_md(name=json.dumps(said, ensure_ascii=False))})
        before = (quarantine.files_dir(qid) / "SKILL.md").read_bytes()
        done = self.install(qid)
        self.assertEqual((done["name"], done["name_in_skill"]), ("proverka-dogovorov-po-gk-rf", said))
        there = self.home / ".claude/skills" / "proverka-dogovorov-po-gk-rf" / "SKILL.md"
        self.assertEqual(there.read_bytes(), before)  # its files stay as they were checked
        self.assertEqual(uninstall_preview("proverka-dogovorov-po-gk-rf", ledger=self.L)["name"], done["name"])
        uninstall_skill("proverka-dogovorov-po-gk-rf", ledger=self.L)
        self.assertFalse(there.exists())

    def test_a_removal_takes_the_name_the_user_sees_in_the_app(self):
        self.install(self.make_q({"SKILL.md": skill_md(name='"Проверка договоров"')}))
        code, out = run_cli_inproc(load_cli(), ["uninstall", "Проверка договоров"])
        self.assertEqual((code, out.get("name"), out.get("dry_run")), (0, "proverka-dogovorov", True), out)
        for name, why in (("Другой скилл", "not_installed"), ("../proverka-dogovorov", "invalid_name")):
            code, out = run_cli_inproc(load_cli(), ["uninstall", name])
            self.assertEqual((code, out["error"]["code"]), (3, why), out)

    def test_a_plain_name_says_nothing_more(self):
        self.assertNotIn("name_in_skill", self.install(self.make_q()))

    def test_a_name_in_another_script_takes_the_name_of_its_folder(self):
        done = self.install(self.make_q({"SKILL.md": skill_md(name='"合同审查"')}))  # make_q: the folder is skills/xl
        self.assertEqual((done["name"], done["name_in_skill"]), ("xl", "合同审查"))

    def test_a_look_alike_name_is_refused_and_not_mended(self):
        with self.assertRaises(InstallError) as e:
            self.install(self.make_q({"SKILL.md": skill_md(name='"\u0441ode review"')}))  # a Russian "s" before Latin letters
        self.assertEqual(e.exception.code, "invalid_name")
        self.refused("invalid_name", self.install, self.make_q({"SKILL.md": skill_md(name='"c\u03bfde 审查"')}))  # a Greek "o"

    def test_two_skills_with_one_latin_name_do_not_replace_each_other(self):
        self.install(self.make_q({"SKILL.md": skill_md(name='"Мой отчёт"')}))
        other = self.make_q({"SKILL.md": skill_md(name='"мой-отчет"', body="Another one.")})
        with self.assertRaises(Exception) as e:
            self.install(other)
        self.assertNotEqual(getattr(e.exception, "code", ""), "invalid_name")


if __name__ == "__main__":
    unittest.main()
