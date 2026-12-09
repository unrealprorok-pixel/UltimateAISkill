"""Owner decision 2026-12-05: with no Python, the agent explains why it is needed and, after the user's yes, installs it
with one command from an official source, as references/python-setup.md says."""
import re
import unittest

from tests.helpers import SKILL_DIR, SKILL_MD

GUIDE = SKILL_DIR / "references" / "python-setup.md"
WINGET = ("winget install --exact --id Python.Python.3.14 --source winget --scope user "
          "--accept-package-agreements --accept-source-agreements")
RU = ("«Чтобы проверять скиллы, UltimateAISkill нужен Python — бесплатная программа, на которой написан наш "
      "проверщик. Без неё я не смогу проверить ни один скилл и ничего не установлю, кроме официальных плагинов. "
      "Python ставится один раз, одной командой, из официального источника: {source}. Поставить?»")
MAC_PKG = ("`curl -fsSL --proto '=https' -o \"$HOME/Downloads/python-<v>-macos11.pkg\" "
           "'https://www.python.org/ftp/python/<v>/python-<v>-macos11.pkg' && pkgutil --check-signature "
           "\"$HOME/Downloads/python-<v>-macos11.pkg\" | grep -q 'Developer ID Installer: Python Software Foundation' "
           "&& echo SIGNED_BY_PSF`")
EN = ('"To check skills, UltimateAISkill needs Python, a free program our checker is written in. Without it I '
      'cannot check any skill or install anything except official plugins. Python is installed once, with one '
      'command, from an official source: {source}. Shall I install it?"')


def flat(path) -> str:
    return " ".join(path.read_text("utf-8").split())


class PythonSetupTest(unittest.TestCase):
    def setUp(self):
        self.text = flat(GUIDE)

    def test_linked_from_skill_md_step_2(self):
        self.assertIn("(references/python-setup.md)", SKILL_MD.read_text("utf-8"))

    def test_fixed_commands(self):
        for cmd in (WINGET, "brew install python", "sudo apt install python3", "sudo dnf install python3",
                    "python.org/downloads"):
            self.assertIn(cmd, self.text)

    def test_fixed_explanation_ru_en(self):
        self.assertIn(RU, self.text)
        self.assertIn(EN, self.text)

    def test_only_after_a_yes(self):
        self.assertIn("Run nothing until the user clearly says yes", self.text)

    def test_no_download_and_run_commands(self):
        low = self.text.lower().replace(MAC_PKG.lower(), "")  # the one download, checked by its signature
        for word in ("curl", "wget", "iwr", "invoke-webrequest", "| sh", "| bash", "iex"):
            self.assertIsNone(re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(word), low), word)

    def test_a_mac_without_homebrew_gets_python_orgs_signed_installer_in_one_command(self):
        # owner decision 2026-12-08: on a Mac without Homebrew, after one yes, the python.org installer is
        # downloaded, opened only when Apple's signature check names the PSF, and the user clicks through it
        self.assertEqual(self.text.count(MAC_PKG), 1)
        for words in ("exactly `3.14.` followed by digits", "python.org/downloads/macos/", "When it prints "
                      "`SIGNED_BY_PSF`", "they type their password there, never in the chat",
                      "You never open or run it yourself", "must not be opened"):
            self.assertIn(words, self.text)

    def test_one_question_only(self):
        for words in ("That one yes covers the whole install: ask nothing more about it",
                      "Ask more than the one question of step 2."):
            self.assertIn(words, self.text)

    def test_a_python_the_finder_finds_is_never_installed_again(self):
        when = self.text.split("## 2.", 1)[0]
        for words in ("the one that comes with Codex", "Whatever it prints as `FOUND` is used: offer no install"):
            self.assertIn(words, when)

    def test_store_stub_is_named(self):
        for words in ("9009", "Microsoft Store", "Never run `python` with no arguments"):
            self.assertIn(words, self.text)

    def test_after_install_paths_and_restart(self):
        # final review I3: any per-user build (x64, arm64, 32-bit), and a restart that really refreshes PATH
        for words in (r"Programs\Python\Python3*\python.exe", "LOCALAPPDATA", "`py -3`",
                      "close this terminal and open a new one", "quit VS Code completely (reloading the window is "
                      "not enough)", "quit the desktop app and open it again"):
            self.assertIn(words, self.text)

    def test_an_installed_python_the_app_does_not_see_is_found_before_any_offer(self):
        # final review I3: after a restart that kept the old PATH, Python is found, not installed a second time
        when = self.text.split("## 2.", 1)[0]
        self.assertIn(r"Programs\Python\Python3*\python.exe", when)
        self.assertIn("offer no install", when)

    def test_already_installed_is_not_a_failure(self):
        self.assertIn("answers that Python is already installed, that is not a failure: go to step 4", self.text)

    def test_sudo_is_never_run_by_the_agent(self):
        self.assertIn("a command with `sudo` is always run by the user", self.text)
        self.assertIn("give the user the command to run themselves", self.text)

    def test_install_commands_are_not_pre_approved(self):
        head = SKILL_MD.read_text("utf-8").split("\n---\n", 1)[0]
        for word in ("winget", "brew", "apt", "dnf", "pacman", "zypper"):
            self.assertIsNone(re.search(r"\b%s\b" % word, head), word)


if __name__ == "__main__":
    unittest.main()
