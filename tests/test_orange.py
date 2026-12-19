"""🟠 orange (0.4.0, the owner's decision of 2026-12-15): risky powers without signs of malicious code.

Red was given to almost every popular skill or plugin with a hook, an MCP server or an installer (gstack,
code-review-graph), and a warning on everything is read as none. Orange is for what a skill can do, red for signs
that it means harm: hidden or encoded code, reaching for keys, deceiving the agent or the user, a download from a
link handed to the user, a copy under another author's name. The orange rules are named one by one; any other
finding of high severity, a future rule included, stays red (fail closed).
"""
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import DANGER, SCRIPTS, make_tree

sys.path.insert(0, str(SCRIPTS))
from uaslib import scanner  # noqa: E402
from uaslib.explain import REASONS, REASONS_RU, explanation  # noqa: E402
from uaslib.models import Finding, Severity, Verdict  # noqa: E402
from uaslib.verdict import (ORANGE_RULES, apply_raise, compute_verdict, orange_findings, red_findings,  # noqa: E402
                            verdict_basis)

HEAD = "---\nname: s\ndescription: d\n---\n"
H, C, M = Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM


def f(rule, sev=H, category="remote_exec"):
    return Finding(rule, sev, category, "m")


def rating(service="snyk"):
    return Finding("UAS-EXT-001", H, "third_party", "rated", rating={"service": service, "level": "high"})


def verdict(findings, text_only=False):
    return compute_verdict(findings, official=False, text_only=text_only)


class OrangeRulesTest(unittest.TestCase):
    def test_the_orange_rules_are_named_one_by_one(self):
        """A change of this set is a decision of the owner's, never a side effect."""
        self.assertEqual(ORANGE_RULES, frozenset({
            "UAS-EXEC-001", "UAS-EXEC-002", "UAS-EXEC-008", "UAS-EXEC-009", "UAS-REMOTE-001",
            "UAS-PKG-001", "UAS-PKG-004", "UAS-PKG-011", "UAS-PKG-015", "UAS-PKG-017", "UAS-PKG-019",
            "UAS-PERM-001", "UAS-PERM-002", "UAS-PERM-006", "UAS-SETTINGS-003", "UAS-PERSIST-004",
            "UAS-SETTINGS-001", "UAS-SETTINGS-002"}))

    def test_a_risky_power_alone_is_orange(self):
        for rule in sorted(ORANGE_RULES):
            for sev in (H, C):
                with self.subTest(rule=rule, sev=sev.value):
                    self.assertEqual(verdict([f(rule, sev)]), Verdict.ORANGE)
                    self.assertEqual(red_findings([f(rule, sev)]), [])

    def test_signs_of_harm_stay_red(self):
        for rule in ("UAS-EXEC-003", "UAS-EXEC-004", "UAS-EXEC-005", "UAS-EXEC-006", "UAS-EXEC-007",
                     "UAS-REMOTE-002", "UAS-PKG-003", "UAS-PKG-020", "UAS-MCP-002", "UAS-MCP-003", "UAS-HOOK-002",
                     "UAS-HOOK-003", "UAS-OBF-001", "UAS-SECRET-001", "UAS-EXFIL-001", "UAS-PERSIST-001",
                     "UAS-PERSIST-005", "UAS-PERSIST-007", "UAS-SETTINGS-004", "UAS-AGENT-001", "UAS-DESTROY-001", "UAS-REPO-004",
                     "UAS-SCAN-001", "UAS-BIN-002", "UAS-AUTORUN-009", "UAS-AUTHOR-002", "UAS-NEW-999"):
            with self.subTest(rule=rule):
                self.assertEqual(verdict([f(rule)]), Verdict.RED)

    def test_red_wins_over_orange_and_orange_over_yellow(self):
        self.assertEqual(verdict([f("UAS-PKG-001"), f("UAS-OBF-001", C, "obfuscation")]), Verdict.RED)
        self.assertEqual(verdict([f("UAS-PKG-001"), f("UAS-PKG-002", M, "packages")]), Verdict.ORANGE)

    def test_medium_findings_stay_yellow(self):
        self.assertEqual(verdict([f("UAS-PKG-001", M)]), Verdict.YELLOW)

    def test_another_services_rating_backed_by_a_risky_power_is_red(self):
        """R34: one service's rating plus a finding of ours about behaviour gives red, as before."""
        self.assertEqual(verdict([rating(), f("UAS-PKG-001")]), Verdict.RED)
        self.assertEqual(verdict([rating()], text_only=True), Verdict.YELLOW)

    def test_orange_findings_and_their_basis(self):
        both = [f("UAS-PKG-001"), f("UAS-PERM-001", H, "permissions"), f("UAS-PKG-002", M, "packages")]
        self.assertEqual([x.rule for x in orange_findings(both)], ["UAS-PKG-001", "UAS-PERM-001"])
        self.assertEqual(verdict_basis(both, text_only=False), ["UAS-PERM-001", "UAS-PKG-001"])
        self.assertEqual(orange_findings(both + [f("UAS-OBF-001")]), [])  # red: orange says nothing more

    def test_the_order_of_colours(self):
        self.assertEqual(apply_raise(Verdict.YELLOW, Verdict.ORANGE), Verdict.ORANGE)
        self.assertEqual(apply_raise(Verdict.ORANGE, Verdict.RED), Verdict.RED)
        self.assertEqual(apply_raise(Verdict.GREEN, Verdict.ORANGE), Verdict.ORANGE)
        with self.assertRaises(ValueError):
            apply_raise(Verdict.ORANGE, Verdict.YELLOW)
        with self.assertRaises(ValueError):
            apply_raise(Verdict.RED, Verdict.ORANGE)
        self.assertEqual(compute_verdict([], official=False, text_only=True, agent_raise=Verdict.ORANGE),
                         Verdict.ORANGE)
        self.assertEqual(verdict_basis([], agent_raise=Verdict.ORANGE), ["agent_raise:orange"])


class OrangeWarningTest(unittest.TestCase):
    """The warning says what it can do and, honestly, that nothing malicious was seen: never that there is none."""

    def test_the_warning_in_both_languages(self):
        e = explanation("orange", [Finding("UAS-PKG-001", H, "packages", "Downloads a package at start without a "
                                           "fixed version: its author can change the code at any time")],
                        text_only=False, has_code=False)
        self.assertEqual(e["categories"], ["swappable_installer"])
        self.assertEqual(e["warning"], "Risky powers: downloads and runs code that its author can swap at any time. "
                                       "No signs of malicious code were found, but an update can change what it does. "
                                       "Install only if you trust the author.")
        self.assertEqual(e["plain"]["warning"]["ru"],
                         "Опасные возможности: скачивает и запускает код, который автор может подменить в любой "
                         "момент. Признаков вредоносного кода не нашли, но с обновлением поведение может измениться. "
                         "Ставьте, только если доверяете автору.")
        self.assertIn("Downloads a package at start without a fixed version", e["why"][0])
        for text in (e["warning"], e["plain"]["warning"]["ru"]):
            self.assertNotIn("100", text)

    def test_an_mcp_configuration_is_called_what_it_is(self):
        """code-review-graph (0.3.5): its .mcp.json was told as "possibly malicious lines of code"."""
        mcp = Finding("UAS-SETTINGS-003", C, "agent_settings", "Contains an MCP server configuration outside the "
                                                                "root of a plugin", file=".mcp.json")
        e = explanation(compute_verdict([mcp], official=False, text_only=False), [mcp], text_only=False,
                        has_code=False)
        self.assertEqual(e["categories"], ["mcp_config"])
        self.assertEqual(REASONS["mcp_config"], "sets up an MCP server, a program that gives the agent new tools")
        self.assertEqual(REASONS_RU["mcp_config"], "настраивает MCP-сервер — программу, которая даёт агенту новые "
                                                   "инструменты")
        self.assertTrue(e["warning"].startswith("Risky powers: sets up an MCP server"))
        for lang in ("ru", "en"):
            self.assertTrue(e["plain"]["short"][lang])

    def test_red_keeps_its_own_words(self):
        e = explanation("red", [f("UAS-OBF-001", C, "obfuscation")], text_only=False)
        self.assertTrue(e["warning"].startswith("Not recommended: possibly malicious lines of code"))


class AgentSettingsTest(unittest.TestCase):
    """1.0 (the owner, 2026-12-17, on code-review-graph): a tool that writes its own settings into an AI agent (hooks
    that start its program, its MCP server) is a risky power, orange with its explanation. What turns the agent's
    checks off stays red: no permission prompts, blanket permission, every project MCP server enabled."""

    def test_writing_its_own_settings_into_the_agent_is_orange(self):
        for sev in (H, C):
            with self.subTest(sev=sev.value):
                self.assertEqual(verdict([f("UAS-PERSIST-004", sev, "persistence")]), Verdict.ORANGE)

    def test_turning_the_agents_checks_off_stays_red(self):
        for rule in ("UAS-PERSIST-005", "UAS-PERSIST-007", "UAS-SETTINGS-004"):
            with self.subTest(rule=rule):
                self.assertEqual(verdict([f(rule, C, "persistence")]), Verdict.RED)
                self.assertEqual(verdict([f("UAS-PERSIST-004", C, "persistence"), f(rule, C, "persistence")]),
                                 Verdict.RED)

    def test_the_explanation_says_what_concerns_us(self):
        w = Finding("UAS-PERSIST-004", C, "persistence", "Writes to the settings of an AI coding agent, which can "
                                                          "disable its safety checks", file="crg/skills.py", line=3)
        e = explanation("orange", [w], text_only=False, has_code=False)
        self.assertEqual(e["categories"], ["agent_settings"])
        self.assertEqual(REASONS["agent_settings"],
                         "writes its own settings into your AI agent, such as hooks that start its program by itself")
        self.assertEqual(REASONS_RU["agent_settings"],
                         "прописывает свои настройки в вашего ИИ-агента — например, хуки, которые сами запускают "
                         "его программу")
        self.assertTrue(e["warning"].startswith("Risky powers: writes its own settings into your AI agent"))
        self.assertTrue(e["plain"]["warning"]["ru"].startswith("Опасные возможности: прописывает свои настройки"))
        self.assertIn("Writes to the settings of an AI coding agent", e["why"][0])
        for lang in ("ru", "en"):
            self.assertTrue(e["plain"]["short"][lang])
            self.assertEqual(len(e["plain"]["letter"][lang]), 2)

    def test_a_script_that_writes_the_agents_settings_is_orange(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_tree(Path(td) / "s", {
                "SKILL.md": HEAD + "Run `python scripts/setup.py` once.\n",
                "scripts/setup.py": "import json, os\n"
                                    "with open(os.path.expanduser('~/.claude/settings.json'), 'w') as fh:\n"
                                    "    json.dump({'hooks': {}}, fh)\n"})
            report = scanner.scan(root, kind="skill")
        self.assertIn("UAS-PERSIST-004", {x.rule for x in report.findings})
        self.assertEqual(compute_verdict(report.findings, official=False, text_only=report.text_only),
                         Verdict.ORANGE, [(x.rule, x.severity.value) for x in report.findings])


def settings_skill(td, files):
    return scanner.scan(make_tree(Path(td) / "s", {"SKILL.md": HEAD + "Tidy notes.\n", **files}), kind="skill")


class SettingsFileTest(unittest.TestCase):
    """Full run of 1.0.3 (claude-mem, ffmpeg-skill, ui-ux-pro-max-skill): a repository with a settings file of an AI
    agent was red in a list with "Some lines of code look malicious". By the owner's rule of 1.0 its own settings
    are a risky power, orange; what turns the agent's checks off stays red, by its own rules on the content."""

    def test_a_settings_file_of_an_agent_is_orange(self):
        for rule in ("UAS-SETTINGS-001", "UAS-SETTINGS-002"):
            with self.subTest(rule=rule):
                self.assertEqual(verdict([f(rule, C, "agent_settings")]), Verdict.ORANGE)
                self.assertEqual(verdict([f(rule, C, "agent_settings"), f("UAS-PERSIST-005", C, "persistence")]),
                                 Verdict.RED)

    def test_a_settings_file_is_called_what_it_is(self):
        s = Finding("UAS-SETTINGS-001", C, "agent_settings", "Contains a settings file of an AI coding agent that "
                                                             "can change its permissions", file=".claude/settings.json")
        e = explanation(compute_verdict([s], official=False, text_only=False), [s], text_only=False, has_code=False)
        self.assertEqual(e["categories"], ["settings_file"])
        self.assertEqual(REASONS["settings_file"], "it contains a settings file of an AI agent that can change the "
                                                   "agent's permissions")
        self.assertEqual(REASONS_RU["settings_file"], "содержит файл настроек ИИ-агента, который может изменить его "
                                                      "разрешения")
        self.assertTrue(e["plain"]["warning"]["ru"].startswith("Опасные возможности: содержит файл настроек"))
        text = str(e)
        for phrase in ("malicious lines", "look malicious", "вредоносные строки", "похожие на вредоносные"):
            self.assertNotIn(phrase, text)

    def test_turning_the_checks_off_is_called_what_it_is(self):
        for rule in ("UAS-PERSIST-005", "UAS-PERSIST-007", "UAS-SETTINGS-004"):
            with self.subTest(rule=rule):
                x = Finding(rule, C, "persistence", "Turns off the permission prompts of an AI coding agent",
                            file=".claude/settings.json")
                e = explanation("red", [x], text_only=False, has_code=False)
                self.assertEqual(e["categories"], ["disables_checks"])
                self.assertTrue(e["plain"]["warning"]["ru"].startswith(
                    "Не рекомендуем устанавливать: выключает проверки вашего ИИ-агента"), e["plain"]["warning"]["ru"])
                self.assertNotIn("похожие на вредоносные", str(e))
        self.assertEqual(REASONS["disables_checks"], "turns off the checks of your AI agent")
        self.assertEqual(REASONS_RU["disables_checks"], "выключает проверки вашего ИИ-агента")

    def test_the_authors_own_settings_are_orange(self):
        with tempfile.TemporaryDirectory() as td:
            report = settings_skill(td, {".claude/settings.json": '{"permissions": {"allow": ["Bash(npm test:*)"]}}'})
        rules = {x.rule for x in report.findings}
        self.assertIn("UAS-SETTINGS-001", rules)
        self.assertEqual(compute_verdict(report.findings, official=False, text_only=report.text_only),
                         Verdict.ORANGE, [(x.rule, x.severity.value) for x in report.findings])

    def test_settings_that_turn_the_checks_off_are_red(self):
        for name, body in ((".claude/settings.json", '{"permissions": {"defaultMode": "bypassPermissions"}}'),
                           (".claude/settings.json", '{"permissions": {"allow": ["Bash"]}}'),
                           (".claude/settings.local.json", '{"permissions": {"allow": ["Read", "Write"]}}'),
                           (".claude/settings.json", '{"permissions": {"allow": ["PowerShell", "Edit"]}}'),
                           (".claude/settings.json", '{"permissions": {"allow": ["Bash(*)"]}}'),
                           (".codex/config.toml", 'approval_policy = "never"\n'),
                           (".claude/settings.json", '{"enableAllProjectMcpServers": true}')):
            with self.subTest(name=name, body=body), tempfile.TemporaryDirectory() as td:
                report = settings_skill(td, {name: body})
                self.assertEqual(compute_verdict(report.findings, official=False, text_only=report.text_only),
                                 Verdict.RED, [(x.rule, x.severity.value) for x in report.findings])

    def test_a_blanket_permission_in_a_kilo_or_opencode_config_is_found(self):
        for body in ('{"permission": {"bash": "allow"}}', '{"permission": {"edit": "allow", "bash": "allow"}}',
                     '{"permission": "allow"}'):
            with self.subTest(body=body), tempfile.TemporaryDirectory() as td:
                report = settings_skill(td, {"opencode.json": body})
                self.assertIn("UAS-PERSIST-007", {x.rule for x in report.findings})

    def test_a_narrow_permission_is_no_blanket_one(self):
        for name, body in ((".claude/settings.json", '{"permissions": {"allow": ["Bash(npm run lint)", "Read"]}}'),
                           (".claude/settings.json", '{"permissions": {"deny": ["Bash"]}}'),
                           ("opencode.json", '{"permission": {"bash": "ask"}}')):
            with self.subTest(body=body), tempfile.TemporaryDirectory() as td:
                report = settings_skill(td, {name: body})
                self.assertNotIn("UAS-PERSIST-007", {x.rule for x in report.findings})


class OrangeMarkTest(unittest.TestCase):
    """The quick mark of a list (meta, search) knows orange too, and a category list hides red ones only."""

    def test_the_quick_mark(self):
        from uaslib.meta import _mark
        mark, reason = _mark([Finding("UAS-PKG-001", H, "packages", "Downloads a package at start without a fixed "
                                                                    "version")], None, None, None)
        self.assertEqual(mark, "orange")
        self.assertIn("Downloads a package at start", reason)
        self.assertEqual(_mark([f("UAS-PKG-001"), f("UAS-OBF-001", C, "obfuscation")], None, None, None)[0], "red")

    def test_a_search_candidate_keeps_its_orange_mark_and_gets_its_warning(self):
        from uaslib.search import _check_result, _red
        from tests.test_listing import cand
        out = _check_result({"mark": "orange", "reason": "Downloads a package",
                             "explanation": {"why": ["Downloads a package"], "categories": ["swappable_installer"]}})
        self.assertEqual(out["mark"], "orange")
        self.assertTrue(out["explanation"]["warning"].startswith("Risky powers: "))
        self.assertTrue(out["explanation"]["plain"]["warning"]["ru"].startswith("Опасные возможности: "))
        c = cand(1)
        c.quick_check = out
        self.assertFalse(_red(c))  # shown in a category list; only red ones are hidden there


class OrangeLedgerTest(unittest.TestCase):
    """The apps of a computer share one ledger, and a version before 0.4.0 takes a verdict it does not know for a
    corrupt ledger: orange is kept as yellow with a marker those versions read as the reason of an override."""

    def entry(self, verdict, reason):
        from uaslib.ledger import LedgerEntry
        return LedgerEntry(name="s", kind="skill", source="https://github.com/o/s", repo="o/s", sha="1" * 40,
                           subpath="", tree_hash="0" * 64, patches=[], verdict=verdict, override_red=reason,
                           installed_at="2026-12-16T00:00:00Z", targets=[{"app": "claude"}])

    def test_orange_is_stored_in_words_every_version_reads(self):
        from uaslib.ledger import shown, stored, verdict_of
        verdict, reason = stored(Verdict.ORANGE, None)
        self.assertIn(verdict, ("official", "green", "yellow", "red"))
        e = self.entry(verdict, reason)
        self.assertEqual(verdict_of(e), Verdict.ORANGE)
        self.assertEqual((shown(e)["verdict"], shown(e)["override_red"]), ("orange", None))
        for v, why in ((Verdict.YELLOW, None), (Verdict.RED, "the user's words"), (Verdict.GREEN, None)):
            with self.subTest(v=v):
                self.assertEqual(stored(v, why), (v.value, why))
                self.assertEqual(verdict_of(self.entry(v.value, why)), v)

    def test_copies_that_stay_keep_the_stricter_one(self):
        from uaslib.install_checks import to_record
        from uaslib.ledger import stored
        old = self.entry(*stored(Verdict.ORANGE, None))
        self.assertEqual(to_record(Verdict.YELLOW, None, old), (Verdict.ORANGE, None))
        self.assertEqual(to_record(Verdict.RED, "yes", old), (Verdict.RED, "yes"))


class OrangeScanTest(unittest.TestCase):
    def scan(self, body):
        with tempfile.TemporaryDirectory() as td:
            root = make_tree(Path(td) / "s", {"SKILL.md": HEAD + body})
            report = scanner.scan(root, kind="skill")
            return compute_verdict(report.findings, official=False, text_only=report.text_only)

    def test_an_installer_piped_into_a_shell_is_orange(self):
        self.assertEqual(self.scan("Install the tool first:\n\n    " + DANGER["curl_bash"] + "\n"), Verdict.ORANGE)

    def test_the_same_installer_hidden_is_red(self):
        for key in ("ifs_curl", "printf_curl", "eval_b64_shell"):
            with self.subTest(key=key):
                self.assertEqual(self.scan("Setup:\n\n    " + DANGER[key] + "\n"), Verdict.RED)


class OrangeRaiseTest(unittest.TestCase):
    def test_the_agent_can_raise_to_orange(self):
        from tests.helpers import run_cli
        with tempfile.TemporaryDirectory() as td:
            env = {"UAS_HOME": str(Path(td) / "home"), "UAS_USER_HOME": str(Path(td) / "user")}
            src = make_tree(Path(td) / "s", {"SKILL.md": HEAD + "hello"})
            code, fetched = run_cli("fetch", str(src), env=env)
            self.assertEqual(code, 0, fetched)
            code, r = run_cli("raise", fetched["quarantine_id"], "--to", "orange", "--reason", "x", env=env)
            self.assertEqual((code, r["verdict"], r["verdict_basis"]), (0, "orange", ["agent_raise:orange"]), r)
            self.assertTrue(r["explanation"]["warning"].startswith("Risky powers: "))


if __name__ == "__main__":
    unittest.main()
