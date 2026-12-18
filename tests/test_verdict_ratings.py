"""R34: one service's security rating gives yellow, not red. Two services, our own finding or an explicit
malware label give red. One implementation for the scan, the quick check, the search and the install gate."""
import json
import sys
import unittest
from datetime import datetime, timezone

from tests.helpers import SCRIPTS, FakeHttp, github_routes
from tests.test_providers_extra import enabled

sys.path.insert(0, str(SCRIPTS))
from uaslib.github import GitHub  # noqa: E402
from uaslib.meta import quick_check  # noqa: E402
from uaslib.models import Candidate, Finding, Severity, Verdict, to_jsonable  # noqa: E402
from uaslib.official import load_official  # noqa: E402
from uaslib.search import finish  # noqa: E402
from uaslib.search.providers_extra import audit_url, claudepluginhub_url, skillsllm_url, third_party_findings  # noqa: E402
from uaslib.search.providers_main import skillselion_url  # noqa: E402
from uaslib.targets import parse_target  # noqa: E402
from uaslib.verdict import compute_verdict, corroborating_findings  # noqa: E402

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)



def rating(service, level="high", malicious=False):
    rule = "UAS-EXT-002" if level == "critical" else "UAS-EXT-001"
    return Finding(rule, Severity.CRITICAL if level == "critical" else Severity.HIGH, "third_party",
                   "%s rates this skill as %s risk" % (service, level),
                   rating={"service": service, "level": level, "malicious": malicious})


def own(sev, category="exec"):
    return Finding("UAS-X-001", Severity(sev), category, "own finding")


def verdict(findings, text_only=True, official=False, agent_raise=None):
    return compute_verdict(findings, official=official, text_only=text_only, agent_raise=agent_raise)


class ComputeVerdictTest(unittest.TestCase):
    def test_single_service_high_is_yellow(self):
        self.assertEqual(verdict([rating("skills_sh_audit/snyk")]), Verdict.YELLOW)

    def test_single_service_critical_is_yellow(self):
        self.assertEqual(verdict([rating("skills_sh_audit/snyk", "critical")]), Verdict.YELLOW)

    def test_two_services_are_red(self):
        self.assertEqual(verdict([rating("skills_sh_audit/snyk"), rating("skills_sh_audit/socket", "critical")]),
                         Verdict.RED)
        self.assertEqual(verdict([rating("skillselion"), rating("skillsllm")]), Verdict.RED)

    def test_the_same_service_on_two_skills_counts_once(self):
        a, b = rating("skills_sh_audit/snyk"), rating("skills_sh_audit/snyk", "critical")
        a.evidence, b.evidence = "one", "two"
        self.assertEqual(verdict([a, b]), Verdict.YELLOW)

    def test_one_service_and_our_medium_is_red(self):
        self.assertEqual(verdict([rating("skillselion"), own("medium")]), Verdict.RED)

    def test_one_service_and_our_high_is_red(self):
        self.assertEqual(verdict([rating("skillselion"), own("high")]), Verdict.RED)

    def test_one_service_and_our_low_stays_yellow(self):
        self.assertEqual(verdict([rating("skillselion"), own("low")]), Verdict.YELLOW)

    def test_our_own_high_is_red_without_any_rating(self):
        self.assertEqual(verdict([own("high")]), Verdict.RED)

    def test_a_third_party_category_finding_is_not_ours(self):
        mismatch = Finding("UAS-EXT-003", Severity.HIGH, "third_party", "mismatch")
        self.assertEqual(verdict([rating("skillselion"), own("low", "third_party")]), Verdict.YELLOW)
        self.assertEqual(verdict([mismatch]), Verdict.RED)  # an identity fact, unchanged

    def test_an_explicit_malware_label_is_red(self):
        self.assertEqual(verdict([rating("skillsllm", "critical", malicious=True)]), Verdict.RED)

    def test_executable_code_without_findings_is_not_our_finding(self):
        self.assertEqual(verdict([rating("skillselion")], text_only=False), Verdict.YELLOW)

    def test_official_is_unaffected(self):
        self.assertEqual(verdict([], official=True), Verdict.OFFICIAL)
        self.assertEqual(verdict([rating("a"), rating("b")], official=True), Verdict.OFFICIAL)

    def test_an_agent_raise_still_applies(self):
        self.assertEqual(verdict([rating("skillselion")], agent_raise=Verdict.RED), Verdict.RED)
        self.assertEqual(verdict([rating("skillselion")], agent_raise=Verdict.GREEN), Verdict.YELLOW)

    def test_a_rating_without_a_service_fails_closed(self):
        legacy = Finding("UAS-EXT-001", Severity.HIGH, "third_party", "x rates this skill as high risk")
        self.assertEqual(verdict([legacy]), Verdict.YELLOW)
        self.assertEqual(verdict([legacy, Finding("UAS-EXT-002", Severity.CRITICAL, "third_party", "y")]), Verdict.RED)


def audit(levels, skills=("xl",)):
    return {s: dict({"ath": {"risk": "safe"}}, **{a: {"risk": lv} for a, lv in levels.items()}) for s in skills}


class FindingsCarryTheServiceTest(unittest.TestCase):
    def find(self, routes, names=("xl",), specs=None):
        return third_party_findings("acme/xl", list(names), FakeHttp(routes), specs=specs)

    def test_audit_finding_has_structured_service_and_level(self):
        found = self.find({audit_url("acme/xl", ["xl"]): audit({"snyk": "critical"})})
        self.assertEqual(found[0].rating, {"service": "skills_sh_audit/snyk", "level": "critical", "malicious": False})
        out = json.loads(json.dumps(to_jsonable(found[0])))
        self.assertEqual(out["rating"]["service"], "skills_sh_audit/snyk")
        self.assertEqual(out["rating"]["level"], "critical")

    def test_snyk_on_two_skills_is_one_service(self):
        found = self.find({audit_url("acme/xl", ["xl", "xm"]): audit({"snyk": "high"}, ("xl", "xm"))}, ("xl", "xm"))
        self.assertEqual(len(found), 2)
        self.assertEqual(verdict(found), Verdict.YELLOW)

    def test_each_auditor_is_its_own_service(self):
        found = self.find({audit_url("acme/xl", ["xl"]): audit({"snyk": "high", "socket": "high"})})
        self.assertEqual(verdict(found), Verdict.RED)

    def test_skillselion_and_skillsllm_are_services(self):
        routes = {skillselion_url("xl", 50): {"listings": [{"repo": "acme/xl", "name": "xl", "riskLevel": "high"}]},
                  skillsllm_url("xl", 50): {"skills": [{"name": "xl", "repoUrl": "https://github.com/acme/xl",
                                                        "securityStatus": "FAILED"}]}}
        found = self.find(routes, specs=enabled("skillselion", "skillsllm"))
        self.assertEqual(sorted(f.rating["service"] for f in found), ["skillselion", "skillsllm"])
        self.assertEqual(verdict(found), Verdict.RED)
        self.assertEqual(verdict(found[:1]), Verdict.YELLOW)

    def test_the_word_malicious_is_an_explicit_label(self):
        found = self.find({audit_url("acme/xl", ["xl"]): audit({"snyk": "malicious"})})
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].rating["malicious"])
        self.assertEqual(found[0].severity, Severity.CRITICAL)
        self.assertEqual(verdict(found), Verdict.RED)

    def test_the_mismatch_finding_has_no_rating(self):
        routes = {claudepluginhub_url("xl"): {"items": [{"repositoryUrl": "https://github.com/acme/xl", "name": "xl",
                                                         "repositoryMismatch": True}]}}
        found = self.find(routes)
        self.assertEqual([f.rule for f in found], ["UAS-EXT-003"])
        self.assertIsNone(found[0].rating)
        self.assertEqual(verdict(found), Verdict.RED)


class QuickCheckTest(unittest.TestCase):
    SKILL = {"SKILL.md": "---\nname: xl\ndescription: Does a thing.\n---\n\n# T\n\nPlain.\n", "README.md": "# xl\n"}

    def check(self, levels):
        routes = github_routes("acme", "xl", self.SKILL)
        routes[audit_url("acme/xl", ["xl"])] = audit(levels)
        http = FakeHttp(routes)
        return quick_check(parse_target("https://github.com/acme/xl"), GitHub(http), official_list=load_official(),
                           popular=None, official_marketplace_index={}, now=NOW, third_party_http=http)

    def test_a_single_service_does_not_make_the_quick_check_red(self):
        res = self.check({"snyk": "critical"})
        self.assertEqual(res["mark"], "yellow")
        self.assertIn("snyk", res["reason"].lower())

    def test_two_services_make_it_red(self):
        self.assertEqual(self.check({"snyk": "high", "socket": "high"})["mark"], "red")

    def test_search_no_longer_hides_a_single_service_candidate(self):
        res = self.check({"snyk": "critical"})
        c = Candidate(name="xl", kind="skill", repo="acme/xl", sources=["p"])
        out = finish([c], now=NOW, limit=5, quick_check=1, quick_check_fn=lambda cand: res, hide_red=True)
        self.assertEqual((len(out.candidates), out.hidden_red), (1, 0))

    def test_search_still_hides_two_services(self):
        res = self.check({"snyk": "critical", "socket": "high"})
        c = Candidate(name="xl", kind="skill", repo="acme/xl", sources=["p"])
        out = finish([c], now=NOW, limit=5, quick_check=1, quick_check_fn=lambda cand: res, hide_red=True)
        self.assertEqual((len(out.candidates), out.hidden_red), (0, 1))


class AuditorIdentityTest(unittest.TestCase):  # I2
    def find(self, body):
        return third_party_findings("acme/xl", ["xl"], FakeHttp({audit_url("acme/xl", ["xl"]): body}))

    def test_unusual_auditor_keys_stay_distinct(self):
        found = self.find({"xl": {"Snyk": {"risk": "high"}, "Socket": {"risk": "high"}}})
        self.assertEqual(len({f.rating["service"] for f in found}), 2)
        self.assertEqual(verdict(found), Verdict.RED)
        found = self.find({"xl": {"a" * 30: {"risk": "critical"}, "b" * 30: {"risk": "critical"}}})
        self.assertEqual(len(found), 2)
        self.assertEqual(verdict(found), Verdict.RED)

    def test_case_does_not_split_a_service(self):
        found = self.find({"xl": {"Snyk": {"risk": "high"}, "snyk": {"risk": "critical"}}})
        self.assertEqual(verdict(found), Verdict.YELLOW)


class AuditorKeyTest(unittest.TestCase):  # m1, m1b
    def find(self, body):
        return third_party_findings("acme/xl", ["xl"], FakeHttp({audit_url("acme/xl", ["xl"]): body}))

    def test_the_hash_is_of_the_lower_case_key(self):
        a = self.find({"xl": {"Bad Key!": {"risk": "high"}}})
        b = self.find({"xl": {"bad key!": {"risk": "high"}}})
        self.assertEqual(a[0].rating["service"], b[0].rating["service"])

    def test_a_nested_answer_keeps_the_auditor(self):
        found = self.find({"xl": {"snyk": {"details": {"risk": "high"}}, "socket": {"details": {"risk": "high"}}}})
        self.assertEqual(sorted(f.rating["service"] for f in found), ["skills_sh_audit/snyk", "skills_sh_audit/socket"])
        self.assertEqual(verdict(found), Verdict.RED)


class R34bTest(unittest.TestCase):
    def test_net_001_does_not_corroborate(self):
        self.assertEqual(verdict([rating("skillselion"), own("medium", "network")]), Verdict.RED)  # other rule: counts
        net = Finding("UAS-NET-001", Severity.MEDIUM, "network", "unknown host")
        self.assertEqual(verdict([rating("skillselion"), net]), Verdict.YELLOW)
        self.assertEqual(verdict([rating("skillselion"), net], text_only=False), Verdict.YELLOW)

    def test_perm_and_any_other_medium_rule_corroborate(self):
        perm = Finding("UAS-PERM-003", Severity.MEDIUM, "permissions", "x")
        other = Finding("UAS-FUTURE-001", Severity.MEDIUM, "whatever", "x")
        self.assertEqual(verdict([rating("a"), perm]), Verdict.RED)
        self.assertEqual(verdict([rating("a"), other]), Verdict.RED)
        self.assertEqual(verdict([rating("a"), rating("b")]), Verdict.RED)

    def test_net_001_with_another_corroborating_finding(self):
        net = Finding("UAS-NET-001", Severity.MEDIUM, "network", "unknown host")
        self.assertEqual(verdict([rating("a"), net, own("medium")]), Verdict.RED)
        self.assertEqual([f.rule for f in corroborating_findings([rating("a"), net, own("medium")])], ["UAS-X-001"])


class ReasonTest(unittest.TestCase):  # m4
    def test_quick_check_names_the_corroborating_finding(self):
        files = {"SKILL.md": "---\nname: xl\ndescription: d\nallowed-tools: Bash(belt *)\n---\n\n# T\n\nPlain.\n"}
        routes = github_routes("acme", "xl", files)
        routes[audit_url("acme/xl", ["xl"])] = audit({"snyk": "critical"})
        http = FakeHttp(routes)
        res = quick_check(parse_target("https://github.com/acme/xl"), GitHub(http), official_list=load_official(),
                          popular=None, official_marketplace_index={}, now=NOW, third_party_http=http)
        self.assertEqual(res["mark"], "red")
        self.assertIn("snyk", res["reason"].lower())
        self.assertIn("without asking", res["reason"])


def of_skill(service, folder, skill, level="critical"):
    f = rating(service, level)
    f.evidence = skill
    f.rating["folder"] = folder
    return f


def own_in(sev, file):
    return Finding("UAS-X-001", Severity(sev), "exec", "own finding", file=file)


class OneSkillOfASetTest(unittest.TestCase):
    """1.0.2 (a run of 1.0.1): Socket rated one skill of a set of 20, a finding in ANOTHER skill of the set was taken
    as its backing, and the whole set was red.  A rating of one skill is backed only by what is found in that skill's
    folder, or by a finding about the whole candidate."""
    R = staticmethod(lambda: of_skill("skills_sh_audit/socket", "skills/deploy", "deploy"))

    def test_a_finding_in_another_skill_does_not_back_it(self):
        self.assertEqual(verdict([self.R(), own_in("medium", "skills/playwright/notes.md")]), Verdict.YELLOW)
        self.assertEqual(verdict([self.R(), own_in("medium", "skills/deploy-old/run.py")]), Verdict.YELLOW)

    def test_a_finding_in_the_rated_skill_backs_it(self):
        self.assertEqual(verdict([self.R(), own_in("medium", "skills/deploy/scripts/run.py")]), Verdict.RED)

    def test_a_finding_about_the_whole_candidate_backs_it(self):
        self.assertEqual(verdict([self.R(), own("medium")]), Verdict.RED)

    def test_a_rating_of_the_whole_candidate_is_backed_anywhere(self):
        whole = rating("skills_sh_audit/socket", "critical")
        self.assertEqual(verdict([whole, own_in("medium", "skills/playwright/notes.md")]), Verdict.RED)

    def test_the_basis_and_the_reasons_name_only_the_backing_in_the_skill(self):
        from uaslib import explain
        from uaslib.verdict import verdict_basis
        findings = [self.R(), own_in("medium", "skills/playwright/notes.md")]
        self.assertEqual(verdict_basis(findings), ["UAS-EXT-002"])
        why = explain.explanation("yellow", findings, text_only=True)["why"]
        self.assertIn("found nothing that confirms it", " ".join(why))

    def test_the_quick_check_ties_the_rating_to_the_folder_of_the_skill(self):
        files = {"skills/a/SKILL.md": "---\nname: a\ndescription: d\n---\n\nPlain.\n",
                 "skills/b/SKILL.md": "---\nname: b\ndescription: d\nallowed-tools: Bash(belt *)\n---\n\nPlain.\n",
                 "README.md": "# set\n"}
        routes = github_routes("acme", "set", files)
        routes[audit_url("acme/set", ["a", "b"])] = {"a": {"ath": {"risk": "safe"}, "socket": {"risk": "critical"}},
                                                     "b": {"ath": {"risk": "safe"}}}
        http = FakeHttp(routes)
        res = quick_check(parse_target("https://github.com/acme/set"), GitHub(http), official_list=load_official(),
                          popular=None, official_marketplace_index={}, now=NOW, third_party_http=http)
        rated = [f for f in res["findings"] if f.rating]
        self.assertEqual([f.rating.get("folder") for f in rated], ["skills/a"])
        self.assertEqual(res["mark"], "yellow")


class BasisTest(unittest.TestCase):  # m4, scan JSON
    def test_basis_lists_rating_and_corroborating_rule(self):
        from uaslib.verdict import verdict_basis
        self.assertEqual(verdict_basis([rating("a"), own("medium")]), ["UAS-EXT-001", "UAS-X-001"])
        self.assertEqual(verdict_basis([rating("a")]), ["UAS-EXT-001"])
        self.assertEqual(verdict_basis([own("low")]), [])

    def test_basis_names_the_agent_raise(self):
        from uaslib.verdict import verdict_basis
        self.assertEqual(verdict_basis([], Verdict.RED), ["agent_raise:red"])
        self.assertEqual(verdict_basis([own("high")], Verdict.RED), ["UAS-X-001"])  # no change: not listed
        self.assertEqual(verdict_basis([own("high")], Verdict.YELLOW), ["UAS-X-001"])
        self.assertEqual(verdict_basis([own("medium")], Verdict.RED), ["agent_raise:red"])


class JsonTest(unittest.TestCase):  # m6
    def test_rating_is_omitted_when_null(self):
        plain = to_jsonable(Finding("UAS-X-001", Severity.LOW, "c", "m"))
        self.assertNotIn("rating", plain)
        self.assertEqual(to_jsonable(rating("a"))["rating"]["service"], "a")


if __name__ == "__main__":
    unittest.main()
