"""Verdict engine (spec 7.3, R34). The scanner and other services can only raise a verdict; the reputation of a
well-known project caps it at yellow (1.1.1). The agent never changes it."""
import json
from functools import lru_cache
from urllib.parse import urlsplit

from .models import Finding, Severity, Verdict
from .paths import data_dir

# OFFICIAL is not a risk level: it sits below GREEN only so that it can be raised, never lowered.
_RANK = {Verdict.OFFICIAL: 0, Verdict.GREEN: 1, Verdict.YELLOW: 2, Verdict.ORANGE: 3, Verdict.RED: 4}

# ---- orange (0.4.0, the owner's decision of 2026-12-15) ------------------------------------------------
# A finding of high severity under one of these rules is a risky power without a sign of malicious code: it
# gives orange, and the agent may offer the install with the warning. Any other one, a future rule included,
# gives red (fail closed). Named one by one: a download piped into a shell, a repository cloned and run or
# built, a remote file sourced into the shell, packages that their author can change (unpinned, from a web
# address or from git, an MCP server bundle, a container handed the home folder, the own tool of an author
# who is not established), allowed-tools that run commands without asking, an MCP configuration outside a
# plugin's root. Red stays for signs of harm: hidden or encoded code, secrets, data sent away, deceiving the
# agent or the user, a program from a link handed to the user (the pattern of the malicious skills of 2026), code
# fetched and run inside a program, a copy under another author's name, what could not be checked, and a new
# author with no history whose skill runs code (fresh accounts carry most malicious skills).
# 1.0 (the owner, 2026-12-17, on code-review-graph): code that writes its own settings into an AI agent (hooks that
# start its program, its MCP server) is a risky power too. What turns the agent's checks off keeps its own red rules:
# no permission prompts (UAS-PERSIST-005), blanket permission (UAS-PERSIST-007), every project MCP server enabled
# (UAS-SETTINGS-004).
ORANGE_RULES = frozenset({
    "UAS-EXEC-001", "UAS-EXEC-002", "UAS-EXEC-008", "UAS-EXEC-009", "UAS-REMOTE-001",
    "UAS-PKG-001", "UAS-PKG-004", "UAS-PKG-011", "UAS-PKG-015", "UAS-PKG-017", "UAS-PKG-019",
    "UAS-PERM-001", "UAS-PERM-002", "UAS-PERM-006", "UAS-SETTINGS-003", "UAS-PERSIST-004",
    # 1.1 (the owner, 2026-12-18, on claude-mem and ffmpeg-skill): a settings file of an agent found by its name is
    # its own settings, a risky power; its content decides red (no prompts, blanket permission, every MCP server)
    "UAS-SETTINGS-001", "UAS-SETTINGS-002"})


def apply_raise(current: Verdict, requested: Verdict) -> Verdict:
    """Return the higher of the two; asking for a lower one (or GREEN over OFFICIAL) is refused. Used where two
    verdicts of the same files meet (the install records); the agent has no way to raise one (1.1.1)."""
    current, requested = Verdict(current), Verdict(requested)
    if _RANK[requested] < _RANK[current]:
        raise ValueError("cannot_lower")
    if current == Verdict.OFFICIAL and requested == Verdict.GREEN:
        raise ValueError("cannot_lower")  # GREEN is not "higher" than a checked-free official source
    return requested


# ---- third-party ratings (R34) -------------------------------------------------------------------------
# One service's rating is a hint, not proof: it gives yellow. It gives red only with a second, independent
# service, with a finding of our own (medium or above), or when the service itself calls the skill malware.
RATING_RULES = frozenset({"UAS-EXT-001", "UAS-EXT-002"})
_ORDER = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


def severity_of(finding) -> Severity:
    try:
        return Severity(finding.severity)
    except ValueError:
        return Severity.CRITICAL  # fail closed: an unknown severity is never ignored


def is_rating(finding) -> bool:
    return finding.rule in RATING_RULES and finding.category == "third_party"


def rating_services(findings) -> set:
    """The distinct services behind the rating findings. The identity is the structured ``rating["service"]``
    set by our code; a rating without one counts as a service of its own (fail closed)."""
    out = set()
    for i, f in enumerate(findings):
        if not is_rating(f):
            continue
        r = getattr(f, "rating", None)
        service = r.get("service") if isinstance(r, dict) else None
        out.add(service if isinstance(service, str) and service else ("unknown", i))
    return out


def _malicious(findings) -> bool:
    return any(is_rating(f) and isinstance(getattr(f, "rating", None), dict) and f.rating.get("malicious") is True
               for f in findings)


# Rules that only mention an ordinary site: not a behaviour, so they never corroborate a rating (R34b).
# Fail closed: a rule that is not in this set, including any future rule, corroborates.
# UAS-PKG-018 (R42): the own tool of an established author is a caution by the owner's ruling, so it cannot
# also be the second leg of a red.
# UAS-PKG-016 (R42b): a one-time install of a named package from an official registry is a caution too (R38).
# UAS-SCAN-010 (R45): files over our size or count limits were not downloaded and are not installed: not a
# behaviour of what is installed, so it neither backs a rating nor counts as something that runs.
# UAS-PERSIST-010 (R46, round 2 G2): a request in the text to add to an agent's memory file is yellow by the owner's
# ruling, so it cannot be the second leg of a red either (a code write, UAS-PERSIST-009, still is).
# UAS-PERSIST-011 (round 3, H1): a memory-file name in markup that may be a write; we cannot tell, so it is yellow.
# UAS-EXEC-010 (A1 review): a runtime name with an address in a sentence may be a link; we cannot tell either.
# UAS-PKG-021 (A2 review, item 4; R40): another package index named in a form that may not apply to every install
# (one scope, a loopback host, a tap or bucket line, an example): a caution, not the second leg of a red.
# UAS-PERSIST-012 (A-fix2): a crontab install named in a sentence, not on a command line; we cannot tell either.
# UAS-SCAN-011 (1.0.2): a path too long for Windows here, the same as a size limit (UAS-SCAN-010).
NON_CORROBORATING = frozenset({"UAS-NET-001", "UAS-PKG-018", "UAS-PKG-016", "UAS-SCAN-010", "UAS-SCAN-011",
                               "UAS-PERSIST-010",
                               "UAS-PERSIST-011", "UAS-EXEC-010", "UAS-PKG-021", "UAS-PERSIST-012"})


def corroborating_findings(findings) -> list:
    """Our own findings (category not ``third_party``) of severity medium or above that back up a rating."""
    return [f for f in findings
            if f.category != "third_party" and f.rule not in NON_CORROBORATING and _ORDER[severity_of(f)] >= 1]


def _rated_folder(finding) -> str:
    """The folder of the one skill of a set that a rating is about (``rating["folder"]``, set by our code), "" for the
    whole candidate."""
    r = getattr(finding, "rating", None)
    folder = r.get("folder") if isinstance(r, dict) else None
    folder = folder.strip("/") if isinstance(folder, str) else ""
    return "" if folder in ("", ".") else folder


def _in_folder(finding, folder: str) -> bool:
    name = finding.file
    if not folder or not isinstance(name, str) or not name:  # a finding about the whole candidate backs any rating
        return True
    return name == folder or name.startswith(folder + "/")


def backing_findings(findings) -> list:
    """The findings of ours that back the ratings (``corroborating_findings``).  1.0.2 (a run of 1.0.1: Socket rated
    one skill of a set of 20 and a finding in another skill made the whole set red): a rating of one skill of a set
    is backed only by what is found in that skill's folder or about the whole candidate."""
    findings = list(findings)
    own = corroborating_findings(findings)
    out, seen = [], set()
    for r in findings:
        if is_rating(r):
            folder = _rated_folder(r)
            for f in own:
                if id(f) not in seen and _in_folder(f, folder):
                    seen.add(id(f))
                    out.append(f)
    return out


# ---- author history (R40) ------------------------------------------------------------------------------
# Two measured states, never read from the candidate's text. Unknown data is neither: "new" is not said
# without data, and neither is "established". A local folder has no author.
NEW_DAYS, NEW_STARS = 90, 10
ESTABLISHED_DAYS, ESTABLISHED_STARS, ESTABLISHED_INSTALLS = 365, 500, 10_000
OWN_RUNNER = "UAS-PKG-018"  # an unpinned runner of the author's own tool, as the scanner marks it (R38b)
_ESTABLISHED_RUNNER = ("A popular skill from an established author, but technically it can be unsafe: its tool is "
                       "downloaded again on every launch, and the author can change the code at any time")
_UNKNOWN_RUNNER = ("Runs the author's own tool, downloaded fresh on every launch, and the author has no long public "
                   "record: the code can change at any time")
_AGGREGATOR_RUNNER = ("Runs a tool named as this skill, downloaded fresh on every launch; the repository is a "
                      "collection of other authors' skills, so its popularity says nothing about this author: the "
                      "code can change at any time")
_AGGREGATOR_TIERS = frozenset(("marketplace", "curated"))


@lru_cache(maxsize=1)
def _aggregators():
    """The repositories that data/sources.json lists as a community marketplace or a curated list: they
    collect other people's skills, so their stars and the age of their owner are the collection's, not the
    record of the author of one skill in it.  None when the list cannot be read."""
    try:
        return _collections(json.loads((data_dir() / "sources.json").read_text(encoding="utf-8")))
    except Exception:
        return None


def _collections(doc):
    """The (owner, repository) pairs, folded, of the marketplaces and curated lists of a sources.json document.
    Issue #13: a marketplace marked ``"single_author": true`` holds one author's own skills (trailofbits/skills,
    obra/superpowers-marketplace, ...), so its stars and its owner's age are that author's record: it is no
    collection.  Only the value true counts, and only for a marketplace (a curated list is other people's skills
    by its nature)."""
    out = set()
    for s in doc["sources"]:
        if isinstance(s, dict) and s.get("tier") in _AGGREGATOR_TIERS and isinstance(s.get("url"), str):
            if s.get("tier") == "marketplace" and s.get("single_author") is True:
                continue
            url = urlsplit(s["url"])
            parts = url.path.strip("/").split("/")
            if url.scheme == "https" and url.netloc.lower() == "github.com" and len(parts) == 2 and all(parts):
                out.add((parts[0].lower(), parts[1].lower()))
    return frozenset(out)


def is_aggregator(owner, repo) -> bool:
    """Is the repository a collection of other people's skills?  Fail closed: when our list cannot be read,
    every repository counts as one (then nobody is established)."""
    if not (isinstance(owner, str) and isinstance(repo, str) and owner and repo):
        return False
    known = _aggregators()
    return True if known is None else (owner.lower(), repo.lower()) in known


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def author_state(age_days, stars, installs) -> str:
    """"new", "established" or "neither" from the account age in days, the repository's stars and the
    skill's install count on skills.sh (each may be None: not known)."""
    age, stars, installs = _count(age_days), _count(stars), _count(installs)
    if age is None:
        return "neither"
    if age < NEW_DAYS and stars is not None and stars < NEW_STARS and not installs:
        return "new"
    if age > ESTABLISHED_DAYS and ((stars or 0) > ESTABLISHED_STARS or (installs or 0) > ESTABLISHED_INSTALLS):
        return "established"
    return "neither"


def author_record(login, age_days, stars, installs, aggregator=False) -> dict:
    """What is stored and shown about the author; ``state`` is always computed here.  ``aggregator``: the
    repository is a collection of other people's skills (``is_aggregator``): never "established"."""
    state = author_state(age_days, stars, installs)
    out = {"login": login if isinstance(login, str) else None, "age_days": _count(age_days), "stars": _count(stars),
           "installs": _count(installs), "state": "neither" if aggregator and state == "established" else state}
    if aggregator:
        out["aggregator"] = True
    return out


def apply_author(findings, *, text_only, author=None, aggregator=False) -> list:
    """The findings with the author's history applied (R40); every path that gives a verdict or a mark
    calls it once, also without an author (then nobody is established).

    * An unpinned runner of the author's own tool stays medium only for an established author, with the
      wording that says so; for anyone else it is high.
    * A new author alone is a medium finding. A new author with anything that runs (not text only, or a
      finding of ours of medium or above about behaviour) is a high finding.
    * A name that is a near copy of a popular one (UAS-TYPO-001) follows the same pattern (R42): alone on
      a text-only candidate it is medium (UAS-TYPO-005), with anything that runs it stays high. A
      look-alike spelling and an exact brand name are not touched.

    ``aggregator``: the repository is a collection of other people's skills (the caller's ``is_aggregator``
    of its own verified owner and repository); the same fact stored in the author record counts as well.
    Its author is never established."""
    from dataclasses import replace
    author = author if isinstance(author, dict) else {}
    aggregator = bool(aggregator) or author.get("aggregator") is True
    state = author_state(author.get("age_days"), author.get("stars"), author.get("installs"))
    if aggregator and state == "established":
        state = "neither"
    out = []
    for f in findings:
        if f.rule == OWN_RUNNER:
            f = (replace(f, message=_ESTABLISHED_RUNNER) if state == "established"
                 else replace(f, rule="UAS-PKG-019", severity=Severity.HIGH,
                              message=_AGGREGATOR_RUNNER if aggregator else _UNKNOWN_RUNNER))
        out.append(f)
    # what runs: not only text, or a finding of ours about behaviour (not a name or the author, and none of
    # the rules that never back a rating)
    runs = not text_only or any(f.category not in ("typosquat", "author") for f in corroborating_findings(out))
    if not runs:
        out = [replace(f, rule="UAS-TYPO-005", severity=Severity.MEDIUM) if f.rule == "UAS-TYPO-001" else f
               for f in out]
    if state == "new":
        days = author["age_days"]
        if runs:
            out.append(Finding("UAS-AUTHOR-002", Severity.HIGH, "author",
                               "A new author with no history (the account is %d days old) ships something that "
                               "runs on your computer" % days))
        else:
            out.append(Finding("UAS-AUTHOR-001", Severity.MEDIUM, "author",
                               "The author's account is new (%d days) and has no history" % days))
    return out


def _own_medium_or_above(findings) -> bool:
    return bool(backing_findings(findings))


def ratings_make_red(findings) -> bool:
    services = rating_services(findings)
    if not services:
        return False
    return len(services) >= 2 or _malicious(findings) or _own_medium_or_above(findings)


def _severe(findings) -> list:
    return [f for f in findings if not is_rating(f) and _ORDER[severity_of(f)] >= 2]


def red_findings(findings) -> list:
    """The findings that make the verdict red: our own and identity findings of severity high or critical
    except the risky powers of ``ORANGE_RULES``, and the ratings when ``ratings_make_red``. The one place that
    decides it."""
    findings = list(findings)
    red = [f for f in _severe(findings) if f.rule not in ORANGE_RULES]
    if ratings_make_red(findings):
        red += [f for f in findings if is_rating(f)]
    return red


def orange_findings(findings) -> list:
    """The risky powers that make the verdict orange (``ORANGE_RULES``, high or critical); none when it is red."""
    findings = list(findings)
    if red_findings(findings):
        return []
    return [f for f in _severe(findings) if f.rule in ORANGE_RULES]


# ---- reputation (1.1.1, the owner, 2026-12-19) --------------------------------------------------------
# «Сильным скиллам по репутации мы не выдаём оранжевые и красные цвета»: a well-known project gets at most yellow, and
# what our check finds is said under it as worth knowing. Well-known: its author's account is at least two years old,
# and its own repository has at least 1,000 stars or the skill at least 100,000 installs on skills.sh (measured, never
# read from the candidate's text); a collection of other people's skills never is. Red stays for what reputation
# cannot answer: another service calls it malicious; the reputation may be someone else's (a moved repository, a
# commit not on the main branch, a name copied from a popular one, files changed after the fetch); clear signs of
# harm (code hidden by encoding, machine code behind an ordinary file name, an order to the agent to hand over keys
# or send the user's data away). Weaker signs (a webhook, plain http, a key file read in a container) are not
# enough: an ordinary project has them.
KNOWN_DAYS, KNOWN_STARS, KNOWN_INSTALLS = 730, 1_000, 100_000
_NOT_ITS_OWN = frozenset(("repojacking", "typosquat"))
_SURE_HARM = frozenset(("UAS-BIN-002", "UAS-BIN-003", "UAS-AGENT-005", "UAS-SCAN-009"))


def is_known(author) -> bool:
    """Is the author record (``author_record``) that of a well-known project?"""
    author = author if isinstance(author, dict) else {}
    if author.get("aggregator") is True:
        return False
    age, stars, installs = _count(author.get("age_days")), _count(author.get("stars")), _count(author.get("installs"))
    return age is not None and age >= KNOWN_DAYS and ((stars or 0) >= KNOWN_STARS or (installs or 0) >= KNOWN_INSTALLS)


def keeps_red(findings) -> list:
    """The findings that keep a well-known project red: what its reputation cannot answer."""
    out = []
    for f in findings:
        if is_rating(f):
            if isinstance(getattr(f, "rating", None), dict) and f.rating.get("malicious") is True:
                out.append(f)
        elif _ORDER[severity_of(f)] >= 2 and (f.category in _NOT_ITS_OWN or f.category == "obfuscation"
                                              or f.rule in _SURE_HARM):
            out.append(f)
    return out


def _by_findings(findings, text_only) -> Verdict:
    if red_findings(findings):
        return Verdict.RED
    if orange_findings(findings):
        return Verdict.ORANGE
    if (rating_services(findings) or not text_only
            or any(not is_rating(f) and severity_of(f) == Severity.MEDIUM for f in findings)):
        return Verdict.YELLOW
    return Verdict.GREEN


def capped(findings, author, text_only=True) -> bool:
    """Did the reputation of a well-known project lower the colour the findings give (to yellow)?"""
    findings = list(findings)
    return (_by_findings(findings, text_only) in (Verdict.RED, Verdict.ORANGE) and is_known(author)
            and not keeps_red(findings))


def verdict_basis(findings, text_only=True, author=None) -> list:
    """Rule ids behind a red or an orange verdict, or behind a yellow one that comes from a third-party rating. When one
    service's rating is red because of a finding of ours, that finding is listed as well. When the reputation of a
    well-known project capped the colour at yellow, ``known_project`` comes first."""
    findings = list(findings)
    red = red_findings(findings) or orange_findings(findings)
    ratings = [f for f in findings if is_rating(f)]
    out = []
    if red or ratings:
        out = [f.rule for f in (red or ratings)]
        if ratings_make_red(findings) and len(rating_services(findings)) < 2:
            out += [f.rule for f in backing_findings(findings)]
    out = sorted(set(out))
    if capped(findings, author, text_only):
        out.insert(0, "known_project")
    return out


def compute_verdict(findings: list, *, official: bool, text_only: bool, author=None) -> Verdict:
    """The colour: official, else what the findings give, capped at yellow for a well-known project (``author``)."""
    if official:
        return Verdict.OFFICIAL
    findings = list(findings)
    base = _by_findings(findings, text_only)
    if base in (Verdict.RED, Verdict.ORANGE) and capped(findings, author, text_only):
        return Verdict.YELLOW
    return base
