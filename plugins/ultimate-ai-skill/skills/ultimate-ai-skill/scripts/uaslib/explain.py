"""Why a verdict or a quick mark is yellow or red, and the warning that goes with it (ruling R39).

``explanation()`` gives ``{"why": [...], "warning": "..."}`` for yellow and red, None for anything
else.  It is built by this code from what the verdict rests on (``verdict.red_findings``, the rating
rules of R34, the medium findings, the file inventory), so the agent cannot forget or soften it.

``why`` holds one to three short reasons, the most severe first, one per rule.  Only our own rule
messages, counts and cleaned file names go in: never the evidence of a finding, a description or any
other text of the candidate.  A message or a name that does not look like ours is replaced by the
rule id or left out.

``warning`` is a fixed text per colour.  The red one says the decision is the user's and offers no
way around it.
"""
import re

from .models import Severity
from .verdict import (corroborating_findings, is_rating, rating_services, ratings_make_red, red_findings,
                      severity_of)

WARNINGS = {
    "yellow": "Caution: install only if you trust the author and you really need what is listed above.",
    # R40: the decision is the user's; the text says so without inviting it
    "red": "Not recommended: what was found can harm your computer or your data. It can be installed only on "
           "your explicit decision.",
}
MAX_WHY = 3
_MAX_ITEM = 240
_ORDER = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
_SAFE_FILE = re.compile(r"[A-Za-z0-9._@+!/ -]{1,120}\Z")
_SAFE_ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,29}\Z")
_SERVICES = {"snyk": "Snyk", "socket": "Socket", "gen": "Gen", "ath": "ATH", "skillselion": "skillselion",
             "skillsllm": "SkillsLLM", "claudepluginhub": "claudepluginhub"}
_LEVELS = frozenset(("high", "critical"))
# Rules that only mention an ordinary site come last among equals: they say the least.
_LEAST = frozenset(("UAS-NET-001",))


def _message(finding) -> str:
    """The rule's own message; anything that does not look like one of ours gives the rule id instead."""
    msg = finding.message if isinstance(finding.message, str) else ""
    if not msg or not msg.isascii() or not msg.isprintable() or len(msg) > 200:
        rule = finding.rule if isinstance(finding.rule, str) and re.fullmatch(r"UAS-[A-Z]+-\d{3}", finding.rule) else "?"
        return "a finding of rule %s" % rule
    return msg.rstrip(". ")


def _where(finding) -> str:
    name = finding.file
    if not isinstance(name, str) or not _SAFE_FILE.match(name) or ".." in name.split("/"):
        return ""
    return " (%s)" % name


def _grouped(findings) -> list:
    """One line per rule, the most severe rule first: its message, the first file, how many places."""
    groups = {}
    for f in findings:
        groups.setdefault(f.rule, []).append(f)
    ranked = sorted(groups.values(), key=lambda g: (-_ORDER[severity_of(g[0])], g[0].rule in _LEAST))
    out = []
    for g in ranked:
        where = _where(g[0])
        if len(g) > 1:  # repeats of one rule are one reason
            where = (where[:-1] + ", %d places in all)" % len(g)) if where else " (%d places)" % len(g)
        out.append(_message(g[0]) + where)
    return out


def _service(finding) -> str:
    r = finding.rating if isinstance(getattr(finding, "rating", None), dict) else {}
    raw = r.get("service") if isinstance(r.get("service"), str) else ""
    key = raw.rsplit("/", 1)[-1].lower()
    if key in _SERVICES:
        return _SERVICES[key]
    return key if _SAFE_ID.match(key) else "another service"


def _level(finding) -> str:
    r = finding.rating if isinstance(getattr(finding, "rating", None), dict) else {}
    return r["level"] if r.get("level") in _LEVELS else "high"


def _rating_lines(findings, red: bool) -> list:
    ratings = [f for f in findings if is_rating(f)]
    if not ratings:
        return []
    names = list(dict.fromkeys(_service(f) for f in ratings))
    top = max(ratings, key=lambda f: _ORDER[severity_of(f)])
    if any(isinstance(f.rating, dict) and f.rating.get("malicious") is True for f in ratings):
        bad = next(f for f in ratings if isinstance(f.rating, dict) and f.rating.get("malicious") is True)
        return ["%s calls it malicious" % _service(bad)]
    if len(rating_services(findings)) >= 2:
        return ["%d independent services rate it high or critical risk (%s)" % (len(rating_services(findings)),
                                                                              ", ".join(names[:4]))]
    if red:
        return ["one service (%s) rates it %s, and our own check found something that backs it"
                % (_service(top), _level(top))]
    return ["only one service (%s) rates it %s; our own check found nothing that confirms it"
            % (_service(top), _level(top))]


def _inventory_lines(inventory) -> list:
    out = []
    if not isinstance(inventory, dict):
        return out
    code = inventory.get("code") or 0
    if code:
        out.append("has code files that run on your computer (%d file%s)" % (code, "" if code == 1 else "s"))
    if any(inventory.get(k) for k in ("autorun", "hooks", "mcp_json", "lsp_json", "monitors", "bin")):
        out.append("has components that start automatically (hooks, servers, monitors or programs)")
    if inventory.get("archives") or inventory.get("other"):
        out.append("has archives or files of other types that are not plain text")
    if inventory.get("kind") in ("plugin", "marketplace"):
        out.append("is a plugin: its components are checked in the deep scan")
    if inventory.get("files") == 0:
        out.append("has no files")
    return out


def inventory_runs(inventory) -> bool:
    """Does the quick-check inventory show anything besides plain text (code, automatic components,
    archives, a plugin)?"""
    return bool(_inventory_lines(inventory))


def explanation(colour, findings, *, text_only=None, inventory=None, unread=False, agent_raise=None):
    """``{"why": [...], "warning": "..."}`` for a yellow or red verdict or mark; None for any other.

    ``findings``: what the verdict was computed from.  ``text_only``: of a scan report (False: there
    is executable code).  ``inventory`` and ``unread``: of the quick check.  ``agent_raise``: the
    verdict the agent asked for, when it did."""
    colour = getattr(colour, "value", colour)
    if colour not in WARNINGS:
        return None
    findings = list(findings or ())
    why = []
    if colour == "red":
        severe = red_findings(findings)
        own = [f for f in severe if not is_rating(f)]
        why += _grouped(own)
        if ratings_make_red(findings):
            why += _rating_lines(findings, True)
            if len(rating_services(findings)) < 2:
                backing = [f for f in corroborating_findings(findings) if f not in own]
                why += _grouped(backing)
    else:
        why += _rating_lines(findings, False)
        why += _grouped([f for f in findings if not is_rating(f) and severity_of(f) == Severity.MEDIUM])
        why += _inventory_lines(inventory)
        if text_only is False and inventory is None and not any("run" in w for w in why):
            why.append("has code or commands that run on your computer")
        if unread:
            why.append("not every component was read in the quick check")
    raised = getattr(agent_raise, "value", agent_raise)
    if not why or (raised == colour and colour == "yellow" and not why):
        why.append("the agent's own review raised the verdict to %s" % colour if raised == colour
                   else "the check could not confirm that it is only text")
    why = list(dict.fromkeys(w[:_MAX_ITEM] for w in why))[:MAX_WHY]
    return {"why": why, "warning": WARNINGS[colour]}
