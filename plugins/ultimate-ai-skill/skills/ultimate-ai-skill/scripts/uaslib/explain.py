"""Why a verdict or a quick mark is yellow or red, and the warning that goes with it (ruling R39).

``explanation()`` gives ``{"why": [...], "categories": [...], "warning": "..."}`` for yellow and red, None for anything
else.  It is built by this code from what the verdict rests on (``verdict.red_findings``, the rating
rules of R34, the medium findings, the file inventory), so the agent cannot forget or soften it.

``why`` holds one to three short reasons, the most severe first, one per rule.  Only our own rule
messages, counts and cleaned file names go in: never the evidence of a finding, a description or any
other text of the candidate.  A message or a name that does not look like ours is replaced by the
rule id or left out.

``categories`` holds up to three kinds of danger (ids of ``REASONS``), the most severe first, and
``warning`` is built from them: a fixed frame per colour around the phrases of that one table (R41).
The red one says the decision is the user's and offers no way around it.
"""
import re

from .models import Severity
from .verdict import (corroborating_findings, is_rating, rating_services, ratings_make_red, red_findings,
                      severity_of)

# ---- the kinds of danger a warning names (R41) -------------------------------------------------------
# One table: the phrases of every warning come from here and from nowhere else.
REASONS = {
    "new_author": "the author is a new user with no history",
    "malicious_code": "possibly malicious lines of code",
    "agent_instructions": "inappropriate instructions for your agent (IDE)",
    "swappable_installer": "downloads and runs code that its author can swap at any time",
    "secrets": "reaches for passwords and keys",
    "data_exfiltration": "may send your data to outside addresses",
    "runs_commands": "lets the agent run commands without asking you",
    "lookalike_name": "its name imitates a known skill by another author",
    "third_party_rating": "other security services rate it as dangerous",
    "popular_but_updates": "popular, from an established author, but its tool is downloaded fresh on every launch",
    "network": "connects to outside addresses",
    "unchecked": "part of it could not be checked",
    "has_code": "contains code that runs on your computer",
    "agent_review": "the agent's own review raised the risk",
    "other": "other risky findings",
}
# The family of a finding is its ``category``; this maps each family to a kind of danger.  A family that
# is not here is "other": it is never dropped.
_BY_CATEGORY = {
    "author": "new_author",
    "remote_exec": "swappable_installer", "packages": "swappable_installer", "remote_mcp": "swappable_installer",
    "remote_instructions": "swappable_installer",
    "obfuscation": "malicious_code", "evasion": "malicious_code", "persistence": "malicious_code",
    "binary": "malicious_code", "agent_settings": "malicious_code",
    "hidden_text": "malicious_code", "destructive": "malicious_code",  # in an instruction file: see below
    "agent_instructions": "agent_instructions",
    "secrets": "secrets", "exfiltration": "data_exfiltration", "network": "network",
    "permissions": "runs_commands", "autorun": "has_code",
    "typosquat": "lookalike_name", "third_party": "third_party_rating", "unscannable": "unchecked",
}
# Rules whose kind differs from their family's.
_BY_RULE = {"UAS-PKG-018": "popular_but_updates", "UAS-DESTROY-002": "agent_instructions"}
# UAS-DOC-001 (a document for people, R42) keeps the family of the finding it caps, so it needs no entry.
_TEXT_FOR_AGENT = (".md", ".mdx", ".txt", ".rst", ".adoc")
_TEMPLATES = {
    "yellow": "Caution: %s. Install only if you trust the author and you really need it.",
    # R40: the decision is the user's; the text says so without inviting it
    "red": "Not recommended: %s. It can be installed only on your explicit decision.",
}
WARNINGS = _TEMPLATES  # the colours that carry an explanation
MAX_CATEGORIES = 3


def category_of(finding) -> str:
    """The kind of danger of one finding, from its rule and family (and, for hidden text and destructive
    commands, whether the file is one the agent reads as instructions)."""
    if finding.rule in _BY_RULE:
        return _BY_RULE[finding.rule]
    kind = _BY_CATEGORY.get(finding.category, "other")
    if finding.category in ("hidden_text", "destructive") and isinstance(finding.file, str) \
            and finding.file.lower().endswith(_TEXT_FOR_AGENT):
        return "agent_instructions"
    return kind


def warning(colour, categories) -> str:
    """The warning of a colour that names each kind of danger; unknown ids are read as "other"."""
    ids = list(dict.fromkeys(c if c in REASONS else "other" for c in categories or ()))[:MAX_CATEGORIES] or ["other"]
    return _TEMPLATES[colour] % "; ".join(REASONS[c] for c in ids)


def clean_categories(categories) -> list:
    """Known category ids only, in order, without repeats, at most MAX_CATEGORIES (never empty)."""
    ids = [c if isinstance(c, str) and c in REASONS else "other" for c in (categories if isinstance(categories, list) else ())]
    return list(dict.fromkeys(ids))[:MAX_CATEGORIES] or ["other"]


MAX_WHY = 3
_MAX_ITEM = 240
_ORDER = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
# A file is named only when its path is short and plain (letters, digits, ". _ - /", no spaces): a longer or
# freer name is a place where a candidate can write a sentence of its own into our explanation.
_SAFE_FILE = re.compile(r"[A-Za-z0-9._/-]{1,40}\Z")
_SAFE_TOKEN = r"[A-Za-z0-9._/@-]{1,60}"
_SAFE_EVIDENCE = re.compile(_SAFE_TOKEN + r"(?: -> " + _SAFE_TOKEN + r")?\Z")
_SAFE_ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,29}\Z")
_SERVICES = {"snyk": "Snyk", "socket": "Socket", "gen": "Gen", "ath": "ATH", "skillselion": "skillselion",
             "skillsllm": "SkillsLLM", "claudepluginhub": "claudepluginhub"}
_LEVELS = frozenset(("high", "critical"))
# Rules that only mention an ordinary site come last among equals: they say the least.
_LEAST = frozenset(("UAS-NET-001",))


def message(finding) -> str:
    """The rule's own message; anything that does not look like one of ours gives the rule id instead."""
    msg = finding.message if isinstance(finding.message, str) else ""
    if not msg or not msg.isascii() or not msg.isprintable() or len(msg) > 200:
        rule = finding.rule if isinstance(finding.rule, str) and re.fullmatch(r"UAS-[A-Z]+-\d{3}", finding.rule) else "?"
        return "a finding of rule %s" % rule
    return msg.rstrip(". ")


def where(finding) -> str:
    """" (<file>)" for a short plain path, " (a file)" for any other name, "" when the finding has no file."""
    name = finding.file
    if not isinstance(name, str) or not name:
        return ""
    if not _SAFE_FILE.match(name) or ".." in name.split("/"):
        return " (a file)"
    return " (%s)" % name


def plain_evidence(finding) -> str:
    """" (<evidence>)" only when the evidence is a plain name or "name -> name" (a repository that moved);
    free text is candidate text and is never repeated."""
    ev = finding.evidence
    return " (%s)" % ev if isinstance(ev, str) and _SAFE_EVIDENCE.match(ev) else ""


def _grouped(findings) -> list:
    """One line per rule, the most severe rule first: its message, the first file, how many places."""
    groups = {}
    for f in findings:
        groups.setdefault(f.rule, []).append(f)
    ranked = sorted(groups.values(), key=lambda g: (-_ORDER[severity_of(g[0])], g[0].rule in _LEAST))
    out = []
    for g in ranked:
        place = where(g[0])
        if len(g) > 1:  # repeats of one rule are one reason
            place = (place[:-1] + ", %d places in all)" % len(g)) if place else " (%d places)" % len(g)
        out.append(message(g[0]) + place)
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
    # the kinds of danger: what makes it red first, then the rest of medium and above, most severe first
    severe = red_findings(findings) if colour == "red" else []
    rest = [f for f in findings if f not in severe and _ORDER[severity_of(f)] >= 1]
    ranked = sorted(severe, key=lambda f: -_ORDER[severity_of(f)]) + sorted(rest, key=lambda f: (
        -_ORDER[severity_of(f)], f.rule in _LEAST))
    kinds = [category_of(f) for f in ranked]
    if text_only is False or inventory_runs(inventory):
        kinds.append("has_code")
    if raised == colour and not kinds:
        kinds.append("agent_review")
    kinds = clean_categories(kinds)
    return {"why": why, "categories": kinds, "warning": warning(colour, kinds)}
