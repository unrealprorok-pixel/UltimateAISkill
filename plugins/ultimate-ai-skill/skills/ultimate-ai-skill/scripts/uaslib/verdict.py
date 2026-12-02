"""Verdict engine (spec 7.3, R34). The scanner, other services and the agent can only raise a verdict, never lower it."""
from .models import Finding, Severity, Verdict

# OFFICIAL is not a risk level: it sits below GREEN only so that it can be raised, never lowered.
_RANK = {Verdict.OFFICIAL: 0, Verdict.GREEN: 1, Verdict.YELLOW: 2, Verdict.RED: 3}


def apply_raise(current: Verdict, requested: Verdict) -> Verdict:
    """Return the higher of the two; asking for a lower one (or GREEN over OFFICIAL) is refused."""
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
NON_CORROBORATING = frozenset({"UAS-NET-001"})


def corroborating_findings(findings) -> list:
    """Our own findings (category not ``third_party``) of severity medium or above that back up a rating."""
    return [f for f in findings
            if f.category != "third_party" and f.rule not in NON_CORROBORATING and _ORDER[severity_of(f)] >= 1]


def _own_medium_or_above(findings) -> bool:
    return bool(corroborating_findings(findings))


def ratings_make_red(findings) -> bool:
    services = rating_services(findings)
    if not services:
        return False
    return len(services) >= 2 or _malicious(findings) or _own_medium_or_above(findings)


def red_findings(findings) -> list:
    """The findings that make the verdict red: our own and identity findings of severity high or critical,
    and the ratings when ``ratings_make_red``. The one place that decides it."""
    findings = list(findings)
    red = [f for f in findings if not is_rating(f) and _ORDER[severity_of(f)] >= 2]
    if ratings_make_red(findings):
        red += [f for f in findings if is_rating(f)]
    return red


def verdict_basis(findings, agent_raise=None, text_only=True) -> list:
    """Rule ids behind a red verdict, or behind a yellow one that comes from a third-party rating. When one
    service's rating is red because of a finding of ours, that finding is listed as well. When the agent's
    raise actually changed the verdict (it is above what the findings give), the entry ``agent_raise:<verdict>``
    is added; a raise that changed nothing is not listed."""
    findings = list(findings)
    red = red_findings(findings)
    ratings = [f for f in findings if is_rating(f)]
    out = []
    if red or ratings:
        out = [f.rule for f in (red or ratings)]
        if ratings_make_red(findings) and len(rating_services(findings)) < 2:
            out += [f.rule for f in corroborating_findings(findings)]
    out = sorted(set(out))
    if agent_raise is not None:
        base = compute_verdict(findings, official=False, text_only=text_only)
        if _RANK[Verdict(agent_raise)] > _RANK[base]:  # the raise is part of what the verdict rests on
            out.append("agent_raise:%s" % Verdict(agent_raise).value)
    return out


def compute_verdict(findings: list, *, official: bool, text_only: bool,
                    agent_raise: "Verdict | None" = None) -> Verdict:
    if official:
        base = Verdict.OFFICIAL
    else:
        findings = list(findings)
        if red_findings(findings):
            base = Verdict.RED
        elif (rating_services(findings) or not text_only
              or any(not is_rating(f) and severity_of(f) == Severity.MEDIUM for f in findings)):
            base = Verdict.YELLOW
        else:
            base = Verdict.GREEN
    if agent_raise is not None:
        try:
            base = apply_raise(base, agent_raise)
        except ValueError:
            pass  # a request below the computed level is ignored, never applied
    return base
