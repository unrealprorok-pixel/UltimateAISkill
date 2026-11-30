"""Verdict engine (spec 7.3). The scanner and the agent can only raise a verdict, never lower it."""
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


def compute_verdict(findings: list, *, official: bool, text_only: bool,
                    agent_raise: "Verdict | None" = None) -> Verdict:
    if official:
        base = Verdict.OFFICIAL
    else:
        severities = set()
        for f in findings:
            try:
                severities.add(Severity(f.severity))
            except ValueError:
                severities.add(Severity.CRITICAL)  # fail closed: an unknown severity is never ignored
        if severities & {Severity.HIGH, Severity.CRITICAL}:
            base = Verdict.RED
        elif Severity.MEDIUM in severities or not text_only:
            base = Verdict.YELLOW
        else:
            base = Verdict.GREEN
    if agent_raise is not None:
        try:
            base = apply_raise(base, agent_raise)
        except ValueError:
            pass  # a request below the computed level is ignored, never applied
    return base
