"""The popularity floor of a list (rulings R49, R50): which candidates are "proven".

A soft floor: a candidate that is not proven is not dropped, only moved out of the list into ``unproven``
(the agent offers to show those).  An official candidate is always proven.  Any other one is proven when
ANY of these holds:

* at least PROVEN_MIN_INSTALLS installs (from any source; after the merge, the largest count seen);
* at least PROVEN_MIN_STARS stars of its own repository -- the stars of a collection of other people's
  skills (a community marketplace or a curated list of data/sources.json, ``verdict.is_aggregator``) say
  nothing about one skill in it and never count;
* at least one curated-list entry (``flags.curated``, set only from our own map).

Reviews are not part of it (too slow to collect for every candidate).  The stars of a candidate's own
repository may not be known at search time (a marketplace entry, a skills.sh entry); then the candidate is
"unknown" (``None``) and the quick check, which reads the repository, settles it.  Still unknown means not
proven.  Nothing here is read from the candidate's text: only counts from the sources and our own lists.
"""
from .verdict import is_aggregator

PROVEN_MIN_INSTALLS = 20
PROVEN_MIN_STARS = 5


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def proven(*, installs=None, stars=None, owner="", repo="", curated=False, official=False):
    """True (proven), False (not proven) or None (not known yet: the stars of its own repository are unknown,
    and the quick check can settle it)."""
    if official:
        return True
    n = _count(installs)
    if (n is not None and n >= PROVEN_MIN_INSTALLS) or curated:
        return True
    if not (isinstance(owner, str) and isinstance(repo, str) and owner and repo) or is_aggregator(owner, repo):
        return False  # no repository of its own whose stars could count
    s = _count(stars)
    if s is None:
        return None
    return s >= PROVEN_MIN_STARS


def of_candidate(c):
    """``proven`` of a search candidate, from its merged counts, flags and official status."""
    owner, _sep, repo = c.repo.partition("/") if isinstance(c.repo, str) else ("", "", "")
    flags = c.flags if isinstance(c.flags, dict) else {}
    curated = isinstance(flags.get("curated"), list) and bool(flags["curated"])
    return proven(installs=c.installs, stars=c.stars, owner=owner, repo=repo, curated=curated,
                  official=c.official is True)
