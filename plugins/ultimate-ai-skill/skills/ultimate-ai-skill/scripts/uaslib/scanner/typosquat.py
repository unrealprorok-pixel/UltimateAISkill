"""Name impersonation: a name that looks like a popular skill or a known brand but is not it.

Three signals, all "high", all skipped when the owner is the owner of the popular name:

* look-alike: after NFKC, case folding and a Cyrillic/Greek homoglyph table, the name (or one of
  its ``-``/``_``/``.`` parts) equals a popular name or brand although it is not written in plain
  ASCII;
* typo: the name, or a part of 5+ characters, is within a few edits of a popular name or brand
  (1 edit for 5-7 characters, 2 for 8 and more) without being equal to it;
* exact brand part: a brand marked "exact" (the ClawHavoc pattern) is one whole part of a
  longer name.

A whole-name copy by another owner is not a typosquat finding: official.py decides officiality.
Platform words the community uses generically (claude, codex, ...) are flagged on typos and
look-alikes only.  The data comes from data/popular_names.json.
"""
import json
import re
import unicodedata
from pathlib import Path
from typing import Optional

from ..models import Finding, Severity
from ..paths import data_dir

_MIN_LEN = 5  # shorter names and parts are never compared by distance
_PARTS = re.compile(r"[-_.]+")
# Look-alike letters (lower case, written as escapes): Cyrillic and Greek to Latin.
_FOLD = {ord(k): v for k, v in zip(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u04bb\u0501\u051b\u051d\u04af"
    "\u043a\u043c\u043d\u0442\u0131"
    "\u03b1\u03bf\u03bd\u03c1\u03b9\u03ba\u03c5\u03c7\u03f2",
    "aeopcyxijshdqwy" "kmht" "i" "aovpikuxc")}


def load_popular(path: Optional[Path] = None):
    """(names, brands): names is {name: owner}, brands is {name: {"owner": [...], "exact": bool}}."""
    p = Path(path) if path is not None else data_dir() / "popular_names.json"
    raw = json.loads(p.read_text("utf-8"))
    return dict(raw.get("names") or {}), dict(raw.get("brands") or {})


def _fold(name: str) -> str:
    return unicodedata.normalize("NFKC", name).casefold().translate(_FOLD)


def _limit(n: int) -> int:
    return 1 if n < 8 else 2


def _within(a: str, b: str, limit: int) -> bool:
    """Optimal string alignment (Damerau-Levenshtein) distance <= limit, with an early exit."""
    if abs(len(a) - len(b)) > limit:
        return False
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                v = min(v, prev2[j - 2] + 1)
            cur[j] = v
        if min(cur) > limit:
            return False
        prev2, prev = prev, cur
    return prev[-1] <= limit


def _owners(value) -> set:
    items = [value] if isinstance(value, str) else (value or [])
    return {str(o).strip().lower() for o in items}


def _finding(rule, name, pop, owners, text):
    who = "/".join(sorted(owners)) or "unknown"
    return Finding(rule, Severity.HIGH, "typosquat",
                   f"Name {text} '{pop}' by {who}; the owner is not the same", evidence=name[:160])


def check(name: str, owner: str, popular: dict, brands: Optional[dict] = None) -> Optional[Finding]:
    """A high finding when ``name`` (published by ``owner``) imitates a popular name or brand.

    ``popular`` is {name: owner}; ``brands`` is {brand: {"owner": [...], "exact": bool}} and is
    loaded from the data file when omitted."""
    if brands is None:
        brands = load_popular()[1]
    cands = {}  # folded name -> (owners, exact brand)
    for pop, own in popular.items():
        cands[_fold(pop)] = (_owners(own), False)
    for pop, info in brands.items():
        cands[_fold(pop)] = (_owners(info.get("owner")), bool(info.get("exact")))
    me = (owner or "").strip().lower()
    folded = _fold(name)
    parts = [p for p in _PARTS.split(folded) if p]
    compound = len(parts) > 1
    plain = name.isascii()

    for text in [folded] + parts:  # look-alike copy of a whole name or of one part
        hit = cands.get(text)
        if hit and not plain and me not in hit[0]:
            return _finding("UAS-TYPO-002", name, text, hit[0], "is a look-alike spelling of")
    for pop, (owners, exact) in cands.items():
        if me in owners:
            continue
        if exact and compound and pop in parts:
            return _finding("UAS-TYPO-003", name, pop, owners, "contains the brand name of")
        for text in [folded] + parts:
            n = min(len(text), len(pop))
            if text != pop and n >= _MIN_LEN and _within(text, pop, _limit(n)):
                return _finding("UAS-TYPO-001", name, pop, owners, "is a near copy of")
    return None
