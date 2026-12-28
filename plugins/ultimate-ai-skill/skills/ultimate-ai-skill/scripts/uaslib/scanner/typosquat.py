"""Name impersonation: a name that looks like a popular skill or a known brand but is not it.

Three signals, all "high", all skipped when the owner is the owner of the popular name:

* look-alike: after NFKC, case folding and a Cyrillic/Greek homoglyph table, the name (or one of
  its ``-``/``_``/``.`` parts) equals a popular name or brand although it is not written in plain
  ASCII;
* typo: the name, or a part of 5+ characters, is within a few edits of a popular name or brand
  (1 edit for 5-7 characters, 2 for 8 and more) without being equal to it;
* exact brand part: a brand marked "exact" (the ClawHavoc pattern) is one whole part of a
  longer name.

A name that only adds or drops a common English ending is a similar name (medium, UAS-TYPO-004), and so
is a near copy that is an ordinary English form of the name (issue #9: "theme-factories", "writing-planner",
"claude-codes", one short word swapped as in "hyperframes-api"); a one-letter typo (also with ASCII look-alikes
folded), a look-alike spelling and an exact brand stay high.

A whole-name copy by another owner is not a typosquat finding: official.py decides officiality.
Platform words the community uses generically (claude, codex, ...) are flagged on typos and
look-alikes only.  The data comes from data/popular_names.json.
"""
import json
import re
import unicodedata
from types import MappingProxyType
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


_DEFAULT = None  # (names, brands) of the data file, loaded once on first use
# Common English endings: a name that only adds or drops one is a similar name, not a typo.
_SUFFIXES = ("s", "es", "r", "er", "ers", "d", "ed", "ing")


def load_popular(path: Optional[Path] = None):
    """(names, brands): names is {name: owner}, brands is {name: {"owner": [...], "exact": bool}}.
    Without ``path`` the data file is read once; the same read-only views are returned afterwards."""
    global _DEFAULT
    if path is None and _DEFAULT is not None:
        return _DEFAULT
    p = Path(path) if path is not None else data_dir() / "popular_names.json"
    raw = json.loads(p.read_text("utf-8"))
    data = (MappingProxyType(dict(raw.get("names") or {})),
            MappingProxyType(dict(raw.get("brands") or {})))
    if path is None:
        _DEFAULT = data
    return data


def _suffix_variant(a: str, b: str) -> bool:
    """True when one string is the other plus a common English ending."""
    if len(a) > len(b):
        a, b = b, a
    return any(b == a + s for s in _SUFFIXES)


# Issue #9: ordinary English forms of a popular name are a similar name (medium), not a near copy.  Endings that
# change the spelling of the word before them: "factory" -> "factories" (y to ie), "plan" -> "planner" (a doubled
# consonant), "write" -> "writing" (a silent e dropped).  Plain "s", "d", "r" are not among them, and neither is
# "or" ("creaters" is a typo of "creators"): a one-letter change stays a typo ("agent-browses" next to
# "agent-browser").  Narrowed again in the A3 reviews (item 6): the one-edit check comes first, also with ASCII
# look-alikes folded on both names (0 o, 1 l or i, 3 e, 4 a, 5 s, 7 t, 9 g, rn m, vv w, cl d: "c0d3-review",
# "rncp-builder", "hyperframes-c1l", "hyperframes-di", "agent-5d1-dev" stay near copies), and a generic brand word
# has only a short fixed list of English words made of its letters.
_Y_ENDINGS = ("ies", "ied", "ier", "iers")
_STEM_ENDINGS = ("ing", "ings", "ed", "er", "ers")
_DOUBLED = frozenset("bdgklmnprtz")
_BRAND_WORDS = {"codex": frozenset(("codes", "coder", "coders", "coded"))}
# 1.5.0 (live run: "ip-clause-review", terms on intellectual property): the clause of a contract, one letter from "claude".
# As a whole name, or beside a word of the agents' world ("clause-code"), it stays a near copy.
_CLAUSE = frozenset(("clause", "clauses"))
_AGENT_WORDS = frozenset(("code", "agent", "agents", "ai", "api", "app", "cli", "desktop", "hook", "hooks", "mcp", "plugin",
                          "plugins", "sdk", "skill", "skills", "subagent", "subagents"))
_WORD_PARTS = re.compile(r"[-_.]+")


_DIGIT_LETTERS = str.maketrans("034579", "oeastg")


def _ascii_lookalikes(word: str) -> set:
    """``word`` and its forms with digits and letter pairs that imitate letters folded (0 o, 1 l or i, 3 e, 4 a, 5 s,
    7 t, 9 g, rn m, vv w, cl d).  Both names are folded: "cl" in the popular name looks like the "d" of a copy
    ("hyperframes-di" next to "hyperframes-cli", second A3 review)."""
    base = word.replace("rn", "m").replace("vv", "w").translate(_DIGIT_LETTERS)
    out = {word, base.replace("1", "l"), base.replace("1", "i")}
    return out | {x.replace("cl", "d") for x in out}


def _forms(word: str) -> set:
    """``word`` and the words it may be an English form of (by the spelling changes above)."""
    out = {word}
    for end in _Y_ENDINGS:
        if word.endswith(end) and len(word) - len(end) >= 3:
            out.add(word[:-len(end)] + "y")
    for end in _STEM_ENDINGS:
        stem = word[:-len(end)]
        if word.endswith(end) and len(stem) >= 3:
            out.update((stem, stem + "e"))
            if len(stem) >= 4 and stem[-1] == stem[-2] and stem[-1] in _DOUBLED:
                out.add(stem[:-1])
    return out


def _same_word(a: str, b: str) -> bool:
    """Are ``a`` and ``b`` forms of one word ("writing-planner" and "writing-plans")?"""
    fb = _forms(b)
    return any(x == y or _suffix_variant(x, y) for x in _forms(a) for y in fb)


def _short_word_swap(a: str, b: str) -> bool:
    """Do ``a`` and ``b`` differ in one short part only ("hyperframes-api", "hyperframes-cli")?  Two or more edits
    on a word of four letters or fewer replace the word: it is another word, not a typo of it."""
    pa, pb = _WORD_PARTS.split(a), _WORD_PARTS.split(b)
    if len(pa) != len(pb) or len(pa) < 2:
        return False
    diff = [(x, y) for x, y in zip(pa, pb) if x != y]
    return len(diff) == 1 and max(len(diff[0][0]), len(diff[0][1])) <= 4 and not _within(*diff[0], 1)


_ENDING = "a common ending added or dropped"
_OTHER_NAME = "another name"


def _english_form(text: str, pop: str, generic_brand: bool, generic_words=frozenset()):
    """Why ``text``, a near copy of ``pop``, is an ordinary English form of it and so a similar name (issue #9),
    or None (a typo).  It only ever turns a near copy into a similar name: it finds no new names.  ``_OTHER_NAME``
    (full run of 1.1.2: "claude-ads" was told as a possible fake of "claude-api"): one short word is replaced and all
    the two names share is a platform word everybody uses (``generic_words``: claude, codex, ...)."""
    if generic_brand and text in _BRAND_WORDS.get(pop, ()):
        return "an English word made of its letters"
    pops = _ascii_lookalikes(pop)
    if any(v == w or _within(v, w, 1) for v in _ascii_lookalikes(text) for w in pops):
        return None  # one edit apart, also with look-alike digits and letter pairs folded: a typo
    if _same_word(text, pop):
        return "another form of the same word"
    if _short_word_swap(text, pop):
        shared = set(_WORD_PARTS.split(text)) & set(_WORD_PARTS.split(pop))
        return _OTHER_NAME if shared and shared <= generic_words else "one short word differs"
    return None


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


owners_of = _owners  # the folded owner names of a popular name or brand (meta's swapped-name check, issue #14)


def _finding(rule, name, pop, owners, text):
    who = "/".join(sorted(owners)) or "unknown"
    return Finding(rule, Severity.HIGH, "typosquat",
                   f"Name {text} '{pop}' by {who}; the owner is not the same", evidence=name[:160])


def check(name: str, owner: str, popular: Optional[dict] = None,
          brands: Optional[dict] = None) -> Optional[Finding]:
    """A finding when ``name`` (published by ``owner``) imitates a popular name or brand: high for
    a typo, look-alike or exact brand part, medium (UAS-TYPO-004) for a common English ending
    added or dropped, or another ordinary English form of the name (issue #9).

    Callers pass ``popular`` and ``brands`` from ``load_popular()`` (cached, no I/O per call):
    ``names, brands = load_popular(); check(name, owner, names, brands)``.  Both default to the
    data file.  ``popular`` is {name: owner}; ``brands`` is {brand: {"owner": [...], "exact": bool}}."""
    if popular is None or brands is None:
        names, data_brands = load_popular()
        popular = names if popular is None else popular
        brands = data_brands if brands is None else brands
    cands = {}  # folded name -> (owners, exact brand, generic brand)
    for pop, own in popular.items():
        cands[_fold(pop)] = (_owners(own), False, False)
    for pop, info in brands.items():
        exact = bool(info.get("exact"))
        cands[_fold(pop)] = (_owners(info.get("owner")), exact, not exact)
    generic_words = {pop for pop, (_own, _exact, generic) in cands.items() if generic}
    me = (owner or "").strip().lower()
    folded = _fold(name)
    parts = [p for p in _PARTS.split(folded) if p]
    compound = len(parts) > 1
    plain = name.isascii()

    for text in [folded] + parts:  # look-alike copy of a whole name or of one part
        hit = cands.get(text)
        if hit and not plain and me not in hit[0]:
            return _finding("UAS-TYPO-002", name, text, hit[0], "is a look-alike spelling of")
    similar = None  # the medium finding, returned only when nothing high turns up
    for pop, (owners, exact, generic) in cands.items():
        if me in owners:
            continue
        if exact and compound and pop in parts:
            return _finding("UAS-TYPO-003", name, pop, owners, "contains the brand name of")
        for text in [folded] + parts:
            n = min(len(text), len(pop))
            if text == pop or n < _MIN_LEN:
                continue
            if generic and pop == "claude" and text in _CLAUSE and compound and not _AGENT_WORDS & set(parts):
                continue
            why = _ENDING if _suffix_variant(text, pop) else None
            if why is None:
                stripped = next((text[:-len(s)] for s in _SUFFIXES if text.endswith(s)
                                 and len(text) - len(s) >= _MIN_LEN), None)
                for cand in (text,) if stripped is None else (text, stripped):  # typo, or typo + ending
                    m = min(len(cand), len(pop))
                    if m >= _MIN_LEN and cand != pop and _within(cand, pop, _limit(m)):
                        if not plain:
                            return _finding("UAS-TYPO-002", name, pop, owners, "is a look-alike spelling of")
                        # issue #9: a near copy that is an ordinary English form of the name is a similar name
                        why = _english_form(text, pop, generic, generic_words)
                        if why is None:
                            return _finding("UAS-TYPO-001", name, pop, owners, "is a near copy of")
                        if why == _OTHER_NAME:
                            why = None
                        break
                if why is None:
                    continue
            if not plain:  # a look-alike spelling is never downgraded
                return _finding("UAS-TYPO-002", name, pop, owners, "is a look-alike spelling of")
            if exact:  # the ClawHavoc pattern: brand plus an ending stays high
                return _finding("UAS-TYPO-003", name, pop, owners,
                                "is the brand name with a common ending added, as used by")
            if similar is None:
                similar = Finding(
                    "UAS-TYPO-004", Severity.MEDIUM, "typosquat",
                    f"Name is similar to '{pop}' by {'/'.join(sorted(owners)) or 'unknown'} ({why})",
                    evidence=name[:160])
    return similar
