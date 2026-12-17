"""Matching a search phrase against a candidate's text by meaning (R32), standard library only.

Text is cut into words (separators, ``camelCase``), lowercased (``ё`` read as ``е``) and reduced by a
small stemmer (``tests``/``testing``/``tested`` -> ``test``; common Russian endings). A word of the
phrase also matches the other words of its group in ``data/synonyms.json`` (English and Russian),
with less weight than itself. Every word of the phrase must match somewhere (filler words such as
"for" or "skill" are skipped). Fields weigh name > keywords (tags, topics, categories) > repository >
description. The result says which fields matched, so the agent can judge the meaning itself.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from ..paths import data_dir

# Fields a match can name. "readme" and "source": the source's own search found it in text we do not have.
FIELDS = ("name", "keywords", "repo", "description", "readme", "source")
FIELD_WEIGHTS = {"name": 3.0, "keywords": 2.0, "repo": 1.5, "description": 1.0}
SYNONYM_FACTOR = 0.6  # a hit through the synonym table counts less than the word itself
PHRASE_BONUS = 2.0  # every word of a several-word phrase, in order, in the name
MAX_WORDS = 8
MAX_FIELD_CHARS = 4000
MAX_TOKENS = 600
MAX_GROUPS, MAX_TERMS, MAX_TERM_LEN = 300, 60, 40
SYNONYMS_MAX_BYTES = 1_000_000

# lower then upper, or an upper run before upper+lower; Latin and Cyrillic letters (kept as separate
# literals: our own scanner reports a word that mixes alphabets)
_LOWER = "a-z" + "а-яё"
_UPPER = "A-Z" + "А-ЯЁ"
_CAMEL = re.compile("(?<=[%s])(?=[%s])|(?<=[%s])(?=[%s][%s])" % (_LOWER, _UPPER, _UPPER, _UPPER, _LOWER))
_WORD = re.compile(r"[^\W_]+")
STOPWORDS = frozenset({
    "a", "an", "the", "and", "or", "for", "to", "of", "in", "on", "with", "by", "from", "at", "as", "is", "are",
    "my", "your", "me", "i", "it", "this", "that", "into", "via", "using", "use", "skill", "skills", "plugin",
    "plugins", "claude", "codex",
    "и", "в", "во", "на", "с", "со", "для", "по", "из", "к", "о", "об", "от", "до", "за", "как", "что", "это",
    "мне", "мой", "скилл", "скиллы", "скилла", "навык", "навыки", "плагин", "плагины", "плагина",
})
# Words the stemmer leaves whole: the ending is part of the root, so stripping it would meet an unrelated
# word (docker/dock, poster/post, news/new, letter/let; почти/почта).
STEM_EXCEPTIONS = frozenset({
    "news", "series", "species", "docker", "twitter", "flutter", "jupyter", "hammer", "poster", "banner",
    "corner", "letter", "matter", "better", "butter", "number", "member", "master", "border", "summer",
    "почти",
})
MIN_STEM = 4  # -ing, -ed, -er come off only when at least this much is left (string stays string)
# Short roots that MIN_STEM would split from their own forms: the whole family gets one stem.
STEM_MAP = dict.fromkeys(("make", "maker", "making"), "mak") | dict.fromkeys(("code", "coder", "coding", "coded"), "cod")
_RU_ENDINGS = tuple(sorted((
    "иями", "ями", "ами", "ией", "иям", "иях", "ого", "его", "ому", "ему", "ыми", "ими", "ать", "ять", "ить",
    "еть", "ия", "ии", "ию", "ие", "ий", "ая", "яя", "ое", "ее", "ые", "ой", "ей", "ом", "ем", "ам", "ям",
    "ах", "ях", "ов", "ев", "ую", "юю", "ть", "а", "я", "о", "е", "ы", "и", "у", "ю", "ь", "й"),
    key=len, reverse=True))


def _norm(text: str) -> str:
    return text.lower().replace("ё", "е")


def tokens(text) -> list[str]:
    """The words of ``text``: split at separators and ``camelCase``, lowercased, ``ё`` as ``е``."""
    if not isinstance(text, str):
        return []
    return _WORD.findall(_norm(_CAMEL.sub(" ", text[:MAX_FIELD_CHARS])))[:MAX_TOKENS]


def stem(word: str) -> str:
    """A light stem, the same for the usual forms of one word (both the phrase and the text use it).
    English: one plural ending, then -ing / -ed / -er repeatedly (filtering -> filter -> filt, the same
    stem as filter) while ``MIN_STEM`` letters remain, then a final -e. ``STEM_EXCEPTIONS`` stay whole."""
    w = word
    if len(w) <= 3 or w in STEM_EXCEPTIONS:
        return w
    if w.isascii():
        if not w.isalpha():
            return w
        if w.endswith("ies") and len(w) > 4:
            w = w[:-3] + "y"
        elif w.endswith(("sses", "xes", "ches", "shes", "zes")):
            w = w[:-2]
        elif w.endswith("s") and not w.endswith(("ss", "us", "is")):
            w = w[:-1]
        if w in STEM_EXCEPTIONS:  # dockers -> docker
            return w
        if w in STEM_MAP:  # makers -> maker -> mak
            return STEM_MAP[w]
        stripped = True
        while stripped:
            stripped = False
            for suffix in ("ing", "ed", "er"):
                if w.endswith(suffix) and len(w) - len(suffix) >= MIN_STEM:
                    w = w[:-len(suffix)]
                    if w in STEM_EXCEPTIONS:  # lettering -> letter, never let
                        return w
                    if w[-1] == w[-2] and w[-1] not in "lsz":
                        w = w[:-1]  # running -> run
                    stripped = True
                    break
        if w.endswith("e") and len(w) > 4:
            w = w[:-1]
        return w
    if len(w) > 4 and all("а" <= c <= "я" for c in w):
        for end in _RU_ENDINGS:
            if w.endswith(end) and len(w) - len(end) >= 3:
                return w[:-len(end)]
    return w


def _probe(s: str) -> str:
    """A piece of ``s`` that every word with the stem ``s`` contains (``library`` <- ``libraries``)."""
    return s[:-1] if s.endswith("y") and len(s) > 2 else s


# ---- synonyms --------------------------------------------------------------------------------------
class Synonyms:
    """stem -> the stems of the other words of its groups."""

    def __init__(self, index: dict[str, frozenset[str]] | None = None):
        self.index = index or {}

    def __len__(self) -> int:
        return len(self.index)

    def of(self, s: str) -> frozenset[str]:
        return self.index.get(s, frozenset())


def load_synonyms(path: Path | None = None) -> Synonyms:
    """The synonym groups of ``data/synonyms.json``. A missing or broken file gives no synonyms (the search
    still works, by the words themselves); a bad group or term is skipped."""
    try:
        file = Path(path) if path is not None else data_dir() / "synonyms.json"
        raw = file.read_bytes()[:SYNONYMS_MAX_BYTES + 1]
        doc = json.loads(raw.decode("utf-8-sig")) if len(raw) <= SYNONYMS_MAX_BYTES else None
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return Synonyms()
    groups = doc.get("groups") if isinstance(doc, dict) else None
    index: dict[str, set[str]] = {}
    for group in groups[:MAX_GROUPS] if isinstance(groups, list) else []:
        if not isinstance(group, dict):
            continue
        terms = []
        for key in ("en", "ru"):
            values = group.get(key, [])
            if not isinstance(values, list):
                terms = []
                break
            for v in values[:MAX_TERMS]:
                words = tokens(v) if isinstance(v, str) and len(v) <= MAX_TERM_LEN else []
                if len(words) == 1:
                    terms.append(stem(words[0]))
        stems = set(terms)
        if len(stems) < 2:
            continue
        for s in stems:
            index.setdefault(s, set()).update(stems - {s})
    return Synonyms({k: frozenset(v) for k, v in index.items()})


_DEFAULT: list[Synonyms] = []


def default_synonyms() -> Synonyms:
    if not _DEFAULT:
        _DEFAULT.append(load_synonyms())
    return _DEFAULT[0]


# ---- matching --------------------------------------------------------------------------------------
@dataclass
class Query:
    text: str
    words: list[tuple[str, frozenset[str]]]  # (stem, synonym stems)
    probes: list[tuple[str, ...]]  # per word: pieces of which one must occur in the text


def prepare(query, synonyms: Synonyms | None = None) -> Query | None:
    """The phrase ready for matching; None when it has no words."""
    words = tokens(query)[:MAX_WORDS * 2] if isinstance(query, str) else []
    content = [w for w in words if w not in STOPWORDS] or words  # only filler words: keep them
    stems = list(dict.fromkeys(stem(w) for w in content))[:MAX_WORDS]
    if not stems:
        return None
    syn = synonyms if synonyms is not None else default_synonyms()
    pairs = [(s, syn.of(s)) for s in stems]
    probes = [tuple({_probe(x) for x in (s, *other)}) for s, other in pairs]
    return Query(query, pairs, probes)


def _text(value) -> str:
    if isinstance(value, (list, tuple)):
        return " ".join(v for v in value[:50] if isinstance(v, str))
    return value if isinstance(value, str) else ""


def _values(query: Query, fields: dict) -> "tuple[dict, list[dict]] | None":
    """``(stems of each field, [{field: value} for each word of the phrase]])``: a word's value in a field is the
    field's weight, ``SYNONYM_FACTOR`` of it through a synonym, 0 when absent; None when some word is nowhere."""
    texts = {f: _text(fields.get(f))[:MAX_FIELD_CHARS] for f in FIELD_WEIGHTS}
    texts = {f: t for f, t in texts.items() if t}
    low = _norm(" ".join(texts.values()))
    if not all(any(p in low for p in probes) for probes in query.probes):
        return None  # cheap: a word that is nowhere, not even as a piece of a longer word
    stems = {f: [stem(w) for w in tokens(t)] for f, t in texts.items()}
    sets = {f: set(v) for f, v in stems.items()}
    rows = []
    for s, others in query.words:
        row = {f: FIELD_WEIGHTS[f] if s in have else FIELD_WEIGHTS[f] * SYNONYM_FACTOR if others & have else 0.0
               for f, have in sets.items()}
        if not any(row.values()):
            return None
        rows.append(row)
    return stems, rows


def _held(rows: list) -> dict:
    """{field: its value for the phrase} for every field that holds every word of it: its weakest word."""
    out = {}
    for f in FIELD_WEIGHTS:
        values = [row.get(f, 0.0) for row in rows]
        if values and all(values):
            out[f] = min(values)
    return out


def match(query: Query | None, fields: dict) -> tuple[float, list[str]]:
    """``(points, matched fields)``; ``(0.0, [])`` unless every word of the phrase matches somewhere.

    ``fields`` maps ``name``, ``keywords``, ``repo`` and ``description`` to text (or a list of texts).
    Per word the best field counts (a synonym at ``SYNONYM_FACTOR``); the whole phrase in the name, in
    order, adds ``PHRASE_BONUS``. The matched fields are the fields that hold every word of the phrase; when
    no one field holds them all, the field of the weakest word's best (DeepSeek Harness test of 0.3.4: "code
    graph" was a name match of graph-flow-gnn, with only "graph" in its name)."""
    if query is None:
        return 0.0, []
    got = _values(query, fields)
    if got is None:
        return 0.0, []
    stems, rows = got
    points = sum(max(row.values()) for row in rows)
    want = [s for s, _o in query.words]
    name = stems.get("name", [])
    if len(want) > 1 and any(name[i:i + len(want)] == want for i in range(len(name) - len(want) + 1)):
        points += PHRASE_BONUS
    held = _held(rows)
    if held:
        return points, [f for f in FIELD_WEIGHTS if f in held]
    weakest = min(rows, key=lambda row: max(row.values()))
    return points, [max(FIELD_WEIGHTS, key=lambda f: (weakest.get(f, 0.0), -list(FIELD_WEIGHTS).index(f)))]


def strength(query: Query | None, fields: dict) -> float:
    """How strongly the phrase matches, from 0 to 1: the value of the best field that holds all its words,
    relative to the name's weight (a name 1, a synonym in the name 0.6, the description 1/3); words spread over
    several fields count as the weakest of them; 0 when some word is nowhere."""
    if query is None:
        return 0.0
    got = _values(query, fields)
    if got is None:
        return 0.0
    rows = got[1]
    held = _held(rows)
    best = max(held.values()) if held else min(max(row.values()) for row in rows)
    return best / FIELD_WEIGHTS["name"]
