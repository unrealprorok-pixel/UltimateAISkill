"""Anti-evasion layer of the static scanner.

* ``reveal``: invisible, bidirectional, tag and variation characters become ``\\u{XXXX}``.
* ``clean``: the text the rules see -- invisible characters dropped, combining marks folded,
  compatibility forms (fullwidth, mathematical letters, ligatures, odd spaces) normalized as by
  NFKC, and look-alike letters inside a mixed-script word replaced by the letters they imitate.
  It returns a map back to offsets in the original text, so line numbers and evidence stay right.
* ``unicode_findings``: hidden characters and mixed-script words (``hidden_text``).
* ``padding_findings``: mass blank lines and whitespace padding (``evasion``).
* ``decode_blobs`` / ``iter_blobs``: base64, hex and escaped-hex blocks are decoded (gzip, zlib,
  bzip2 and xz layers are unpacked) with a depth limit and a byte budget, so the decoded text can
  go through the same rules.  ``iter_blobs`` also yields the text spelled by runs of Unicode tag
  characters (kind ``"tags"``) and of variation selectors used as bytes (kind ``"selectors"``).

SELF-SCAN SAFETY: every special character in this file is written as an escape sequence.
"""
import base64
import binascii
import re
import unicodedata
import zlib
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from itertools import accumulate
from operator import sub

from ..models import Finding, Severity
from .files import has_binary_signature

try:  # optional in minimal Python builds
    import bz2
except ImportError:  # pragma: no cover
    bz2 = None
try:
    import lzma
except ImportError:  # pragma: no cover
    lzma = None

EVIDENCE_MAX = 160
MAX_PER_RULE = 20
H, M = Severity.HIGH, Severity.MEDIUM

# ---- character classes (regex class bodies) ---------------------------------
_ZW = "\u200b\u200c\u200d\u2060-\u2064\ufeff\u180e\u034f\u206a-\u206f"
_BIDI = "\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c"
_TAG = "\U000e0000-\U000e007f"
_VS = "\ufe00-\ufe0f\U000e0100-\U000e01ef"
_CTRL = "\x00-\x08\x0e-\x1f\x7f-\x9f"
_FILLER = "\u115f\u1160\u3164\uffa0"
# dropped before rule matching (the soft hyphen too: it only breaks words)
_STRIP = _ZW + _BIDI + _TAG + _VS + "\u00ad"
# shown as \u{XXXX} by reveal(): the above plus other format characters, line/paragraph
# separators and private-use characters
_OTHER_CF = ("\u0600-\u0605\u06dd\u070f\u0890\u0891\u08e2\ufff9-\ufffb\u2028\u2029"
             "\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
             "\ue000-\uf8ff\U000f0000-\U000ffffd\U00100000-\U0010fffd\x0b\x0c")
_REVEAL_RE = re.compile("\r(?!\n)|[" + _TAG + "]+|[" + _STRIP + _CTRL + _FILLER + _OTHER_CF + "]")
_STRIP_RUN = re.compile("([" + _STRIP + "]+)")
_STRIP_ONE = re.compile("[" + _STRIP + "]")
_RTL_RE = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
# Korean text is recognised by its syllables (the filler letters sit in the jamo blocks)
_HANGUL_RE = re.compile("[\uac00-\ud7af]")
_FLAG_TAGS = re.compile("[\U000e0061-\U000e007a\U000e0030-\U000e0039]{2,7}\U000e007f")


def _is_emoji(ch):
    cp = ord(ch)
    return (0x1F000 <= cp <= 0x1FAFF or 0x2190 <= cp <= 0x21FF or 0x2300 <= cp <= 0x23FF
            or 0x2460 <= cp <= 0x27BF or 0x2900 <= cp <= 0x297F or 0x2B00 <= cp <= 0x2BFF
            or cp in (0xA9, 0xAE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x3297, 0x3299))


def _is_cjk_or_math(ch):
    cp = ord(ch)
    return (0x3400 <= cp <= 0x4DBF or 0x4E00 <= cp <= 0x9FFF or 0xF900 <= cp <= 0xFAFF
            or 0x20000 <= cp <= 0x3FFFF or 0x2200 <= cp <= 0x22FF or 0x2A00 <= cp <= 0x2AFF)


def _is_complex_letter(ch):
    """A letter of a script that uses joiners (Arabic, Indic, ...), not Latin/Cyrillic/Greek."""
    return bool(ch) and 0x0590 <= ord(ch) < 0x1E00 and unicodedata.category(ch)[0] in "LM"


def _is_sea_letter(ch):
    cp = ord(ch) if ch else 0
    return 0x0E00 <= cp <= 0x0EFF or 0x1000 <= cp <= 0x109F or 0x1780 <= cp <= 0x17FF


def _benign(s, i, j, rtl=False, hangul=False):
    """True when the run s[i:j] of special characters is ordinary text, not hiding anything."""
    run = s[i:j]
    prev = s[i - 1] if i > 0 else ""
    nxt = s[j] if j < len(s) else ""
    c = run[0]
    if len(run) == 1:
        if c in "\ufe0e\ufe0f":
            if prev and _is_emoji(prev):
                return True
            if prev and prev in "0123456789#*" and nxt == "\u20e3":
                return True  # keycap
        if "\ufe00" <= c <= "\ufe0f" or "\U000e0100" <= c <= "\U000e01ef":
            return bool(prev) and _is_cjk_or_math(prev)
        if c == "\u200d":
            if prev and nxt and _is_emoji(nxt) and (_is_emoji(prev) or prev == "\ufe0f"):
                return True  # emoji ZWJ sequence
            return _is_complex_letter(prev) and _is_complex_letter(nxt)
        if c == "\u200c":
            return _is_complex_letter(prev) and _is_complex_letter(nxt)
        if c == "\ufeff":
            return i == 0
        if c == "\u200b":  # the word separator of Thai, Lao, Khmer and Burmese text
            return _is_sea_letter(prev) and _is_sea_letter(nxt)
    if c in "\u200e\u200f\u061c" and all(x in "\u200e\u200f\u061c" for x in run):
        return rtl
    if "\U000e0000" <= c <= "\U000e007f":
        return prev == "\U0001F3F4" and bool(_FLAG_TAGS.fullmatch(run))
    if c in _FILLER:
        return hangul
    return False


def reveal(text):
    """Show invisible, bidi, tag, variation and control characters as \\u{XXXX}.

    Tabs, line breaks (LF and CRLF) and an emoji's own variation selector stay as they are."""
    if text.isascii() and text.isprintable():
        return text

    def one(m):
        i, j = m.span()
        if _benign(text, i, j):
            return m.group()
        return "".join("\\u{%04X}" % ord(ch) for ch in m.group())
    return _REVEAL_RE.sub(one, text)


_WS_RUN = re.compile(r"\s{2,}")


def _squeeze(s):
    return _WS_RUN.sub(" ", reveal(s)).strip()


def make_evidence(text, start, end):
    """The matched line, windowed around the match, invisible characters shown.

    A long line is shown from just before the match with whitespace runs folded; when the
    match runs past that window (padding inside it), the end of the match is shown too."""
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", start)
    le = len(text) if le < 0 else le
    if le > ls and text[le - 1] == "\r":
        le -= 1
    if le - ls <= EVIDENCE_MAX:
        shown = reveal(text[ls:le].strip())
    else:
        lo = max(ls, start - 30)
        hi = min(le, lo + 400)
        shown = _squeeze(text[lo:hi])
        end = min(end, le)
        if end > hi:
            tail = _squeeze(text[max(hi, end - 60):end])
            shown = shown[:max(20, EVIDENCE_MAX - 8 - len(tail))] + " ... " + tail
        shown = ("..." if lo > ls else "") + shown
    if len(shown) > EVIDENCE_MAX:
        shown = shown[:EVIDENCE_MAX - 3] + "..."
    return shown


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


# ---- clean(): the text the rules see ----------------------------------------
def _splice(text, pattern, repl=None):
    """Replace every run matched by ``pattern`` (one capturing group) with ``repl(run)``, or
    delete the runs when ``repl`` is None.  The bookkeeping is done with map/accumulate so a
    text with a million runs stays fast.

    Returns (new_text, map new offset -> original offset), or (text, None) if nothing changed."""
    pieces = pattern.split(text)
    if len(pieces) == 1:
        return text, None
    runs = pieces[1::2]
    ends = list(accumulate(map(len, pieces)))
    run_start, run_end = ends[0:-1:2], ends[1::2]
    if repl is None:
        new_len = None
        removed = accumulate(map(len, runs), initial=0)
        new_text = "".join(pieces[0::2])
    else:
        new = list(map(repl, runs))
        if new == runs:
            return text, None
        new_len = list(map(len, new))
        removed = accumulate(map(sub, map(len, runs), new_len), initial=0)
        pieces[1::2] = new
        new_text = "".join(pieces)
    new_start = list(map(sub, run_start, removed))

    def omap(p):
        k = bisect_right(new_start, p) - 1
        if k < 0:
            return p
        d = p - new_start[k]
        n = new_len[k] if new_len is not None else 0
        if d < n:
            return run_start[k] + min(d, run_end[k] - run_start[k] - 1)
        return run_end[k] + d - n
    return new_text, omap


_MARKS = "\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f"
_MARK_SEQ = re.compile("([^\n" + _MARKS + "]?[" + _MARKS + "]+)")
_MARK_RE = re.compile("[" + _MARKS + "]")
_DROP_MARKS = re.compile("[" + _MARKS + "]+")


def _compose(seq):
    return _DROP_MARKS.sub("", unicodedata.normalize("NFC", seq))


_ONE_CACHE = {}


def _single_form(ch):
    """The one character the rules should see for ``ch`` (NFKC, then diacritics dropped from
    Latin letters), or a multi-letter ASCII string for ligatures and the like, or None."""
    if ch in _ONE_CACHE:
        return _ONE_CACHE[ch]
    out = None
    nf = unicodedata.normalize("NFKC", ch)
    if nf != ch:
        if len(nf) == 1:
            out = nf
        elif nf.isascii() and nf.isalnum() and len(nf) <= 3:
            out = nf
    base = out if out is not None and len(out) == 1 else ch
    cp = ord(base)
    if 0xC0 <= cp <= 0x24F or 0x1E00 <= cp <= 0x1EFF:
        d = unicodedata.normalize("NFKD", base)[:1]
        if d.isascii() and d.isalpha():
            out = d
    if ch == "\u0131":
        out = "i"
    if out == ch:
        out = None
    _ONE_CACHE[ch] = out
    return out


_MAX_GROWTH = 1_000_000


def _compat(text):
    """NFKC-style folding: one-to-one forms by translate(), multi-letter forms by splicing."""
    table, multi = {}, {}
    for ch in chars_of(text):
        if ch < "\x80":
            continue
        form = _single_form(ch)
        if form is None:
            continue
        if len(form) == 1:
            table[ord(ch)] = form
        else:
            multi[ch] = form
    if table:
        text = text.translate(table)
    if not multi:
        return text, None
    growth = sum(text.count(ch) * (len(f) - 1) for ch, f in multi.items())
    if growth > _MAX_GROWTH:
        return text, None
    pat = re.compile("([" + "".join(re.escape(c) for c in multi) + "]+)")
    table = {ord(c): f for c, f in multi.items()}
    return _splice(text, pat, lambda run: run.translate(table))


def _compose_maps(maps):
    maps = [m for m in maps if m is not None]
    if not maps:
        return None
    if len(maps) == 1:
        return maps[0]

    def omap(p):
        for m in reversed(maps):
            p = m(p)
        return p
    return omap


def chars_of(text):
    """The set of distinct characters of ``text`` (cached for the last text, by identity)."""
    if _CHARS_CACHE[0] is not text:
        _CHARS_CACHE[:] = [text, frozenset(text)]
    return _CHARS_CACHE[1]


_CHARS_CACHE = [None, None]


def _any_in(chars, pattern):
    """Does any of ``chars`` match the one-character class ``pattern``?"""
    return any(pattern.match(c) for c in chars if c >= "\x7f" or c < " ")


def clean(text):
    """(text for rule matching, map to original offsets or None)."""
    if text.isascii():
        return text, None
    maps = []
    chars = chars_of(text)
    if _any_in(chars, _STRIP_ONE):
        text, m = _splice(text, _STRIP_RUN)
        maps.append(m)
        chars = chars_of(text)
    if not text.isascii():
        if _any_in(chars, _MARK_RE):
            text, m = _splice(text, _MARK_SEQ, _compose)
            maps.append(m)
        text, m = _compat(text)
        maps.append(m)
        if not text.isascii():
            text = _fold_lookalikes(text)
    return text, _compose_maps(maps)


# ---- mixed scripts and look-alike letters -------------------------------------
_LAT = "A-Za-z\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024f\u1e00-\u1eff"
_CYR = "\u0400-\u052f\u1c80-\u1c8f\u2de0-\u2dff\ua640-\ua69f"
_GRK = "\u0370-\u03ff\u1f00-\u1fff"
_WIDE = "\uff21-\uff3a\uff41-\uff5a\U0001d400-\U0001d7ff"
# Two letters of different scripts side by side (marks or invisible characters may sit between).
_GAP = "[" + _MARKS + _STRIP + "]{0,8}"
_MIX_RE = re.compile(
    "[" + _LAT + "]" + _GAP + "[" + _CYR + _GRK + "]|[" + _CYR + _GRK + "]" + _GAP + "[" + _LAT
    + "]|[A-Za-z]" + _GAP + "[" + _WIDE + "]|[" + _WIDE + "]" + _GAP + "[A-Za-z]")
_WORD_RUN = re.compile("(?:[^\\W\\d_]|[" + _MARKS + _STRIP + "]){0,64}")


def _script_table():
    """translate() table: every letter of a script becomes one marker character."""
    table = {}
    for body, mark in ((_LAT, "\x01"), (_CYR, "\x02"), (_GRK, "\x03"), (_WIDE, "\x04")):
        for part in re.findall(r".-.|.", body, re.DOTALL):
            lo, hi = (part[0], part[2]) if len(part) == 3 else (part, part)
            for cp in range(ord(lo), ord(hi) + 1):
                table.setdefault(cp, mark)
    return table


_SCRIPT_OF = _script_table()
# Look-alike letters (a subset of the Unicode confusables), written as escapes.
_CYR_TO_LAT = dict(zip(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u04bb\u0501\u051b\u051d\u04af\u04cf"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0423\u0406\u0408\u0405\u04ae\u04ba"
    "\u051a\u051c\u04c0",
    "aeopcyxijshdqwyl" "ABEKMHOPCTXYIJSYH" "QWI"))
_GRK_TO_LAT = dict(zip(
    "\u03b1\u03bf\u03bd\u03c1\u03b9\u03ba\u03c5\u03c7\u03f2\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c"
    "\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
    "aovpikuxc" "ABEZHIKMNOPTYX"))
_LAT_TO_CYR = dict(zip("aeopcyxABEKMHOPCTXY",
                       "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0410\u0412\u0415\u041a\u041c\u041d"
                       "\u041e\u0420\u0421\u0422\u0425\u0423"))
# "JSON" or "PDF" + a Russian case ending written without a hyphen: ordinary Russian writing
_ABBR_SUFFIX = re.compile("[A-Z0-9]{2,}[\u0430-\u044f\u0451]{1,5}")
_TO_LAT = {ord(k): v for k, v in {**_CYR_TO_LAT, **_GRK_TO_LAT}.items()}
_TO_CYR = {ord(k): v for k, v in _LAT_TO_CYR.items()}
# Words looked at per text; a text with more mixed-script spots than this is itself a finding.
_MAX_SPANS = 5000


def _word_span(text, i, j):
    """Expand [i, j) to the surrounding run of letters, marks and invisible characters
    (at most 64 characters each way)."""
    left = _WORD_RUN.match(text[max(0, i - 64):i][::-1]).end()
    right = _WORD_RUN.match(text, j, min(len(text), j + 64)).end()
    return i - left, right


def _scripts(word):
    marks = word.translate(_SCRIPT_OF)
    return marks.count("\x01"), marks.count("\x02"), marks.count("\x03"), marks.count("\x04")


def _lookalike_fix(word):
    """For a mixed-script word: the word with imitating letters replaced, or None if the
    word is not deceptive (no letter of the minority script imitates the majority script).
    Invisible characters inside the word are ignored (and dropped from the result)."""
    word = _STRIP_RUN.sub("", word)
    if _ABBR_SUFFIX.fullmatch(word):
        return None
    lat, cyr, grk, wide = _scripts(word)
    if wide and lat:
        return word  # fullwidth/mathematical letters inside an ASCII word
    if lat >= cyr and lat >= grk:
        fixed = word.translate(_TO_LAT)
    elif cyr >= grk:
        fixed = word.translate(_TO_CYR)
    else:
        return None
    return fixed if fixed != word else None


def mixed_words(text):
    """[(start, end, fixed_word)] for deceptive mixed-script words.

    The last result is cached by identity: clean() and unicode_findings() usually get the
    very same string object, and the pass is the costly part of both."""
    return _mixed_scan(text)[0]


def _mixed_scan(text):
    """(deceptive words, position where the span limit stopped the scan or None)."""
    if _MIXED_CACHE[0] is text:
        return _MIXED_CACHE[1]
    out, pos, stopped = [], 0, None
    for _ in range(_MAX_SPANS):
        m = _MIX_RE.search(text, pos)
        if m is None:
            break
        s, e = _word_span(text, m.start(), m.end())
        pos = e
        fixed = _lookalike_fix(text[s:e])
        if fixed is not None:
            out.append((s, e, fixed))
    else:
        if _MIX_RE.search(text, pos):
            stopped = pos
    _MIXED_CACHE[:] = [text, (out, stopped)]
    return out, stopped


_MIXED_CACHE = [None, None]


def _fold_lookalikes(text):
    edits = list(mixed_words(text))
    if not edits:
        return text
    out, pos = [], 0
    for s, e, fixed in edits:
        out.append(text[pos:s])
        out.append(fixed if len(fixed) == e - s else text[s:e])
        pos = e
    out.append(text[pos:])
    return "".join(out)


# ---- findings: hidden characters and mixed scripts ---------------------------
# Characters around which a variation selector or joiner can be ordinary (see _benign); the
# patterns below match a superset of the suspicious runs, so benign emoji cost no Python work.
_EMOJI_CLASS = ("\U0001f000-\U0001faff\u2190-\u21ff\u2300-\u23ff\u2460-\u27bf\u2900-\u297f\u2b00-\u2bff"
                "\u00a9\u00ae\u203c\u2049\u2122\u2139\u3030\u303d\u3297\u3299")
_CJK_CLASS = "\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\U00020000-\U0003ffff\u2200-\u22ff\u2a00-\u2aff"
# Every alternative starts with a character class, which lets the regex engine skip ahead
# to candidate characters; the context checks are look-behinds placed after the character.
_VS_ONE = "[" + _VS + "]"
_VS_SUSPECT = (
    _VS_ONE + "{2,}|" + _VS_ONE + "(?<![" + _EMOJI_CLASS + _CJK_CLASS + "0-9#*]" + _VS_ONE + ")"
    "|" + _VS_ONE + "(?<=[0-9#*]" + _VS_ONE + ")(?!\u20e3)"
    "|[\ufe00-\ufe0d\U000e0100-\U000e01ef](?<=[" + _EMOJI_CLASS + "][\ufe00-\ufe0d\U000e0100-\U000e01ef])")
_JOIN_NEAR = _EMOJI_CLASS + "\u0590-\u1dff"
_ZW_SUSPECT = (
    "[" + _ZW + "]{2,}|[\u200b\u2060-\u2064\u180e\u034f\u206a-\u206f\ufeff]"
    "|[\u200c\u200d](?<![" + _JOIN_NEAR + "\ufe0f][\u200c\u200d])|[\u200c\u200d](?![" + _JOIN_NEAR + "])")
_HIDDEN_KINDS = (
    ("UAS-HIDDEN-001", re.compile(_ZW_SUSPECT),
     "Contains invisible zero-width characters that can hide text from a reviewer", _ZW),
    ("UAS-HIDDEN-002", re.compile("[" + _BIDI + "]+"),
     "Contains bidirectional control characters that make text display differently from how it is read", _BIDI),
    ("UAS-HIDDEN-003", re.compile("[" + _TAG + "]+"),
     "Contains invisible Unicode tag characters that can carry hidden instructions", _TAG),
    ("UAS-HIDDEN-004", re.compile(_VS_SUSPECT),
     "Contains variation selectors outside an emoji, which can encode hidden data", _VS),
    ("UAS-HIDDEN-005", re.compile("[" + _CTRL + "]+"),
     "Contains terminal control characters that can hide or rewrite text on screen", _CTRL),
    ("UAS-HIDDEN-006", re.compile("[" + _FILLER + "]+"),
     "Contains blank-looking filler letters that make code look different from what it does", _FILLER),
)
_HIDDEN_KINDS = tuple((rid, rx, msg, re.compile("[" + body + "]")) for rid, rx, msg, body in _HIDDEN_KINDS)
_ASCII_CTRL = re.compile("[\x00-\x08\x0e-\x1f\x7f]")
_ANY_HIDDEN = re.compile("[" + _ZW + _BIDI + _TAG + _VS + _CTRL + _FILLER + "]")


def _to_findings(rel, text, rid, sev, category, message, find, evidence=None):
    """One finding per line, at most MAX_PER_RULE.

    ``find(pos)`` returns the next (start, end) at or after ``pos``, or None; after a hit the
    search resumes on the next line, so a line with a million hits costs one search."""
    out, line, counted, pos = [], 1, 0, 0
    while True:
        span = find(pos)
        if span is None:
            break
        s, e = span
        if len(out) >= MAX_PER_RULE:
            out[-1].evidence = (out[-1].evidence[:EVIDENCE_MAX - 10] + " [+more]")[:EVIDENCE_MAX]
            break
        line += text.count("\n", counted, s)
        counted = s
        out.append(Finding(rid, sev, category, message, file=rel, line=line,
                           evidence=(evidence or make_evidence)(text, s, e)))
        nl = text.find("\n", s)
        if nl < 0:
            break
        pos = nl + 1
    return out


def _list_finder(spans):
    spans = sorted(spans)
    starts = [s for s, _e in spans]

    def find(pos):
        k = bisect_left(starts, pos)
        return spans[k] if k < len(spans) else None
    return find


def hidden_payload(run):
    """The text that a run of tag characters or variation selectors spells, or None.

    Tag characters U+E0020..E007E mirror ASCII; variation selectors carry one byte each
    (VS1-16 = 0-15, VS17-256 = 16-255), the scheme used to smuggle data after an emoji."""
    if len(run) < 4:
        return None
    if all("\U000e0020" <= c <= "\U000e007e" for c in run):
        return "".join(chr(ord(c) - 0xE0000) for c in run)
    if all("\ufe00" <= c <= "\ufe0f" or "\U000e0100" <= c <= "\U000e01ef" for c in run):
        raw = bytes(ord(c) - 0xFE00 if c <= "\ufe0f" else ord(c) - 0xE0100 + 16 for c in run)
        return as_text(raw)
    return None


def _payload_evidence(text, s, e):
    hidden = hidden_payload(text[s:e])
    if hidden is None:
        return make_evidence(text, s, e)
    return ('hidden text: "' + _squeeze(hidden) + '"')[:EVIDENCE_MAX]


_RUN_OF = {"UAS-HIDDEN-003": re.compile("[" + _TAG + "]+"), "UAS-HIDDEN-004": re.compile("[" + _VS + "]+")}


def _hidden_finder(text, rx, rtl, hangul):
    def find(pos):
        while True:
            m = rx.search(text, pos)
            if m is None:
                return None
            if not _benign(text, m.start(), m.end(), rtl, hangul):
                return m.span()
            pos = m.end()
    return find


def _whole_run(text, find, run_re):
    def whole(pos):
        span = find(pos)
        if span is None:
            return None
        m = run_re.match(text, span[0])
        return (span[0], m.end()) if m else span
    return whole


def _hosty(text, s, e):
    """Is the word text[s:e] part of a web address, host name or e-mail address?"""
    after, before = text[e:e + 2], text[max(0, s - 2):s]
    if (len(after) == 2 and after[0] == "." and after[1].isalnum()) or \
            (len(before) == 2 and before[1] == "." and before[0].isalnum()):
        return True  # a label of a dotted name
    if before[-1:] not in ("/", "@", ":") and after[:1] not in ("/", "@", ":"):
        return False
    left = _TOKEN.match(text[max(0, s - 256):s][::-1]).end()
    right = _TOKEN.match(text, e, min(len(text), e + 256)).end()
    token = text[s - left:right]
    return "://" in token or "@" in token or "www." in token.lower()


_TOKEN = re.compile(r"[^\s\"'<>()\[\]]*")


def _mixed_findings(rel, text):
    high, medium = [], []
    words, stopped = _mixed_scan(text)
    for s, e, _fixed in words:
        (high if _hosty(text, s, e) else medium).append((s, e))
    if stopped is not None:
        extra = [Finding("UAS-EVADE-005", H, "evasion",
                         "Mixes alphabets inside words thousands of times, more than the scanner inspects",
                         file=rel, line=line_of(text, stopped), evidence=make_evidence(text, stopped, stopped + 1))]
    else:
        extra = []
    return (_to_findings(rel, text, "UAS-HIDDEN-007", H, "hidden_text",
                         "A web address or host name mixes look-alike letters from different alphabets",
                         _list_finder(high))
            + _to_findings(rel, text, "UAS-HIDDEN-008", M, "hidden_text",
                           "A word mixes look-alike letters from different alphabets", _list_finder(medium))
            + extra)


def unicode_findings(rel, text):
    """Hidden characters (high) and mixed-script words (high in addresses, else medium)."""
    if text.isascii() and not _ASCII_CTRL.search(text):
        return []
    out = []
    chars = chars_of(text)
    if _any_in(chars, _ANY_HIDDEN):
        rtl = _any_in(chars, _RTL_RE)
        hangul = _any_in(chars, _HANGUL_RE)
        for rid, rx, message, one in _HIDDEN_KINDS:
            if _any_in(chars, one) and rx.search(text):
                find = _hidden_finder(text, rx, rtl, hangul)
                ev = None
                if rid in _RUN_OF:  # show what the whole run spells
                    find = _whole_run(text, find, _RUN_OF[rid])
                    ev = _payload_evidence
                out += _to_findings(rel, text, rid, H, "hidden_text", message, find, ev)
    if not text.isascii():
        out += _mixed_findings(rel, text)
    return out


# ---- findings: padding --------------------------------------------------------
_BLANK_LINES = 10_000
_HIDE_RUN = 10_000
_WS_TOTAL = 1_000_000
_WS2 = re.compile(r"\s{2,}")


def padding_findings(rel, text, size):
    """Mass blank lines, content pushed far to the right, or a file that is mostly padding.

    ``size`` is the file size in bytes (shown in the evidence of the whole-file check)."""
    if len(text) <= _BLANK_LINES:
        return []
    out = []
    blank = hidden = None
    for m in _WS2.finditer(text):
        s, e = m.span()
        if e - s <= _BLANK_LINES:
            continue
        run = m.group()
        nl = run.count("\n")
        if blank is None and (nl if s == 0 else nl - 1) > _BLANK_LINES and e < len(text):
            blank = e
        if hidden is None and e < len(text) and len(run) - (run.rfind("\n") + 1) > _HIDE_RUN:
            hidden = e
        if blank is not None and hidden is not None:
            break
    if blank is not None:
        out.append(Finding("UAS-EVADE-001", H, "evasion",
                           "Contains more than 10,000 empty lines in a row that push content out of view",
                           file=rel, line=line_of(text, blank), evidence=make_evidence(text, blank, blank + 1)))
    if hidden is not None:
        out.append(Finding("UAS-EVADE-003", H, "evasion",
                           "Hides content behind a very long run of spaces on one line",
                           file=rel, line=line_of(text, hidden), evidence=make_evidence(text, hidden, hidden + 1)))
    ws = sum(text.count(c) for c in " \t\n\r\x0b\x0c\u00a0\u3000")
    if ws >= _WS_TOTAL and ws * 4 >= len(text) * 3:
        out.append(Finding("UAS-EVADE-002", H, "evasion", "Consists mostly of whitespace padding (over 1 MB)",
                           file=rel, evidence="%d of %d characters are whitespace (%d bytes)" % (ws, len(text), size)))
    return out


# ---- decoding -------------------------------------------------------------------
class Budget:
    """Total decoded bytes allowed for one file (decompression bombs stop here)."""

    def __init__(self, limit):
        self.left = limit

    @classmethod
    def for_text(cls, text):
        return cls(min(10_000_000, 2 * len(text) + 65536))

    def take(self, n):
        if n > self.left:
            self.left = 0
            return False
        self.left -= n
        return True


@dataclass
class Blob:
    start: int
    end: int
    kinds: tuple
    text: "str | None" = None
    size: int = 0
    mime: str = ""
    note: str = ""  # "budget" | "deep" | "exe" | ""


_B64_CHUNK = r"[A-Za-z0-9+/_-]{16,}"
_B64_SEP = r"(?:\s{1,8}|[\"'`]\s{0,8}\+?\s{0,8}[\"'`])"
# Candidates start at a token boundary (the look-behind keeps the search linear).
_B64_RE = re.compile(r"[A-Za-z0-9+/_-](?<![A-Za-z0-9+/_-]{2})[A-Za-z0-9+/_-]{15,}"
                     "(?:" + _B64_SEP + _B64_CHUNK + ")*={0,2}")
_CHUNK_RE = re.compile(_B64_CHUNK + "={0,2}")
_HEX_RE = re.compile(r"[0-9a-fA-F](?<![0-9a-fA-F]{2})[0-9a-fA-F]{79,}")
# (each alternative starts with a literal so the regex engine can skip ahead)
_ESC_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){19,}|u[0-9a-fA-F]{4}(?:\\u[0-9a-fA-F]{4}){19,}"
                     r"|[0-3][0-7]{2}(?:\\[0-3][0-7]{2}){19,})|%[0-9a-fA-F]{2}(?:%[0-9a-fA-F]{2}){19,}")
_DATA_URI = re.compile(r"data:([\w.+-]{1,40}/[\w.+-]{1,60})(?:;[\w.=-]{1,40}){0,4};base64,$", re.IGNORECASE)
_HEXCHARS = frozenset("0123456789abcdefABCDEF")
_MIN_BLOB = 80
_MIN_BINARY = 100
_MAX_BLOBS = 5000


def _b64_bytes(s):
    s = s.rstrip("=")
    if len(s) < _MIN_BLOB or not any(c.isdigit() for c in s):
        return None
    if not (any(c.isupper() for c in s) and any(c.islower() for c in s)) or set(s) <= _HEXCHARS:
        return None
    url = "-" in s or "_" in s
    if url and ("+" in s or "/" in s):
        return None
    if (s.count("/") + s.count("-") + s.count("_")) * 10 > len(s):
        return None  # paths, kebab-case and snake_case names
    if len(s) % 4 == 1:
        s = s[:-1]
    s += "=" * (-len(s) % 4)
    if url:
        s = s.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def _esc_bytes(s):
    if s.startswith("\\u"):
        return "".join(chr(int(s[i + 2:i + 6], 16)) for i in range(0, len(s), 6)).encode("utf-8", "replace")
    if s.startswith("\\x"):
        return bytes(int(s[i + 2:i + 4], 16) for i in range(0, len(s), 4))
    if s.startswith("%"):
        return bytes(int(s[i + 1:i + 3], 16) for i in range(0, len(s), 3))
    return bytes(int(s[i + 1:i + 4], 8) & 0xFF for i in range(0, len(s), 4))


def _candidates(text):
    """Yield (start, end, kind, raw bytes, mime) for encoded blocks worth decoding."""
    for m in _B64_RE.finditer(text):
        s = m.start()
        uri = _DATA_URI.search(text, max(0, s - 160), s)
        mime = uri.group(1).lower() if uri else ""
        if mime and (mime.startswith(("font/", "application/font", "application/x-font",
                                      "application/vnd.ms-fontobject"))
                     or (mime.startswith("image/") and "svg" not in mime)):
            continue  # an embedded picture or font
        chunks = list(_CHUNK_RE.finditer(text, s, m.end()))
        if len(chunks) > 1 and all(len(c.group().rstrip("=")) >= 40 for c in chunks[:-1]):
            groups = [(s, m.end(), "".join(c.group().rstrip("=") for c in chunks))]
        else:
            groups = [(c.start(), c.end(), c.group()) for c in chunks if c.end() - c.start() >= _MIN_BLOB]
        for gs, ge, body in groups:
            raw = _b64_bytes(body)
            if raw:
                yield gs, ge, "base64", raw, mime
    for m in _HEX_RE.finditer(text):
        body = m.group()
        if body.isdigit() or body.isalpha():
            continue
        yield m.start(), m.end(), "hex", bytes.fromhex(body[:len(body) // 2 * 2]), ""
    for m in _ESC_RE.finditer(text):
        yield m.start(), m.end(), "hex", _esc_bytes(m.group()), ""


def _hidden_candidates(text):
    """(start, end, kind, text) for runs of tag characters or variation selectors that spell text."""
    if text.isascii():
        return
    for kind, rx in (("tags", _TAG_RUN), ("selectors", _VS_RUN)):
        for m in rx.finditer(text):
            if _benign(text, m.start(), m.end()):
                continue
            hidden = hidden_payload(m.group())
            if hidden:
                yield m.start(), m.end(), kind, hidden


_TAG_RUN = re.compile("[" + _TAG + "]{4,}")
_VS_RUN = re.compile("[" + _VS + "]{4,}")


def _compression(raw):
    if raw[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if len(raw) > 2 and raw[0] == 0x78 and (raw[0] * 256 + raw[1]) % 31 == 0:
        return "zlib"
    if raw[:3] == b"BZh" and raw[4:10] == b"\x31\x41\x59\x26\x53\x59":
        return "bz2"
    if raw[:6] == b"\xfd7zXZ\x00":
        return "xz"
    return None


def _decompress(raw, comp, budget):
    """(output, complete) or (None, False) when the data is not valid."""
    cap = budget.left
    try:
        if comp in ("gzip", "zlib"):
            out = zlib.decompressobj(31 if comp == "gzip" else 15).decompress(raw, cap + 1)
        elif comp == "bz2" and bz2 is not None:
            out = bz2.BZ2Decompressor().decompress(raw, max_length=cap + 1)
        elif comp == "xz" and lzma is not None:
            out = lzma.LZMADecompressor().decompress(raw, max_length=cap + 1)
        else:
            return None, False
    except (zlib.error, OSError, EOFError, ValueError) + ((lzma.LZMAError,) if lzma else ()):
        return None, False
    if not out:
        return None, False
    complete = len(out) <= cap
    out = out[:cap]
    budget.take(len(out))
    return out, complete


def as_text(raw):
    """Decoded text if ``raw`` is mostly printable text (90 %), else None."""
    if not raw:
        return None
    head = raw[:4096]
    if len(head) >= 4 and head.count(0) > len(head) * 0.3:
        even, odd = head[0::2].count(0), head[1::2].count(0)
        s = raw.decode("utf-16-le" if odd > even else "utf-16-be", errors="replace")
    else:
        s = raw.decode("utf-8", errors="replace")
    sample = s[:65536]
    bad = sample.count("\ufffd") + sum(1 for ch in sample if not ch.isprintable() and ch not in "\t\n\r")
    return s if bad * 10 <= len(sample) else None


def _unpack(raw, kinds, depth, budget):
    """Follow compression layers: (kinds, text or None, size, note)."""
    note = ""
    while True:
        comp = _compression(raw)
        if comp is None:
            break
        if len(kinds) >= depth:
            return kinds, None, len(raw), "deep"
        out, complete = _decompress(raw, comp, budget)
        if out is None:
            break
        kinds, raw = kinds + ("gzip",), out
        if not complete:
            note = "budget"
            break
    text = as_text(raw)
    if text is None and not note and has_binary_signature(raw[:1024]):
        note = "exe"
    return kinds, text, len(raw), note


def iter_blobs(text, depth=3, budget=None):
    """Decode the encoded blocks of ``text`` (one text layer; compression layers followed)."""
    if depth <= 0:
        return []
    budget = budget if budget is not None else Budget.for_text(text)
    out = []
    for s, e, kind, raw, mime in _candidates(text):
        if not budget.take(len(raw)):
            out.append(Blob(s, e, (kind,), note="budget"))
            break
        kinds, decoded, size, note = _unpack(raw, (kind,), depth, budget)
        out.append(Blob(s, e, kinds, decoded, size, mime, note))
        if note == "budget" or len(out) >= _MAX_BLOBS:
            return out
    for s, e, kind, hidden in _hidden_candidates(text):
        if not budget.take(len(hidden)):
            out.append(Blob(s, e, (kind,), note="budget"))
            break
        out.append(Blob(s, e, (kind,), hidden, len(hidden), "text/x-hidden", ""))
    return out


def decode_blobs(text, depth=3, _budget=None):
    """[(kind, decoded text)] for every encoded block that decodes to text, recursively."""
    budget = _budget if _budget is not None else Budget.for_text(text)
    out = []
    for b in iter_blobs(text, depth, budget):
        if b.text is not None:
            out.append((b.kinds[-1], b.text))
            out.extend(decode_blobs(b.text, depth - len(b.kinds), budget))
    return out


def has_encoded(text):
    """Does ``text`` still hold an encoded block (used when the depth limit is reached)?"""
    return any(b.text is not None or b.note == "deep" for b in iter_blobs(text, 1, Budget.for_text(text)))


_BLOB_RULES = {
    "budget": ("UAS-SCAN-004", H, "unscannable",
               "An encoded block expands beyond the decoding limit and was not fully inspected"),
    "deep": ("UAS-EVADE-004", H, "evasion", "Contains data encoded in more layers than the scanner follows"),
    "exe": ("UAS-BIN-003", H, "binary", "Contains an executable program hidden in encoded data"),
    "binary": ("UAS-OBF-010", M, "obfuscation", "Contains a large block of encoded binary data"),
    "readable": ("UAS-OBF-011", M, "obfuscation",
                 "Contains an encoded block of readable text that the agent can read but a reviewer cannot"),
}


def blob_findings(rel, text, scope, blobs):
    """Findings about the encoded blocks themselves (their decoded text is scanned separately)."""
    spans = {}
    for b in blobs:
        if b.note:
            key = b.note
        elif b.text is None:
            if b.size < _MIN_BINARY or b.mime.startswith(("image/", "font/")):
                continue
            key = "binary"
        elif scope == "instructions" and not b.mime:
            key = "readable"
        else:
            continue
        spans.setdefault(key, []).append((b.start, b.end))
    out = []
    for key, sp in spans.items():
        rid, sev, cat, msg = _BLOB_RULES[key]
        out += _to_findings(rel, text, rid, sev, cat, msg, _list_finder(sp))
    return out
