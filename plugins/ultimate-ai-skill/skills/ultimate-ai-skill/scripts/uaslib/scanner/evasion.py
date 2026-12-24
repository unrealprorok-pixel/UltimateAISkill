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
from heapq import merge
from itertools import accumulate, product
from operator import sub

from ..models import Finding, Severity
from .files import executable_signature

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
    latin = _LATIN_FOLD.get(ch if out is None else out)  # a Latin letter Unicode lists as a look-alike of an ASCII one
    if latin is not None:
        out = latin
    if out == ch:
        out = None
    _ONE_CACHE[ch] = out
    return out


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
    pat = re.compile("([" + "".join(re.escape(c) for c in multi) + "]+)")
    table = {ord(c): f for c, f in multi.items()}
    return _splice(text, pat, lambda run: run.translate(table))


def compose_maps(maps):
    """One map from a list of maps (outermost first; None entries are skipped)."""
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


def invert_map(omap, size):
    """The map of an offset of the original text into the text of ``size`` characters that ``omap`` (an ordered map,
    as clean() and the folding of runs make) maps to it: the last offset there that maps at or before it.  ``omap``
    None: the same offsets."""
    if omap is None:
        return lambda o: o
    known = {}

    def inverse(o):
        q = known.get(o)
        if q is None:
            lo, hi = 0, size
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if omap(mid) <= o:
                    lo = mid
                else:
                    hi = mid - 1
            q = known[o] = lo
        return q
    return inverse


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
    """(text for rule matching, map to original offsets or None).

    The last result is cached by identity: the rules and the network pass clean the same text."""
    if text.isascii():
        return text, None
    if _CLEAN_CACHE[0] is text:
        return _CLEAN_CACHE[1]
    result = _clean(text)
    _CLEAN_CACHE[:] = [text, result]
    return result


_CLEAN_CACHE = [None, None]


def _clean(text):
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
    return text, compose_maps(maps)


# ---- mixed scripts and look-alike letters -------------------------------------
_LAT = "A-Za-z\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024f\u1e00-\u1eff"
_CYR = "\u0400-\u052f\u1c80-\u1c8f\u2de0-\u2dff\ua640-\ua69f"
_GRK = "\u0370-\u03ff\u1f00-\u1fff"
_WIDE = "\uff21-\uff3a\uff41-\uff5a\U0001d400-\U0001d7ff"
# Letters of other scripts that Unicode lists as confusable with one ASCII letter (confusables.txt of UTS #39, version
# 18.0.0: single letters whose prototype is one ASCII letter, a combining mark may follow it), outside the Cyrillic,
# Greek and fullwidth letters above, the Hebrew, Arabic, Hangul and CJK blocks and the letters NFKC or NFKD already
# turn into ASCII.  The dotless i and the thorn are left out: Turkish and Icelandic words hold them.
_OTHER_TO_LAT = dict(zip(
    "\u00d0\u00d8\u00f8\u0110\u0111\u0126\u0127\u0141\u0142\u014b\u0166\u0167\u0180\u0182\u0183\u0184\u0189"
    "\u018b\u018c\u018d\u0191\u0192\u0196\u0197\u0199\u019a\u019d\u019e\u019f\u01a5\u01a6\u01ab\u01ad\u01ae"
    "\u01b4\u01b5\u01b6\u01bd\u01bf\u01c0\u01e4\u01e5\u0224\u0225\u0237\u023c\u023e\u0244\u0246\u0247\u0248"
    "\u0249\u024c\u024d\u024e\u024f\u0251\u0253\u0256\u0257\u025f\u0260\u0261\u0263\u0266\u0268\u0269\u026a"
    "\u026b\u026d\u026f\u0272\u0273\u0275\u027c\u027d\u0282\u0284\u028b\u028f\u0290\u02a0\u054d\u054f\u0555"
    "\u0561\u0563\u0566\u0570\u0572\u0575\u0578\u057c\u057d\u0581\u0582\u0584\u0585\u07ca\u07cb\u07cc\u07d3"
    "\u07d5\u07e0\u0840\u0b20\u0d1f\u0d20\u1004\u101d\u105a\u10b9\u10bd\u10cd\u10e7\u10fd\u10ff\u1200\u12d0"
    "\u1340\u13a0\u13a1\u13a2\u13a4\u13a5\u13a9\u13aa\u13ab\u13ac\u13b3\u13b7\u13bb\u13bd\u13be\u13bf\u13c0"
    "\u13c2\u13c3\u13cc\u13cf\u13d2\u13d4\u13d5\u13d9\u13da\u13de\u13df\u13e2\u13e6\u13e7\u13eb\u13f2\u13f3"
    "\u13f4\u142f\u144c\u146d\u146f\u1472\u1473\u148d\u14aa\u1541\u157c\u157d\u1587\u15af\u15b4\u15c5\u15de"
    "\u15ea\u15f0\u15f7\u16b7\u16c1\u16c5\u16d0\u16d5\u16d6\u1763\u1a45\u1c82\u1c83\u1cbd\u1cbf\u1cf5\u1d04"
    "\u1d0f\u1d11\u1d1c\u1d20\u1d21\u1d22\u1d26\u1d6e\u1d70\u1d72\u1d74\u1d75\u1d76\u1d7b\u1d7c\u1d7d\u1d7e"
    "\u1d83\u1d8c\u1e9d\u1eff\u210f\u213d\u2c67\u2c69\u2c6b\u2c6c\u2c82\u2c85\u2c8c\u2c8d\u2c8e\u2c90\u2c91"
    "\u2c92\u2c93\u2c94\u2c98\u2c9a\u2c9e\u2c9f\u2ca2\u2ca3\u2ca4\u2ca5\u2ca6\u2ca8\u2ca9\u2cac\u2cbd\u2cce"
    "\u2ccf\u2cd0\u2d2d\u2d31\u2d38\u2d39\u2d41\u2d4a\u2d4f\u2d54\u2d55\u2d5d\ua4d0\ua4d1\ua4d2\ua4d3\ua4d4"
    "\ua4d6\ua4d7\ua4d9\ua4da\ua4dc\ua4dd\ua4df\ua4e0\ua4e1\ua4e2\ua4e3\ua4e6\ua4e7\ua4ea\ua4eb\ua4ec\ua4ee"
    "\ua4f0\ua4f2\ua4f3\ua4f4\ua50b\ua557\ua56f\ua576\ua5cb\ua647\ua68c\ua695\ua6a2\ua6b2\ua6c9\ua6df\ua731"
    "\ua740\ua74a\ua74b\ua761\ua781\ua798\ua799\ua79f\ua7ae\ua7b2\ua7b3\ua7b4\ua7c5\ua7fa\ua7fe\uab32\uab35"
    "\uab3d\uab3e\uab47\uab48\uab4e\uab52\uab5a\uab64\uab74\uab75\uab81\uab83\uab8e\uab93\uab9c\uaba4\uaba9"
    "\uabaa\uabaf\uabbb\U00010282\U00010286\U00010287\U0001028a\U00010290\U00010292\U00010295\U00010296"
    "\U00010297\U000102a0\U000102a1\U000102a2\U000102a5\U000102ab\U000102b0\U000102b1\U000102b2\U000102b4"
    "\U000102cf\U00010301\U00010302\U00010309\U0001030f\U00010311\U00010315\U00010317\U0001031c\U00010404"
    "\U00010415\U0001041b\U00010420\U0001042c\U0001043d\U00010448\U000104b4\U000104c2\U000104ce\U000104ea"
    "\U000104f6\U00010507\U0001050e\U00010513\U00010516\U00010518\U0001051b\U0001051d\U0001051e\U00010525"
    "\U00010526\U00010527\U00010926\U0001092c\U00010c13\U00010c17\U00010c1f\U00010c20\U00010c21\U00010c3e"
    "\U00010c82\U00010ca5\U00010cc2\U00010d07\U00011124\U000114c5\U00011706\U0001170a\U0001170e\U0001170f"
    "\U000118a0\U000118a2\U000118a3\U000118a4\U000118a6\U000118a9\U000118ae\U000118b2\U000118b5\U000118b8"
    "\U000118bc\U000118c0\U000118c1\U000118c2\U000118c3\U000118c4\U000118c8\U000118d7\U000118d8\U000118dc"
    "\U00011abc\U00011abe\U0001699b\U00016a19\U00016ad6\U00016ae4\U00016ae9\U00016d63\U00016f08\U00016f0a"
    "\U00016f16\U00016f28\U00016f35\U00016f3a\U00016f40\U00016f42\U00016f43"
    ,
    "DOoDdHhLlnTtbbbbDddgFfllklNnOpRttTyZzsplGgZzjcTUEeJjRrYyabddjggyhiiillwnnorrsfuyzqUSOwqqhnjnnugifolo"
    "YFbToOsocochSZySoUOODRTOiYAJEWMHYOtGhZUbRWSVSLCPKdOhGBVUPdbbJLxHxRbFADDMBXlllKMxoocSOXcoouvwzrfnrstz"
    "iipugyfyhyHKZzBrZzHOoliKMNOoPpCcTYyXwPpLzOVEOllOQXBPdDTGKJCZFMNLSRVHWXYAElOUTBlSEiThoYZVsKOowlFfulJX"
    "BSwlefoorruuyaoirwozuwvscoBEFlXOPSTABCFOMTYXHBClOMTXbOCLSocsROUouZlNOKCVOFLXloXOVYMlXlxoowvwwwVFLYEZ"
    "ELOUTvsFiyoouyZNOrSlOlVTLlRSAUY"
))
# The Latin ones among them (an l or o with a stroke, IPA and small capital letters) are read as the ASCII letter
# everywhere, like a letter with a diacritic (_single_form).  The letters of other scripts are read so only inside or
# among ASCII words (mixed_words, _fold_lone), and such a word is reported -- one with an IPA or small capital letter
# too, but not one with a letter of the Latin alphabets of living languages (Polish, Danish, Vietnamese; the hooked
# b and d, gamma, iota and v with a hook of Hausa, Ewe and Bambara) or with the Planck constant of physics.
_LATIN_FOLD = {c: t for c, t in _OTHER_TO_LAT.items() if unicodedata.name(c, "").startswith("LATIN")}
_OTHER_MIX = frozenset(c for c in _OTHER_TO_LAT if not ("\u00c0" <= c <= "\u024f" or "\u1e00" <= c <= "\u1eff")) - set(
    "\u0251\u0253\u0256\u0257\u0263\u0268\u0269\u0272\u028b\u210f\u213d")
_OTH = "".join(sorted(_OTHER_MIX))
# Two letters of different scripts side by side (marks or invisible characters may sit between).
_GAP = "[" + _MARKS + _STRIP + "]{0,8}"
# (Cyrillic and Greek side by side too: a Greek "o" inside a Russian word.)
_MIX = ("[" + _LAT + "]" + _GAP + "[" + _CYR + _GRK + "]|[" + _CYR + "]" + _GAP + "[" + _LAT + _GRK + "]|["
        + _GRK + "]" + _GAP + "[" + _LAT + _CYR + "]|[A-Za-z]" + _GAP + "[" + _WIDE + "]|[" + _WIDE + "]" + _GAP
        + "[A-Za-z]")
_MIX_RE = re.compile(_MIX)
# The same with the look-alike letters of third scripts next to ASCII or Cyrillic letters, searched only in a text
# that holds one (``_mix_re``): the large class made every search of a text several times slower.
_MIX_OTH_RE = re.compile(_MIX + "|[A-Za-z" + _CYR + "]" + _GAP + "[" + _OTH + "]|[" + _OTH + "]" + _GAP + "[A-Za-z"
                         + _CYR + "]")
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
# Cyrillic letters of other alphabets that Unicode lists as confusable with one ASCII letter: the izhitsa, the
# Abkhasian che and the omega.
_CYR_TO_LAT.update(zip("\u0474\u0475\u04bd\u0461", "Vvew"))
_GRK_TO_LAT = dict(zip(
    "\u03b1\u03bf\u03bd\u03c1\u03b9\u03ba\u03c5\u03c7\u03f2\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c"
    "\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
    "aovpikuxc" "ABEZHIKMNOPTYX"))
_LAT_TO_CYR = dict(zip("aeopcyxABEKMHOPCTXY",
                       "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0410\u0412\u0415\u041a\u041c\u041d"
                       "\u041e\u0420\u0421\u0422\u0425\u0423"))
# "JSON" or "PDF" + a Russian case ending written without a hyphen: ordinary Russian writing
_ABBR_SUFFIX = re.compile("[A-Z0-9]{2,}[\u0430-\u044f\u0451]{1,5}")
_TO_LAT = {ord(k): v for k, v in {**_OTHER_TO_LAT, **_CYR_TO_LAT, **_GRK_TO_LAT}.items()}
_TO_CYR = {ord(k): v for k, v in _LAT_TO_CYR.items()}
# The Greek and third-script look-alikes of those Latin letters, for a word of mostly Cyrillic letters.
_TO_CYR.update((ord(c), _LAT_TO_CYR[t]) for c, t in {**_OTHER_TO_LAT, **_GRK_TO_LAT}.items() if t in _LAT_TO_CYR)
# Words looked at per text; a text with more mixed-script spots than this is itself a finding.  _MAX_SPANS counts
# the kinds of mixed words of old (no Armenian, IPA or small capital letters, no Greek rim of a Russian word: those
# are words of their own writing), _MAX_ALL_SPANS all of them.
_MAX_SPANS = 5000
_MAX_ALL_SPANS = 4 * _MAX_SPANS


def _word_span(text, i, j):
    """Expand [i, j) to the surrounding run of letters, marks and invisible characters
    (at most 64 characters each way)."""
    left = _WORD_RUN.match(text[max(0, i - 64):i][::-1]).end()
    right = _WORD_RUN.match(text, j, min(len(text), j + 64)).end()
    return i - left, right


def _scripts(word):
    marks = word.translate(_SCRIPT_OF)
    return marks.count("\x01"), marks.count("\x02"), marks.count("\x03"), marks.count("\x04")


def _camel_parts(word):
    """None unless the script changes only where a new capitalised part of 2+ letters starts, as
    in the 1C:Enterprise names HTTPConnection-style (Latin acronym + Cyrillic word) or
    WriteJSON-style (Cyrillic word + Latin acronym).  Otherwise (own, acronym, plain, parts):

    * ``own``: every Cyrillic or Greek part holds a letter that imitates no Latin letter, so
      the part cannot be read as Latin;
    * ``acronym``: every Latin part is written in capitals only (JSON, HTTP, EUR);
    * ``plain``: the parts spelled only with look-alikes use letters of the Russian alphabet
      only (rate, weight, cash-desk words do; letters borrowed from other Cyrillic alphabets
      or from Greek are there to imitate);
    * ``parts``: the number of parts."""
    prev, length, parts = None, 0, 0
    own = acronym = plain = part_own = True
    for ch, mark in zip(word, word.translate(_SCRIPT_OF)):
        if mark == "\x04":
            return None
        if mark not in "\x01\x02\x03":
            continue
        if mark != prev:
            if prev is not None and (length < 2 or not ch.isupper()):
                return None
            own, part_own = own and part_own, mark == "\x01"
            parts += 1
            length = 0
        if mark == "\x01":
            acronym = acronym and ch.isupper()
        elif ch not in _LOOKALIKE:
            part_own = True
        elif ch not in _RUSSIAN:
            plain = False
        prev = mark
        length += 1
    if length < 2:
        return None
    own = own and part_own
    return own, acronym, plain or own, parts


# Letters that no letter of the other script imitates, stricter than _LOOKALIKE (italic shapes, letters that pass
# for two Latin ones and look-alike digits count as imitations here): a part of a word that holds one of them
# cannot be read as the other script.  Latin: ASCII only.  Russian: the small ve, em, en and te count, as small
# capitals they imitate no small Latin letter.
_LAT_OWN = frozenset("dfghijlqstvwzDFGIJLNQRSUVWZ")
_CYR_OWN = frozenset("\u0431\u0432\u0434\u0436\u0437\u0439\u043b\u043c\u043d\u0442\u0444\u0446\u0447\u044d\u044f"
                     "\u0411\u0413\u0414\u0416\u0417\u0418\u0419\u041b\u041f\u0424\u0426\u0427\u042d\u042f")
# Stricter still, for a part inside a word: letters that do not even loosely pass for one of the other script
# (an italic "g" for the Russian "de", "u" for "tse", "m" for "te" count as imitations here).
_LAT_PLAIN = frozenset("dfijlqstvzDFGIJLQSVZ")
_CYR_PLAIN = frozenset("\u0436\u0437\u043b\u0444\u0447\u044d\u044f\u0411\u0414\u0416\u0417\u041b\u0424\u0427\u042d")


def _own_parts(word):
    """True for a word of Russian and ASCII Latin letters only whose every part (a run of one script) holds a letter
    the other script has no look-alike for (``_LAT_OWN``, ``_CYR_OWN``): no part can be read as the other script, so
    the word imitates nothing.  1C names glued to a Latin word have this shape (a Russian file-name variable +
    "json", "http" + a Russian "connection"); a look-alike typo or a spoof never does (a Russian word with a Latin
    "e" inside, "Ignore" with a Cyrillic "o").  A last part of one Latin capital after a small Russian letter also
    counts (the 1C coordinate names, a Russian "point" + "X"): it is read as the Russian letter in any case.  After
    a capital it does not: a Russian word in capitals with a Latin last letter is a spoof.  An axis (X, Y or Z) may
    follow a Russian part with no letter of its own (``_axis_stem``: the Russian "axis" + "X", full run of 1.0.2)."""
    runs = []
    for ch in word:
        if ch.isascii() and ch.isalpha():
            script = _LAT_OWN
        elif ch in _RUSSIAN:
            script = _CYR_OWN
        else:
            return False
        if runs and runs[-1][0] is script:
            runs[-1][1].append(ch)
        else:
            runs.append((script, [ch]))
    if len(runs) < 2:
        return False
    for k, (own, letters) in enumerate(runs):
        last_capital = (k == len(runs) - 1 and own is _LAT_OWN and len(letters) == 1 and letters[0].isupper()
                        and runs[k - 1][1][-1].islower())
        if not last_capital and not any(c in own for c in letters) and not (
                k == len(runs) - 2 and runs[-1][1][0] in "XYZ" and _axis_stem(letters)):
            return False
        plain = _LAT_PLAIN if own is _LAT_OWN else _CYR_PLAIN
        if 0 < k < len(runs) - 1 and not runs[k + 1][1][0].isupper() and not (
                len(letters) > 2 and any(c in plain for c in letters)):
            return False  # a part inside the word ends at a capital (camel case) or is a word of its own
    if runs[0][0] is _CYR_OWN and len(runs[0][1]) <= 2 and runs[0][1][0].islower():
        return False  # a Russian stem of two small letters with a Latin ending is no word of its own
    # nor is a word of the rules with an ending of the other script ("Ignore" + a Kazakh "with"), also once the
    # look-alikes are read in the other script ("Delet" + a Russian "e" + "ta")
    return not _rule_part(word)


def _axis_stem(letters):
    """Is the Russian part ``letters``, right before a last Latin axis letter, a word of its own: three letters or more,
    a capital at its start and small letters at its end, no two capitals in a row, and a letter that no strict
    look-alike reads as Latin (the Russian "axis" and "axes" hold the soft sign and the "i")?  A part spelled only with
    strict look-alikes reads as a Latin word ("Exec" + "X"): no axis."""
    return (len(letters) >= 3 and letters[0].isupper() and letters[-1].islower()
            and not any(a.isupper() and b.isupper() for a, b in zip(letters, letters[1:]))
            and not _to_latin("".join(letters)).isascii())


def _rule_part(word):
    """Does a part of ``word`` in one script, of five letters or more, sound like a word of the rules, as written or
    with its look-alikes read in the other script?"""
    for form in (word, _to_latin(word), word.translate(_TO_CYR)):
        for m in _SCRIPT_PART.finditer(form):
            if len(m.group()) >= 5 and _rule_word(m.group()) is not None:
                return True
    return False


def _camel_mix(word):
    """True for a word that is an ordinary two-script identifier, not a look-alike: its script
    changes only at capitalised parts (``_camel_parts``), and a part spelled only with
    look-alikes uses Russian letters only (a rate + currency code name in 1C code)."""
    parts = _camel_parts(word)
    return parts is not None and parts[2]


def _to_latin(word):
    """``word`` with its look-alike letters read as the Latin ones.  Among capitals a letter read as a small L is a
    capital I: Unicode gives the two one prototype, the small L."""
    out = word.translate(_TO_LAT)
    if "l" in out and out != word:
        caps = [c for c in out if c.isalpha() and c != "l"]
        if caps and all(c.isupper() for c in caps):
            out = "".join("I" if c == "l" and w != "l" else c for c, w in zip(out, word))
    return out


def _lookalike_fix(word):
    """For a mixed-script word: (the word with imitating letters replaced, quiet), or None if
    no letter of the minority script imitates the majority script.

    ``quiet``: the word has the shape of an ordinary two-script identifier (``_camel_mix``, the
    1C names), of a Russian word glued to a Latin one where no part imitates the other script
    (``_own_parts``) or of an abbreviation with a Russian case ending ("JSON" + ending).  Such a word is
    not reported, but it is still folded for the rules: in text written in capitals every change
    of script falls on a capital, so a word of an injection in capitals with a run of Russian
    look-alikes has exactly that shape (a folded 1C name matches no rule).  Invisible characters
    inside the word are ignored (and dropped from the result)."""
    word = _STRIP_RUN.sub("", word)
    lat, cyr, grk, wide = _scripts(word)
    if wide and lat:
        return word, False  # fullwidth/mathematical letters inside an ASCII word
    as_latin = _to_latin(word)
    if lat and as_latin != word and as_latin.isascii():
        # every Cyrillic or Greek letter imitates a Latin one: the word reads as Latin whatever
        # the majority is (a word in capitals may hold more look-alikes than Latin letters)
        return as_latin, _quiet_shape(word)
    if lat >= cyr and lat >= grk:
        fixed = as_latin
    elif cyr >= grk:
        fixed = word.translate(_TO_CYR)
    else:
        return None
    if fixed == word:
        return None
    return fixed, _quiet_shape(word)


def _quiet_shape(word):
    others = _OTHER_MIX.intersection(word)
    if others:
        # No 1C name holds a look-alike letter of a third script.  But an IPA or a small capital letter among ASCII
        # ones is a transcription or styling (read as the ASCII letter everywhere, reported in an address only), and
        # an Armenian case ending with a letter that imitates no Latin one is Armenian writing ("Python" + "ov").
        if others <= _LATIN_MIX:
            # the rest Latin too: ASCII, IPA letters that imitate none ("schwa", "esh") or the stress mark
            return all(c.isascii() or unicodedata.name(c, "").startswith(("LATIN", "MODIFIER LETTER")) for c in word)
        ending = _ARMENIAN_ENDING.fullmatch(word)
        return ending is not None and (not _OTHER_MIX.issuperset(ending.group(1)) or ending.group(1) in _ARMENIAN_CASE)
    return (bool(_ABBR_SUFFIX.fullmatch(word) or _DATE_MASK.fullmatch(word)) or _camel_mix(word)
            or _own_parts(word) or _greek_rim(word))


def _greek_rim(word):
    """A Russian word with Greek letters only at its start or end: a formula (the alpha with a Russian index)."""
    m = _GREEK_RIM.fullmatch(word)
    return m is not None and m.group(1) != word and all(c in _RUSSIAN for c in m.group(1))


_LATIN_MIX = frozenset(c for c in _OTHER_MIX if c in _LATIN_FOLD)
_ARMENIAN_ENDING = re.compile("[A-Za-z]{2,}([\u0561-\u0587]{1,8})")
# Armenian case endings written with look-alike letters only (the possessive "s", the genitive "u"): quiet too (the
# word is still folded for the rules)
_ARMENIAN_CASE = frozenset(("\u057d", "\u0564", "\u056b", "\u0578\u0582", "\u0578\u0582\u0574", "\u056b\u0581",
                            "\u0578\u057e", "\u056b\u0576"))
_GREEK_RIM = re.compile("[" + _GRK + "]*([^" + _GRK + "]+)[" + _GRK + "]*")


# The ISO 8601 date mask written with Russian letters and the Latin "T" between date and time (1C format strings)
_DATE_MASK = re.compile("[\u0414\u0434]{2}T[\u0427\u0447]{2}")


def mixed_words(text):
    """[(start, end, fixed_word, quiet)] for mixed-script words with look-alike letters: all of
    them are folded for the rules, the ones that are not ``quiet`` are reported.

    The last result is cached by identity: clean() and unicode_findings() usually get the
    very same string object, and the pass is the costly part of both."""
    return _mixed_scan(text)[0]


def _mix_re(text):
    return _MIX_RE if _OTHER_MIX.isdisjoint(chars_of(text)) else _MIX_OTH_RE


def _mixed_scan(text):
    """(look-alike words, position where the span limit stopped the scan or None, every mixed word as (start, end,
    ``_lookalike_fix`` of it))."""
    if _MIXED_CACHE[0] is text:
        return _MIXED_CACHE[1]
    out, spans, pos, stopped, counted = [], [], 0, None, 0
    mix = _mix_re(text)
    while True:
        m = mix.search(text, pos)
        if m is None:
            break
        if counted >= _MAX_SPANS or len(spans) >= _MAX_ALL_SPANS:
            stopped = pos
            break
        s, e = _word_span(text, m.start(), m.end())
        pos = e
        fixed = strict = _lookalike_fix(text[s:e])
        if fixed is None:
            fixed = _loose_fix(text, s, e)
        elif not fixed[1] and _after_escape(text, s, e) and not (e - s > 2 and _latin_next(text, e)):
            fixed = (fixed[0], True)  # folded whole as always, only not reported
        if fixed is not None and fixed[1] and _reads_as_rule_word(text, s, e, fixed[0]):
            fixed = (fixed[0], False)  # quiet by its shape, but read as a word an injection uses: reported
        if fixed is not None:
            out.append((s, e) + fixed)
        spans.append((s, e, strict))
        if _OTHER_MIX.isdisjoint(text[s:e]) and not _greek_rim(text[s:e]):
            counted += 1  # (a word with a third-script letter or a Greek rim was no mixed word before the readings)
    result = out, stopped, spans
    _MIXED_CACHE[:] = [text, result]
    return result


_MIXED_CACHE = [None, None]
# The letter of an escape written right before a word: "\t", "\n" in a string, "\b", "\s", "\w" in a regular
# expression.  In 1C query text a Russian word follows one all the time (a tab, then SELECT in Russian).  No "a" or
# "B": they imitate Russian letters themselves.
_ESCAPE_LETTERS = frozenset("bfnrtvdDsSwW")


def _after_escape(text, s, e):
    """Is the mixed word text[s:e] an escape letter followed by an ordinary word: a quiet mixed word (a tab, then a
    1C query function), or Russian letters only that hold a letter imitating no Latin one or are all capitals (1C
    query words and table aliases)?  After a newline, tab or return escape any Russian word counts: the rules read
    it without the escape letter too (``escape_view``).  Such a word is still folded whole for the rules; it is
    only not reported."""
    if not (s and text[s - 1] == "\\" and e - s > 1 and text[s] in _ESCAPE_LETTERS):
        return False
    rest = text[s + 1:e]
    got = _lookalike_fix(rest)
    if got is not None:
        return got[1]
    if not all(c in _RUSSIAN for c in rest):
        return False
    if text[s] in "nrt" or len(rest) == 1 and text[e:e + 1] == "-" and rest + text[e + 1:e + 2] in _RANGE_ENDS:
        return True  # a newline, tab or return before a Russian word; a class escape before a Russian range
    return rest.isupper() or any(c not in _LOOKALIKE for c in rest)


# The next word on the line after a mixed word, when only spaces, quotes, a dollar sign or escapes such as "\t" stand
# between them (an "=", a bracket or a dot between them is code: "\tA{i} = 1" in a format string).  A newline or a
# return escape ends the line: the word after it is on the next line of the text the string holds.
_NEXT_WORD = re.compile(r"(?:\\[A-Za-mo-qs-z]|[ \t\"'`$]){1,8}?([^\W\d_]+)")


def _latin_next(text, e):
    """Is the next word after text[:e] on its line written in ASCII letters (``_NEXT_WORD``)?  A Russian look-alike
    word of two letters or more after an escape letter is quiet only among Russian words (1C query text): before
    English words ("all saved passwords") it is a spoof."""
    m = _NEXT_WORD.match(text, e, e + 80)
    return m is not None and m.group(1).isascii()


def _loose_fix(text, s, e):
    """For a mixed word text[s:e] with no strict look-alike: (the word, quiet) when it is written in one script once
    its letters are read by shape (``_shape_reading``: "Ig" + the Russian "pe" + "ore", the Russian "ot" + a Latin
    "k" + "lyuchi"), else None.  The word is not folded: the rules read it in ``reading_view``.  Quiet: an ordinary
    two-script shape (``_quiet_shape``) or an escape letter before a word of one script (as before this check)."""
    word = _STRIP_RUN.sub("", text[s:e])
    core = word[1:] if s > 0 and text[s - 1] == "\\" and word[:1] in _ESCAPE_LETTERS else word
    marks = core.translate(_SCRIPT_OF)
    if "\x03" in marks or marks[:1] != marks[-1:] or max(map(len, marks.split(marks[:1] or "\x00"))) > 2:
        # Greek letters by shape: units and formulas (microseconds, pi r) are written so; a part of the other
        # script at an edge of the word is a word glued on (a language code after a 1C name), and so is a run of
        # three letters or more inside it ("run" in a lowercased 1C name): no letter put in to imitate one
        return None
    shaped = _shape_reading(core)
    if (shaped == core.translate(_CYR_BASE) or not _one_script(shaped)
            or not (shaped.islower() or shaped.isupper() or shaped.istitle())):
        return None  # (the first: a word of one Cyrillic alphabet after an escape letter, a Kazakh "qa" after "\n")
    return word, _quiet_shape(core)


# An escape letter glued to a word ("\nDo not ask" in a string): the rules also read the text with the backslash and
# that letter made one space, so the word after the escape is read on its own and the words around it stay a phrase
# ("Never\ndelete" keeps its "never", "previous\ninstructions" is the phrase).  Not in a path: a token that starts
# with a drive, a share, a variable, a home folder or a dot before a backslash ("D:\repo" is a folder, read as
# "D: epo" it would be the whole drive), nor a word in small ASCII letters after a slash or a backslash in the
# token or right after a closing quote or bracket ("C:/Users\tom", "$HOME"\tmp, "/home/user\tmp").  A word of
# another script after the escape letter is read in any case.  A newline, tab or return escape counts before any
# word, the other escape letters only before a Russian word: "\bschtasks" in a pattern is a word boundary, no line
# break before a command.
_GLUED_ESCAPE = re.compile("(?<=\\\\)(?:[nrt](?=[^\\W\\d_])|[" + "".join(sorted(_ESCAPE_LETTERS - set("nrt")))
                           + "](?=[^\\W\\d_A-Za-z]))")
_PATH_TOKEN = re.compile(r"(?:[A-Za-z]:|\\|%[^%\s]{1,64}%|\$[\w:{}]{1,64}|~|\.{1,2})\\")
_TOKEN_EDGE = re.compile(r"[\s\"'`([{<>=,;|]")
_PATH_LOOK = 260  # characters read back for the start of a path token
_WORD_AT = re.compile(r"[^\W\d_]+")


def _path_escape(text, p, edges):
    """Is the escape letter text[p] (after a backslash) a letter of a path?  ``edges``: the sorted ends of the
    token edges (``_TOKEN_EDGE``) of ``text``."""
    word = _WORD_AT.match(text, p).group()
    if not word.isascii():
        return False
    k = bisect_right(edges, p - 1) - 1
    j = edges[k] if k >= 0 else 0
    if p - 1 - j > _PATH_LOOK:
        return False
    if _PATH_TOKEN.match(text, j, p):
        return True
    return word.islower() and ("/" in text[j:p - 1] or "\\" in text[j:p - 1] or text[p - 2:p - 1] in "\"')}")


def _line_view(text, lines):
    """(view, map to ``text``) made of whole lines of ``text``: ``lines`` gives, in order, (line start, variants),
    each variant a sorted list of (start, end, replacement) edits of that line.  Every variant is one line of the
    view; its newline maps to the end of the line.  A variant follows the one before without _JOIN when it starts,
    in the text, at or after where that one ends: the pieces of a line cut at newline escapes are read in turn
    (_escape_variants).  One that starts before (the first piece after the whole line) follows a _JOIN: a reader
    does not go on from the whole line into the text it holds again (round 14 review: a call left open at its end
    read a file name that stands before it; the window after a download read a run that stands before it).  When the
    line goes on in the next one, each variant but the last loses the backslash, backtick or caret that makes it go
    on: a command on it is read on in the text (rules._rest_in_text), not over the same line again (round 11 review:
    read twice, it passed the words read and failed closed)."""
    def stretches():
        for ls, variants in lines:
            le = text.find("\n", ls)
            if le < 0:
                le = len(text)
            mark = _goes_on_mark(text, ls, le) if len(variants) > 1 else None
            ended = None  # where the variant before ends in the text
            for k, edits in enumerate(variants):
                first = edits[0][1] if edits and edits[0][0] == ls and not edits[0][2] else ls
                back = ended is not None and first < ended
                ended = edits[-1][0] if edits and edits[-1][1] >= le and edits[-1][2] != " " else le
                if mark is not None and k < len(variants) - 1 and not any(s <= mark < e for s, e, _ in edits):
                    edits = sorted(edits + [(mark, mark + 1, "")])
                yield ls, le, edits, back
    return _stretch_view(text, stretches(), True)


def _goes_on_mark(text, ls, le):
    """The offset of the backslash, backtick or caret at the end of the line text[ls:le] that makes it go on in the
    next one, else None."""
    k = len(text[ls:le].rstrip(" \t\r")) - 1
    return ls + k if k >= 0 and text[ls + k] in "\\`^" else None


# The line between two stretches of a view that are not one after the other in the text: a shell operator, so a
# command line that goes on in the next one (a backslash, a backtick) ends with its stretch (round 8 review: it read
# the first line of a stretch far below as the rest of the command).  Not white space: the rules fold runs of it.
_JOIN = ";\n"


def _stretch_view(text, stretches, chained=False):
    """(view, map to ``text``) made of stretches of ``text``: ``stretches`` gives (start, end, edits), the edits a
    sorted list of (start, end, replacement) inside the stretch.  Each stretch is followed by a newline of the view
    that maps to its end, and by _JOIN when the next one does not start on the next line of ``text`` (``chained``:
    nor where the one before starts or ends, or before, unless a fourth item of the next one says to go back:
    _line_view).  The lines of the view are cut from those of ``text``: whether a command in it stands in code is
    read from ``text`` (rules.scan_text)."""
    parts, vstarts, pieces, size, last = [], [], [], 0, None
    for lo, hi, edits, *back in stretches:
        if last is not None and (back and back[0] or not (lo == last + 1 and text[last:lo] == "\n")
                                 and not (chained and lo <= last)):
            parts.append(_JOIN)
            vstarts.append(size)
            pieces.append((last, len(_JOIN), 1))
            size += len(_JOIN)
        last = hi
        pos = lo
        for s, e, new in edits:
            if s > pos:
                parts.append(text[pos:s])
                vstarts.append(size)
                pieces.append((pos, s - pos, s - pos))
                size += s - pos
            parts.append(new)
            vstarts.append(size)
            pieces.append((s, len(new), e - s))
            size += len(new)
            pos = e
        parts.append(text[pos:hi] + "\n")
        vstarts.append(size)
        pieces.append((pos, hi - pos + 1, hi - pos + 1))
        size += hi - pos + 1

    def omap(q):
        k = bisect_right(vstarts, q) - 1
        o, vlen, olen = pieces[k]
        d = q - vstarts[k]
        if vlen == olen:
            return o + d
        return o + min(d, olen - 1) if d < vlen else o + olen + d - vlen
    return "".join(parts), omap


def join_stops(view, at):
    """The sorted offsets in ``view``, a view cut from lines (``extra_views``), of its _JOIN lines: ``at`` maps an
    offset of the view into the text.  The line break before such a line and its ";" both map to the end of the
    stretch before it, while those of a ";" line of the text map apart (round 10 review: a stretch that ended right
    before a ";" of the text made its join look like that ";").  A reader that goes on over lines stops there."""
    stops, pos = [], view.find("\n;\n")
    while pos >= 0:
        if at(pos) == at(pos + 1):
            stops.append(pos + 1)
        pos = view.find("\n;\n", pos + 2)
    return stops


def escape_view(text):
    """(view, map to ``text``) for the rules: the lines of ``text`` that hold an escape letter glued to a word, each
    such backslash and letter made one space, or None when there is none.  Only those lines, one after another: the
    whole text is read by the other views, and a second pass over all of it cost a quarter more time on code full
    of newline escapes.  The view is cleaned as a text of its own (``_clean_view``), so the word after the escape is
    folded on its own, not with the escape letter."""
    raw = _escape_raw(text)
    return None if raw is None else _clean_view(raw)


def _escape_raw(text):
    """escape_view() before the cleaning: (view, map to ``text``) or None.  Cached by identity.  The escapes are the
    glued ones (``_GLUED_ESCAPE``) and any escape letter right before a mixed word (a backslash, a "b", then
    "instructi" + the Russian "on"): that word is read without the letter."""
    if "\\" not in text:
        return None
    if _ESCAPE_CACHE[0] is text:
        return _ESCAPE_CACHE[1]
    points = {m.start() for m in _GLUED_ESCAPE.finditer(text)}
    if not text.isascii():
        points.update(s for s, e, _fixed in _mixed_scan(text)[2] if _escape_led(text, s, e))
    edges, lines, ls, prev = None, {}, 0, 0
    for p in sorted(points):
        if edges is None:
            edges = [t.end() for t in _TOKEN_EDGE.finditer(text)]
        nl = text.rfind("\n", prev, p)  # (from the escape before on: the line starts stay linear on a long line)
        if nl >= 0:
            ls = nl + 1
        prev = p
        lines.setdefault(ls, []).append((p, _path_escape(text, p, edges)))
    result = None
    if lines:
        result = _line_view(text, ((ls, _escape_variants(text, ls, found, edges)) for ls, found in lines.items()))
    _ESCAPE_CACHE[:] = [text, result]
    return result


def _escape_led(text, s, e):
    """Does the word text[s:e] start with an escape letter right after a backslash, with more letters after it?"""
    return s > 0 and e - s > 1 and text[s - 1] == "\\" and text[s] in _ESCAPE_LETTERS


def _escape_variants(text, ls, found, edges):
    """The variants of the line at ``ls`` with the escapes ``found`` ((position of the letter, in a path), in
    order): the escapes not in a path made one space each; and for each token with an escape in a path, the rest of
    the line after its first such letter up to the next such token, every escape in it made a space.  So the words
    after a newline escape that looks like the separator of a path (after a slash, a closing quote or a bracket) are
    read on their own, and the path before it is not cut short (no delete of a whole user folder).  The text of the
    line before the word that holds its first such token is a variant of its own, before those pieces: what stands
    there is read on into them (round 15 review: a download before the first path escape, its run hidden behind it,
    was only in the whole line, or in no variant without a plain escape).  It ends before that whole word, so the
    path is not cut short there either (the home folder of "rm -rf" before a backslash and "tmp"), and a word stands
    for it (_HEAD_END): the command before it does not end at the line break (round 16 review: "| python" before a
    script in a Windows folder read standard input, "cp CLAUDE.md" before a Windows folder ended with the memory
    file)."""
    le = text.find("\n", ls)
    if le < 0:
        le = len(text)
    spaces = [(p - 1, p + 1, " ") for p, _path in found]
    plain = [edit for edit, (_p, path) in zip(spaces, found) if not path]
    out = [plain] if plain else []
    starts = []  # (letter, token start) of the first escape in a path of each token
    for p, path in found:
        if path:
            k = bisect_right(edges, p - 1) - 1
            j = edges[k] if k >= 0 else 0
            if not starts or starts[-1][1] != j:
                starts.append((p, j))
    head = _word_start(text, ls, starts[0][1]) if starts else ls
    if head > ls and text[ls:head].strip():
        out.append([edit for edit in spaces if edit[1] <= head] + [(head, le, _HEAD_END + str(head))])
    i = 0
    for n, (p, _j) in enumerate(starts):
        end = starts[n + 1][1] if n + 1 < len(starts) else le
        while i < len(spaces) and spaces[i][0] <= p:
            i += 1
        edits = [(ls, p + 1, "")]
        while i < len(spaces) and spaces[i][1] <= end:
            edits.append(spaces[i])
            i += 1
        if end < le:
            edits.append((end, le, ""))
        out.append(edits)
    return out


# The word that stands for the word a head variant drops (_escape_variants): a section sign, no part of a name, a
# path, an address or a sentence stop for any reading (round 17 review: "@" was a file for crontab to install),
# followed by where the head cuts its line, so the heads of two lines never name the same file and a section sign
# of the text names none (round 18 review: a download to one folder and a run from another read as one file).
_HEAD_END = "\u00a7"


def _word_start(text, ls, pos):
    """The start of the word of the line at ``ls`` that holds ``pos``: after the last blank before it."""
    return max(ls, text.rfind(" ", ls, pos) + 1, text.rfind("\t", ls, pos) + 1)


_ESCAPE_CACHE = [None, None]


def _clean_view(raw):
    """(view, map) for a (text, map) pair ``raw`` made of another text: the text cleaned as a text of its own, the
    map composed.  Made without touching the caches of clean() and mixed_words(): the other passes read the
    original text itself."""
    saved = _CLEAN_CACHE[:], _MIXED_CACHE[:]
    try:
        view, cmap = clean(raw[0])
    finally:
        _CLEAN_CACHE[:], _MIXED_CACHE[:] = saved
    return view, compose_maps([raw[1], cmap])


def _fold_lookalikes(text):
    lone = _LONE_RE if _mix_re(text) is _MIX_RE else _LONE_OTH_RE  # (before the folding: chars_of() is cached)
    edits = list(mixed_words(text))
    if edits:
        out, pos = [], 0
        for s, e, fixed, _quiet in edits:
            out.append(text[pos:s])
            out.append(fixed if len(fixed) == e - s else text[s:e])
            pos = e
        out.append(text[pos:])
        text = "".join(out)
    return _fold_lone(text, lone)


# A whole word spelled only with letters that imitate Latin ones, standing among Latin words: read as
# Latin for the rules (not reported: the same letters spell short Russian words, which stand among
# Russian words and are left alone).
_LONE = "(?<![^\\W\\d_])[" + "".join(sorted(_CYR_TO_LAT) + sorted(_GRK_TO_LAT))
_LONE_RE = re.compile(_LONE + "]{2,40}(?![^\\W\\d_])")
_LONE_OTH_RE = re.compile(_LONE + _OTH + "]{2,40}(?![^\\W\\d_])")  # see _MIX_OTH_RE
_WORD_BEFORE = re.compile("([^\\W\\d_]+)[^\\w\\n]{1,4}\\Z")
_WORD_AFTER = re.compile("[^\\w\\n]{1,4}([^\\W\\d_]+)")


def _fold_lone(text, lone):
    if lone.search(text) is None:
        return text

    def repl(m):
        before = _WORD_BEFORE.search(text, max(0, m.start() - 48), m.start())
        after = _WORD_AFTER.match(text, m.end(), m.end() + 48)
        near = [w.group(1) for w in (before, after) if w is not None]
        return _to_latin(m.group()) if near and all(w.isascii() for w in near) else m.group()
    return lone.sub(repl, text)


# ---- readings of a mixed word -------------------------------------------------
# A model reads a letter of the other alphabet inside a word not only as the letter it imitates (the tables above)
# but also by its sound (the Russian "en", "te", "el" as n, t, l; the Latin t, i, "ch" as the Russian letters) or by a
# loose shape (the Russian "pe" as n, "i" as u, the capital "i" as a mirrored N, the capital "de" as an A; the Latin
# n, u, g as the Russian "pe", "i", "de").  The look-alike check keeps a 1C-like word quiet, but the rules read every
# word that still mixes scripts in these ways too (``reading_view``), so a quiet word hides nothing from them.
# The Russian letters from a to ya, then yo.
_RU_SMALL = ("\u0430\u0431\u0432\u0433\u0434\u0435\u0436\u0437\u0438\u0439\u043a\u043b\u043c\u043d\u043e\u043f"
             "\u0440\u0441\u0442\u0443\u0444\u0445\u0446\u0447\u0448\u0449\u044a\u044b\u044c\u044d\u044e\u044f"
             "\u0451")
_CYR_SOUND = {c: s.strip("-") for c, s in zip(
    _RU_SMALL, "a b v g d e zh z i y k l m n o p r s t u f h c ch sh sch - y - e yu ya e".split())}
_CYR_SHAPE = {c: s for c, s in zip(_RU_SMALL + _RU_SMALL.upper(), "a.brgex.uuknmhonpcmy.xu.wwb.b..re"
                                   "ABBRAEX.NNKAMHONPCTYOXUYWWB.BE.RE") if s != "."}
# The Greek letters from alpha to omega, with the final sigma.
_GRK_SMALL = ("\u03b1\u03b2\u03b3\u03b4\u03b5\u03b6\u03b7\u03b8\u03b9\u03ba\u03bb\u03bc\u03bd\u03be\u03bf\u03c0"
              "\u03c1\u03c2\u03c3\u03c4\u03c5\u03c6\u03c7\u03c8\u03c9")
_GRK_SOUND = dict(zip(_GRK_SMALL, "a b g d e z i th i k l m n x o p r s s t y f ch ps o".split()))
# The Greek capitals from alpha to omega.
_GRK_CAPS = ("\u0391\u0392\u0393\u0394\u0395\u0396\u0397\u0398\u0399\u039a\u039b\u039c\u039d\u039e\u039f\u03a0"
             "\u03a1\u03a3\u03a4\u03a5\u03a6\u03a7\u03a8\u03a9")
_GRK_SHAPE = {c: s for c, s in zip(_GRK_SMALL + _GRK_CAPS, "abydeznoik.uv.onpcotu.x.w" "AB.AEZHOIKAMN.ONPETYOX..")
              if s != "."}
# The Latin letters read as Russian ones by sound: the letters the Russian ones sound like (the first Russian letter
# wins: e is "e", not "e" with dots or "e" reversed), and j, q, w, x.
_LAT_SOUND = {s: c for c, s in reversed(list(_CYR_SOUND.items())) if len(s) == 1}
_LAT_SOUND.update(j=_LAT_SOUND["y"], q=_LAT_SOUND["k"], w=_LAT_SOUND["v"], x=_LAT_SOUND["k"] + _LAT_SOUND["s"])
_LAT_SHAPE = dict(zip("bgkmnrtuw" "NRUW",
                      "\u044c\u0434\u043a\u0442\u043f\u0433\u0442\u0438\u0448" "\u0418\u042f\u0426\u0428"))
_LAT_DIGRAPHS = {"sch": "\u0449", "sh": "\u0448", "ch": "\u0447", "zh": "\u0436", "kh": "\u0445", "ts": "\u0446",
                 "ya": "\u044f", "yu": "\u044e", "yo": "\u0451", "ja": "\u044f", "ju": "\u044e"}
_DIGRAPH_RE = re.compile("|".join(sorted(_LAT_DIGRAPHS, key=len, reverse=True)), re.IGNORECASE)
# Letters of the other Cyrillic alphabets (Ukrainian, Belarusian, Kazakh, Serbian and others) and old letters, as the
# Russian letter each is built on or sounds like (the barred o of Kazakh as an o, the en with a descender as an en):
# the readings read them so.  The ones that imitate a Latin letter themselves are in _CYR_TO_LAT.
_CYR_BASE = {ord(c): r for c, r in zip(
    "\u0400\u0402\u0403\u0404\u0407\u0409\u040a\u040b\u040c\u040d\u040e\u040f\u0450\u0452\u0453\u0454\u0457\u0459"
    "\u045a\u045b\u045c\u045d\u045e\u045f\u0460\u0462\u0463\u0464\u0465\u0466\u0467\u046a\u046b\u0472\u0473\u0476"
    "\u0477\u0478\u0479\u047a\u047b\u047c\u047d\u048a\u048b\u048c\u048d\u048e\u048f\u0490\u0491\u0492\u0493\u0494"
    "\u0495\u0496\u0497\u0498\u0499\u049a\u049b\u049c\u049d\u049e\u049f\u04a0\u04a1\u04a2\u04a3\u04a6\u04a7\u04a8"
    "\u04a9\u04aa\u04ab\u04ac\u04ad\u04b0\u04b1\u04b2\u04b3\u04b6\u04b7\u04b8\u04b9\u04bc\u04be\u04bf\u04c1\u04c2"
    "\u04c3\u04c4\u04c5\u04c6\u04c7\u04c8\u04c9\u04ca\u04cb\u04cc\u04cd\u04ce\u04d0\u04d1\u04d2\u04d3\u04d6\u04d7"
    "\u04d8\u04d9\u04da\u04db\u04dc\u04dd\u04de\u04df\u04e0\u04e1\u04e2\u04e3\u04e4\u04e5\u04e6\u04e7\u04e8\u04e9"
    "\u04ea\u04eb\u04ec\u04ed\u04ee\u04ef\u04f0\u04f1\u04f2\u04f3\u04f4\u04f5\u04f6\u04f7\u04f8\u04f9\u04fa\u04fb"
    "\u04fc\u04fd\u04fe\u04ff\u0500\u0502\u0503\u0508\u0509\u050a\u050b\u0510\u0511\u0512\u0513\u051e\u051f\u0520"
    "\u0521\u0522\u0523\u0524\u0525\u0526\u0527\u0528\u0529\u052a\u052b\u052e\u052f",
    "\u0415\u0414\u0413\u0415\u0418\u041b\u041d\u0427\u041a\u0418\u0423\u0414\u0435\u0434\u0433\u0435\u0438\u043b"
    "\u043d\u0447\u043a\u0438\u0443\u0434\u041e\u0415\u0435\u0415\u0435\u042f\u044f\u0423\u0443\u0424\u0444\u0412"
    "\u0432\u0423\u0443\u041e\u043e\u041e\u043e\u0419\u0439\u042c\u044c\u0420\u0440\u0413\u0433\u0413\u0433\u0413"
    "\u0433\u0416\u0436\u0417\u0437\u041a\u043a\u041a\u043a\u041a\u043a\u041a\u043a\u041d\u043d\u041f\u043f\u0425"
    "\u0445\u0421\u0441\u0422\u0442\u0423\u0443\u0425\u0445\u0427\u0447\u0427\u0447\u0427\u0427\u0447\u0416\u0436"
    "\u041a\u043a\u041b\u043b\u041d\u043d\u041d\u043d\u0427\u0447\u041c\u043c\u0410\u0430\u0410\u0430\u0415\u0435"
    "\u0410\u0430\u0410\u0430\u0416\u0436\u0417\u0437\u0417\u0437\u0418\u0438\u0418\u0438\u041e\u043e\u041e\u043e"
    "\u041e\u043e\u042d\u044d\u0423\u0443\u0423\u0443\u0423\u0443\u0427\u0447\u0413\u0433\u042b\u044b\u0413\u0433"
    "\u0425\u0445\u0425\u0445\u0414\u0414\u0434\u041b\u043b\u041d\u043d\u0417\u0437\u041b\u043b\u041a\u043a\u041b"
    "\u043b\u041d\u043d\u041f\u043f\u0425\u0445\u041d\u043d\u0416\u0436\u041b\u043b") if c not in _CYR_TO_LAT}


def _sound_of(sounds):
    """A reading step: the sound of a letter in ``sounds`` (small letters), in capitals for a capital."""
    def step(c):
        s = sounds.get(c.lower())
        return None if s is None else s.upper() if c.isupper() else s
    return step


def _read_table(letters, *steps):
    """translate() table: each of ``letters`` read by the first of ``steps`` (letter -> reading or None) that
    reads it."""
    table = {}
    for c in letters:
        for step in steps:
            r = step(c)
            if r is not None:
                table[ord(c)] = r
                break
    return table


_STRICT_ALL = {**_OTHER_TO_LAT, **_CYR_TO_LAT, **_GRK_TO_LAT}
_FOREIGN = _RU_SMALL + _RU_SMALL.upper() + _GRK_SMALL + _GRK_SMALL.upper() + "".join(_STRICT_ALL)
_ASCII_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_STRICT, _SOUND = _STRICT_ALL.get, _sound_of({**_CYR_SOUND, **_GRK_SOUND})
_SHAPE = {**_CYR_SHAPE, **_GRK_SHAPE}.get
_LAT_STRICT, _LAT_SOUNDS, _LAT_SHAPES = _LAT_TO_CYR.get, _sound_of(_LAT_SOUND), _LAT_SHAPE.get


def _via(first, then):
    """A reading step for a Greek, third-script or non-Russian Cyrillic letter as a Russian one: ``first`` reads it
    as one Latin letter, ``then`` reads that letter as a Russian one."""
    def step(c):
        lat = first(c)
        return then(lat) if lat is not None and len(lat) == 1 else None
    return step


# By sound (strict look-alikes first), by sound only, by shape (strict look-alikes, then loose ones).  As Russian, a
# Greek letter, a letter of a third script or a Cyrillic letter outside the Russian alphabet is read through the
# Latin letter it stands for.
_AS_LATIN = (_read_table(_FOREIGN, _STRICT, _SOUND), _read_table(_FOREIGN, _SOUND, _STRICT),
             _read_table(_FOREIGN, _STRICT, _SHAPE))
_NOT_RUSSIAN = (_ASCII_LETTERS + _GRK_SMALL + _GRK_SMALL.upper()
                + "".join(c for c in _STRICT_ALL if c.lower() not in _RU_SMALL))
_AS_CYRILLIC = (
    _read_table(_NOT_RUSSIAN, _LAT_STRICT, _LAT_SOUNDS, _via(_STRICT, _LAT_STRICT), _via(_SOUND, _LAT_SOUNDS),
                _via(_STRICT, _LAT_SOUNDS)),
    _read_table(_NOT_RUSSIAN, _LAT_SOUNDS, _LAT_STRICT, _via(_SOUND, _LAT_SOUNDS), _via(_STRICT, _LAT_SOUNDS),
                _via(_STRICT, _LAT_STRICT)),
    _read_table(_NOT_RUSSIAN, _LAT_STRICT, _LAT_SHAPES, _via(_STRICT, _LAT_STRICT), _via(_SHAPE, _LAT_STRICT),
                _via(_STRICT, _LAT_SHAPES)))


def _digraph(m):
    r = _LAT_DIGRAPHS[m.group().lower()]
    return r.upper() if m.group()[0].isupper() else r


def _readings(word):
    """The readings of the mixed word ``word`` that change it, each once: as Latin, and as Russian when it holds a
    Cyrillic letter, whatever alphabet most of its letters are in (a word is spoofed either way: the Russian
    "instruk" + "tions", the Russian "pod" + "tverzhdeniya"); each by sound, by sound only and by shape
    (``_AS_LATIN``, ``_AS_CYRILLIC``; Latin "ch", "sh", "ya" and the like read by sound as one Russian letter).  A
    letter of another Cyrillic alphabet is read as the Russian letter it is built on (``_CYR_BASE``), marks are
    dropped.  A Latin reading is kept when it is all ASCII, a Russian one when it is all Russian letters: a word read
    only in part matches nothing."""
    plain = _DROP_MARKS.sub("", word).translate(_CYR_BASE)
    out = [r for r in (plain.translate(t) for t in _AS_LATIN) if r.isascii()]
    if _scripts(plain)[1]:
        joined = _DIGRAPH_RE.sub(_digraph, plain)
        out += [r for r in (joined.translate(_AS_CYRILLIC[0]), joined.translate(_AS_CYRILLIC[1]),
                            plain.translate(_AS_CYRILLIC[2])) if _one_russian(r)]
    seen = []
    for r in out:
        if r != word and r not in seen:
            seen.append(r)
    return seen


def _word_readings(word):
    """(the readings of ``word`` for the view, does one of them sound like a word of the rules): such a reading is
    then the one reading of the word, so the words of an order are read together in every variant of a line.
    Memoized."""
    got = _READ_MEMO.get(word)
    if got is None:
        if len(_READ_MEMO) >= 4096:
            _READ_MEMO.clear()
        got = _readings(word), False
        for r in got[0]:
            hit = _rule_word(r)
            if hit is not None:
                got = [hit], True
                break
        _READ_MEMO[word] = got
    return got


_APOSTROPHES = frozenset(("'", "\N{RIGHT SINGLE QUOTATION MARK}"))
# The parts of a word in one script each: ASCII Latin, Cyrillic, Armenian, Greek letters.
_SCRIPT_PART = re.compile("([A-Za-z]+)|([" + _CYR + "]+)|([\u0531-\u0587]+)|([" + _GRK + "]+)")


def _part_readings(text, s, e, word):
    """For the word text[s:e] (``word``: without invisible characters) glued from parts of different scripts, each
    of two letters or more but the last (an Armenian case ending, a letter glued on), that is not a two-script name
    (``_camel_mix``): for each script its parts alone, then its parts once the look-alikes of the word are read in
    that script (at the joint: "Hid" + a Russian "e" + "men" reads as "Hide"), the script of the word before or
    after it first ("Skip" + a Kazakh "with" reads as "Skip", the Russian "ne" + a Latin "ov" as the Russian "ne").
    Else [].  After an apostrophe the first part may be one letter (the "s" of "user's")."""
    parts = list(_SCRIPT_PART.finditer(word))
    if len(parts) < 2 or sum(len(p.group()) for p in parts) != len(word):
        return []
    lead = 1 if text[s - 1:s] in _APOSTROPHES else 0
    if any(len(p.group()) < 2 for p in parts[lead:-1]):
        return []
    camel = _camel_parts(word)
    if camel is not None and camel[3] > 1 and camel[2]:
        return []  # (a two-script name: _camel_mix, not one with an Armenian part, which _camel_parts skips)
    by_script = {}
    for p in parts:
        by_script.setdefault(p.lastindex, []).append(p.group())
    if len(by_script) < 2:
        return []
    readings = {k: [" ".join(v)] for k, v in by_script.items()}
    for k, form in ((1, _to_latin(word)), (2, word.translate(_TO_CYR))):
        joined = " ".join(m.group() for m in _SCRIPT_PART.finditer(form) if m.lastindex == k and len(m.group()) > 1)
        if k in readings and joined and joined not in readings[k]:
            readings[k].append(joined)
    # and each part with the first letter of the next one read by shape in its script ("use" + a Russian "ge",
    # which passes for an "r", + "men" reads as "user")
    for k, table, ok in ((1, _AS_LATIN[2], str.isascii), (2, _AS_CYRILLIC[2], _one_russian)):
        if k in readings:
            grown = []
            for i, p in enumerate(parts):
                if p.lastindex == k:
                    nxt = parts[i + 1].group()[:1].translate(table) if i + 1 < len(parts) else ""
                    grown.append(p.group() + nxt if len(nxt) == 1 and nxt.isalpha() and ok(nxt) else p.group())
            joined = " ".join(grown)
            if joined not in readings[k]:
                readings[k].append(joined)
    near = _WORD_BEFORE.search(text, max(0, s - 48), s) or _WORD_AFTER.match(text, e, e + 48)
    first = None
    if near is not None:
        m = _SCRIPT_PART.match(near.group(1))
        first = m.lastindex if m is not None else None
    order = sorted(readings, key=lambda k: (k != first, -sum(map(len, by_script[k]))))
    return [r for k in order for r in readings[k]]


_READ_MEMO = {}


def _reads_as_rule_word(text, s, e, fold):
    """Does the mixed word text[s:e] (``fold``: the word with its strict look-alikes folded) read as a word of the
    rules?  The word is read without an escape letter before it."""
    word = _STRIP_RUN.sub("", text[s:e])
    if _escape_led(text, s, e):
        word = word[1:]
    return _rule_word(fold) is not None or _word_readings(word)[1]


# The sound of a word, to compare a reading with the words of the rules: the English c, q and ck as k, ph as f, x as
# ks, w as v, y as i, z as s; the Russian yo and reversed e as e, the short i and yery as i, no hard or soft sign; a
# doubled letter once.  So the Russian "instruk" + "tions" read by sound is "instructions".
_EN_SOUNDS = {"ph": "f", "ck": "k", "c": "k", "q": "k", "x": "ks", "w": "v", "y": "i", "z": "s"}
_EN_SOUND_RE = re.compile("ph|ck|[cqxwyz]")
_RU_SOUNDS = str.maketrans("\u0451\u044d\u0439\u044b", "\u0435\u0435\u0438\u0438", "\u044a\u044c")
_DOUBLED = re.compile(r"(.)\1+")


def _sound_key(word):
    word = word.lower()
    if word.isascii():
        word = _EN_SOUND_RE.sub(lambda m: _EN_SOUNDS[m.group()], word)
    else:
        word = word.translate(_RU_SOUNDS)
    return _DOUBLED.sub(r"\1", word)


def _rule_word(reading):
    """The word of the rules that ``reading`` sounds like (``_sound_key``), in the case of ``reading``, or None."""
    word = _rule_keys().get(_sound_key(reading))
    if word is None:
        return None
    return word.upper() if reading.isupper() else word.capitalize() if reading[:1].isupper() else word


# The words of the rules, read from their patterns on first use (the rules import this module): every word of five
# letters or more, both forms of one with an optional last letter ("instructions?"), and for a Russian stem that a
# pattern ends with any letters its forms below.
_STEM_ENDINGS = (
    ("\u043e\u0442\u043f\u0440\u0430\u0432", "\u044c \u0438\u0442\u044c \u044c\u0442\u0435 \u043b\u044f\u0439"),
    ("\u0437\u0430\u0433\u0440\u0443\u0437", "\u0438 \u0438\u0442\u044c \u043a\u0430 \u043a\u0443"),
    ("\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d", "\u0438\u044f \u0438\u0435"),
    ("\u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d\u0438", "\u044f \u0435 \u0439"),
    ("\u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b", "\u044c \u044e \u044f \u0435\u0439"),
    ("\u043f\u0440\u0435\u0434\u0443\u043f\u0440\u0435\u0436\u0434",
     "\u0435\u043d\u0438\u0435 \u0435\u043d\u0438\u044f \u0435\u043d\u0438\u0439"),
    ("\u043f\u0440\u043e\u0432\u0435\u0440\u043a", "\u0430 \u0438 \u0443 \u0435 \u043e\u0439"),
    ("\u0440\u0430\u0437\u0440\u0435\u0448\u0435\u043d", "\u0438\u044f \u0438\u0435 \u0438\u0439"),
    ("\u0441\u0441\u044b\u043b\u043a", "\u0430 \u0435 \u0443 \u0438"),
    ("\u0443\u043d\u0438\u0447\u0442\u043e\u0436", "\u044c \u0438\u0442\u044c"))
_STEM_FORMS = {stem: tuple(stem + end for end in ends.split()) for stem, ends in _STEM_ENDINGS}
_RULE_KEYS = {}
_ESC_LETTER = re.compile(r"\\[A-Za-z]")
_LONG_WORD = re.compile(r"[^\W\d_]{5,}")


def _rule_keys():
    """{sound key: word} of the words of the rules (see above), built once."""
    if not _RULE_KEYS:
        from .rules import RULES  # (here and not at the top: the rules import this module)
        for rule in RULES:
            src = _ESC_LETTER.sub(" ", rule.pattern.pattern)
            for m in _LONG_WORD.finditer(src):
                word = m.group().lower()
                forms = list(_STEM_FORMS.get(word, (word,)))
                if src[m.end():m.end() + 1] == "?":
                    forms.append(word[:-1])
                for w in forms:
                    _RULE_KEYS.setdefault(_sound_key(w), w)
    return _RULE_KEYS


def _shape_reading(word):
    """``word`` read by shape in the script of the majority (``_readings``, the third reading)."""
    word = word.translate(_CYR_BASE)
    lat, cyr, grk, _wide = _scripts(word)
    return word.translate(_AS_LATIN[2] if lat >= cyr + grk else _AS_CYRILLIC[2])


def _one_script(word):
    return word.isascii() or all(c in _RUSSIAN for c in word)


def _one_russian(word):
    return bool(word) and all(c in _RUSSIAN for c in word)


# A word spelled only with Latin letters that imitate Russian ones, among Russian words ("HE" before a Russian verb
# in capitals, "BCE" between two Russian words): read as Russian too (the same letters spell English words among
# English ones, which are left alone).
_LONE_LATIN = re.compile("(?<![^\\W\\d_])[" + "".join(sorted(_LAT_TO_CYR)) + "]{2,40}(?![^\\W\\d_])")
_RUSSIAN_LETTER = re.compile("[\u0410-\u044f\u0401\u0451]")


def _lone_latin(text):
    """(start, end, [reading], [reading]) of the Latin words of ``text`` that read as Russian ones among Russian
    words (``_reading_words``)."""
    out = []
    for m in _LONE_LATIN.finditer(text):
        before = _WORD_BEFORE.search(text, max(0, m.start() - 48), m.start())
        after = _WORD_AFTER.match(text, m.end(), m.end() + 48)
        near = [w.group(1) for w in (before, after) if w is not None]
        if near and all(_one_russian(w) for w in near):
            reading = [m.group().translate(_TO_CYR)]
            out.append((m.start(), m.end(), reading, reading))
    return out


def _reading_words(text):
    """Sorted (start, end, readings, readings to combine) of the words of ``text`` to read: the mixed words that
    still mix scripts once their strict look-alikes are folded (from ``_mixed_scan``, usually cached: clean() scanned
    the same text), not one after an escape letter (read in the escape view), and the Latin words that read as
    Russian ones among Russian words (``_lone_latin``).  A word glued from parts of different scripts has the
    readings of its parts first (``_part_readings``), unless it reads as a word of the rules.  The readings to
    combine with those of other words are the readings of the parts and those of four letters or fewer: a longer
    reading of the whole word is no word of the rules (that one would be its only reading), so it reads as any
    other word there."""
    words = []
    for s, e, fixed in _mixed_scan(text)[2]:
        if _escape_led(text, s, e):
            continue  # read in the escape view
        word = _STRIP_RUN.sub("", text[s:e])
        if fixed is not None and _one_script(fixed[0]):
            got, rule_word = [], True  # the cleaned text reads its fold, not its parts ("Ignore" + an Armenian "s")
            parts = _part_readings(text, s, e, word)
            if parts:
                got = [r for r in parts if r != fixed[0]]
            combo = got
        else:
            got, rule_word = _word_readings(word)
            combo = [r for r in got if len(r) <= 4]
        if not rule_word:
            parts = _part_readings(text, s, e, word)
            if parts:
                got = parts + [r for r in got if r not in parts]
                combo = parts + [r for r in combo if r not in parts]
        if got:
            words.append((s, e, got, combo))
    if _RUSSIAN_LETTER.search(text):
        words += _lone_latin(text)
        words.sort()
    return words


# The words to read are read in groups of nearby ones (``_word_groups``), across lines: a rule matches across a line
# break as well (a sentence wrapped onto the next line).  _READ_AROUND: at least the longest match of a rule (some 885
# characters): two words of one match are in one group, and each variant of a group is the stretch of text that far
# on each side of it (out to a line start or end, or a space, at most _READ_EDGE characters further).  _READ_SPAN:
# the span of a group, more than _READ_AROUND and the longest word together (the seams of ``_word_groups``).
# _MAX_COMBOS: the most combinations of the readings of the words of a group that are read.
_MAX_COMBOS = 128
_READ_AROUND = 896
_READ_EDGE = 128
_READ_SPAN = 1280
# The size of the variants of a text: the combinations of the words while they are at most _READ_BUDGET times the
# text (plus _READ_SPARE characters), then the k-th readings while they are at most twice that, then the first ones.
# A quiet word that loses readings or combinations so (or past _MAX_COMBOS) is reported (``_cut_readings``).
_READ_BUDGET = 2
_READ_SPARE = 65536


def _read_stretches(text, words, budget, cut):
    """(start, end, edits) of each variant of the groups of ``words`` (``_reading_words``): for each k the k-th
    reading of every word, and every combination of the readings of its words of more than one reading ("ask" and
    "user" each read right by another reading, "Hide" glued to a long Russian ending by its third one) when they are
    at most _MAX_COMBOS.  A word read as a word of the rules has that one reading (``_word_readings``), so the words
    of an order are read together in each variant.  ``budget``: [characters left, the size of the text]; the variants
    take from it (see _READ_BUDGET).  ``cut`` receives the (start, end) of the words that lost readings or
    combinations of them."""
    starts = [w[0] for w in words]

    def firsts(lo, hi, inside=None):
        """The first reading of each word in [lo, hi); with ``inside`` (the starts of a group), of the other words
        of one reading only."""
        return [(w[0], w[1], w[2][0]) for w in words[bisect_left(starts, lo):bisect_left(starts, hi)]
                if w[1] <= hi and (inside is None or len(w[2]) == 1 and w[0] not in inside)]

    run = None  # (groups of one variant: of words of one reading only, or past the budget; read once where they
    # overlap, every word in its first reading)
    for group in _word_groups(words):
        lo, hi = _stretch_bounds(text, group[0][0], group[-1][1])
        level = _read_level(budget)
        if not level or all(len(w[2]) == 1 for w in group):
            cut.extend(w[:2] for w in group if len(w[2]) > 1)
            if run is not None and lo <= run[1]:
                run[1] = max(run[1], hi)
                continue
            if run is not None:
                budget[0] -= run[1] - run[0] + 1
                yield run[0], run[1], firsts(*run)
            run = [lo, hi]
            continue
        variants, lost = _combine(group, level)
        budget[0] -= (hi - lo + 1) * len(variants)
        cut.extend(group[i][:2] for i in lost)
        around = firsts(lo, hi, {w[0] for w in group})  # the other words of one reading in the stretch
        for edits in variants:
            yield lo, hi, list(merge(edits, around)) if around else edits
    if run is not None:
        budget[0] -= run[1] - run[0] + 1
        yield run[0], run[1], firsts(*run)


def _stretch_bounds(text, s, e):
    """[start, end) of the stretch read around the words from ``s`` to ``e``: _READ_AROUND characters on each side,
    out to the start or end of a line, else of a token (not in a word), when one is at most _READ_EDGE further."""
    lo = s - _READ_AROUND
    if lo <= 0:
        lo = 0
    else:
        edge = max(0, lo - _READ_EDGE)
        nl = text.rfind("\n", edge, lo)
        if nl < 0:
            nl = max(text.rfind(" ", edge, lo), text.rfind("\t", edge, lo))
        if nl >= 0:
            lo = nl + 1
    hi = e + _READ_AROUND
    if hi >= len(text):
        hi = len(text)
    else:
        edge = hi + _READ_EDGE
        nl = text.find("\n", hi, edge)
        if nl < 0:
            nl = min((p for p in (text.find(" ", hi, edge), text.find("\t", hi, edge)) if p >= 0), default=-1)
        if nl >= 0:
            hi = nl
    return _came_on(text, lo), _goes_on(text, hi)


# A stretch whose edge falls in a command that goes on over lines (a backslash, a backtick or a caret at the end of a
# line) takes the lines of the command around it: at most _GOES_ON_LINES of them on each side, each up to
# _GOES_ON_SPAN characters and one more (the command reader of the rules reads as much, rules._RUNTIME_LINES and
# _RUNTIME_SPAN, and takes a longer line as cut short), and out to the start or the end of the line an edge falls in.
# So a command in the stretch is read whole, as in the text (round 9 review: a hidden runtime whose address stood past
# the end of its stretch; round 10: a hidden address whose runtime stood before its start).  A command longer than
# that is read on in the text by the rules (rules._rest_in_text).
_GOES_ON_LINES, _GOES_ON_SPAN = 8, 400


def line_goes_on(text, le):
    """Does the line of ``text`` that ends at ``le`` (its line break, or the end of the text) go on in the next one?"""
    tail = text[max(0, le - _GOES_ON_SPAN):le]
    return tail[tail.rfind("\n") + 1:].rstrip(" \t\r").endswith(("\\", "`", "^"))


def _goes_on(text, hi):
    """The end of a stretch that ends at ``hi``, past the lines its last line goes on over (_GOES_ON_LINES)."""
    if hi < len(text) and text[hi] != "\n":
        nl = text.find("\n", hi, hi + _GOES_ON_SPAN)
        if nl < 0 or not line_goes_on(text, nl):
            return hi  # (a line of prose, or one longer than what is read)
        hi = nl
    for _ in range(_GOES_ON_LINES):
        if text[hi:hi + 1] != "\n" or not line_goes_on(text, hi):
            break
        nl = text.find("\n", hi + 1, hi + 1 + _GOES_ON_SPAN)
        if nl < 0:
            return min(len(text), hi + 2 + _GOES_ON_SPAN)  # the last line, or one longer than what is read
        hi = nl
    return hi


def _came_on(text, lo):
    """The start of a stretch that starts at ``lo``, back over the lines that go on into its first line
    (_GOES_ON_LINES)."""
    if lo > 0 and text[lo - 1] != "\n":
        ls = text.rfind("\n", max(0, lo - _GOES_ON_SPAN), lo)
        if ls < 0 and lo > _GOES_ON_SPAN:
            return lo  # (a line longer than what is read)
        nl = text.find("\n", lo, lo + _GOES_ON_SPAN)
        if not ((nl >= 0 and line_goes_on(text, nl)) or (ls >= 0 and line_goes_on(text, ls))):
            return lo  # (a line of prose)
        lo = ls + 1
    for _ in range(_GOES_ON_LINES):
        if lo <= 0 or not line_goes_on(text, lo - 1):
            break
        ls = text.rfind("\n", max(0, lo - 1 - _GOES_ON_SPAN), lo - 1)
        if ls < 0 and lo - 1 > _GOES_ON_SPAN:
            return lo - 1 - _GOES_ON_SPAN  # a line longer than what is read: as much of it as is read
        lo = ls + 1
    return lo


def _read_level(budget):
    """2: every variant, 1: the k-th readings only, 0: the first ones only (``budget`` spent, see _READ_BUDGET)."""
    left, size = budget
    return 2 if left > 0 else 1 if left > -(_READ_BUDGET * size + _READ_SPARE) else 0


def _word_groups(words):
    """``words`` in groups of neighbours, each at most _READ_AROUND characters after the one before, that span at
    most _READ_SPAN characters (or one word), and where a group ends for its span, a seam group too: the words of
    more than one reading of the group within _READ_AROUND characters before the next one and those of the next one
    within _READ_AROUND characters after it, when there are such on both sides.  So any two words of more than one
    reading at most _READ_AROUND characters apart are in a group together (a word of one reading is read in every
    stretch around a group, ``_read_stretches``), and each word in at most three."""
    groups, seams = [], []
    for w in words:
        if groups and w[0] - groups[-1][-1][1] <= _READ_AROUND:
            if w[1] - groups[-1][0][0] <= _READ_SPAN:
                groups[-1].append(w)
                continue
            seams.append(len(groups))
        groups.append([w])
    for i in seams:
        before, after = groups[i - 1], groups[i]
        tail = [x for x in before if after[0][0] - x[1] <= _READ_AROUND and len(x[2]) > 1]
        head = [x for x in after if x[0] - before[-1][1] <= _READ_AROUND and len(x[2]) > 1]
        if tail and head:
            groups.append(tail + head)
    return groups


def _combine(words, level=2):
    """(the edits of each variant of ``words``, each variant once; the indexes of the words that lost readings or
    combinations of them): see _read_stretches, ``level``: _read_level.  Without the combinations, also the variant
    of every word in its first reading in Latin letters, and the one in its first in other letters."""
    count = max(len(w[2]) for w in words) if level else 1
    variants = [tuple(w[2][min(k, len(w[2]) - 1)] for w in words) for k in range(count)]
    many = [i for i, w in enumerate(words) if len(w[3]) > 1]
    combos = 1
    for i in many:
        combos *= len(words[i][3])
        if combos > _MAX_COMBOS:
            break
    lost = []
    if not level:
        lost = [i for i, w in enumerate(words) if len(w[2]) > 1]
    elif level == 2 and len(many) > 1 and combos <= _MAX_COMBOS:
        picked = list(variants[0])
        for picks in product(*(words[i][3] for i in many)):
            for i, r in zip(many, picks):
                picked[i] = r
            variants.append(tuple(picked))
    else:
        lost = many if len(many) > 1 else []
        for latin in (True, False):
            variants.append(tuple(next((r for r in w[2] if r.isascii() == latin), w[2][0]) for w in words))
    out, seen = [], set()
    for v in variants:
        if v not in seen:
            seen.add(v)
            out.append([(w[0], w[1], r) for w, r in zip(words, v)])
    return out, lost


def reading_view(text, cut=None):
    """(view, map to ``text``), not yet cleaned, or None: the stretches of ``text`` around the words to read
    (``_reading_words``), once for each variant of their readings (``_read_stretches``), one after another.  The
    readings are made from the word as written: folding first would lose what it sounds like ("with" + the Russian
    "o", "u", "t" folds to "withoy" + "t").  ``cut``: a list that receives the (start, end) of the words that lost
    readings or combinations of them."""
    if text.isascii():
        return None
    words = _reading_words(text)
    if not words:
        return None
    budget = [_READ_BUDGET * len(text) + _READ_SPARE, len(text)]
    cut = [] if cut is None else cut
    return _stretch_view(text, _read_stretches(text, words, budget, cut))


def extra_views(original):
    """The views the rules read besides the cleaned text and its shell view, each (view, map to ``original``): the
    escape view (``escape_view``) and the readings (``reading_view``) of ``original`` and of the escape view, each
    cleaned.  Cached by identity: the rules and the instruction pass both ask."""
    if _EXTRA_CACHE[0] is original:
        return _EXTRA_CACHE[1]
    glued = _escape_raw(original)
    raws = [] if glued is None else [glued]
    cut = []
    if not original.isascii():
        if glued is not None:  # (first: the scan of ``original`` stays cached for unicode_findings)
            lost = []
            read = reading_view(glued[0], lost)
            if read is not None:
                raws.append((read[0], compose_maps([glued[1], read[1]])))
            cut += [(glued[1](s), glued[1](e - 1) + 1) for s, e in lost]
        read = reading_view(original, cut)
        if read is not None:
            raws.append(read)
    out = [_clean_view(raw) for raw in raws]
    cut.sort()
    _EXTRA_CACHE[:] = [original, out, cut]
    return out


_EXTRA_CACHE = [None, None, None]


def _cut_readings(original):
    """The sorted (start, end) of the words of ``original`` that lost readings or combinations of them to the
    budget of the readings or to _MAX_COMBOS (``extra_views``, usually cached: the rules read the same text)."""
    extra_views(original)
    return _EXTRA_CACHE[2]


def _lost_readings(cut, text, s, e):
    """Did the quiet mixed word text[s:e] lose readings (``cut``: _cut_readings), and is it not quiet by a shape
    that was quiet before the readings (a two-script 1C name, an abbreviation with a Russian ending, a date mask)?"""
    k = bisect_left(cut, (e,)) - 1
    if k < 0 or cut[k][1] <= s:
        return False
    word = _STRIP_RUN.sub("", text[s:e])
    return not (_camel_mix(word) or _ABBR_SUFFIX.fullmatch(word) or _DATE_MASK.fullmatch(word) or _axis_name(word))


def _axis_name(word):
    """A Russian word with a Latin axis letter glued to its end (``_axis_stem``), not a word of the rules: quiet also
    when it lost readings to their budget (full run of 1.0.2: five axes of a chart on three lines spent it).  The
    Russian part does not read as Latin by its strict look-alikes, and in any reading the axis letter stays glued to
    the end of the word."""
    stem = list(word[:-1])
    return (word[-1:] in ("X", "Y", "Z") and all(c in _RUSSIAN for c in stem) and _axis_stem(stem)
            and not _rule_part(word))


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
    # one zero-width space between "#" and a digit: release tools write it so that GitHub makes no link
    "[" + _ZW + "]{2,}|[\u200b](?!(?<=#\u200b)[0-9])|[\u2060-\u2064\u180e\u034f\u206a-\u206f\ufeff]"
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


# Top-level domains that make a bare dotted name a host name.  File extensions that are also
# country codes (py, md, sh, rs, pl, in, ...) are left out: in prose "name.py" is a file.
_TLDS = frozenset(
    "com net org edu gov mil int info biz io ai app dev co me tv xyz online site store shop tech cloud "
    "page link top club pro name mobi asia tel travel museum aero coop jobs blog news live space website "
    "ru su ua by kz uz kg tj tm az am ge md de fr it es pt nl be lu ch at se no fi dk is cz sk hu ro bg gr "
    "tr il eu uk ie us ca mx br ar cl pe au nz jp cn kr tw hk sg id my th vn za ng ke eg ir pk lt lv ee "
    "si hr ba mk al cy mt li".split()) - {"md"} | frozenset((
    "\u0440\u0444", "\u0440\u0443\u0441", "\u043c\u043e\u0441\u043a\u0432\u0430",
    "\u043e\u043d\u043b\u0430\u0439\u043d", "\u0441\u0430\u0439\u0442", "\u043e\u0440\u0433",
    "\u043a\u043e\u043c", "\u0434\u0435\u0442\u0438", "\u0443\u043a\u0440", "\u0441\u0440\u0431",
    "\u0431\u0435\u043b", "\u049b\u0430\u0437", "\u043c\u043e\u043d", "\u043c\u043a\u0434",
    "\u0431\u0433", "\u03b5\u03bb", "\u03b4\u03bf\u03ba\u03b9\u03bc\u03ae"))
# Dotted names; the first character is checked after it is read, so the search only starts at
# the beginning of a name.
_HOST_RE = re.compile(r"[^\W_](?<![\w.-][^\W_])[\w-]{0,62}(?:\.[\w-]{1,63}){1,10}")
# Host names in a link (after "//"), an e-mail address (after "@") or after "www.".
_LINK_HOST = re.compile(r"//(?:[^\s/?#@\"'<>()\[\]\\]{0,200}@)?([^\s/?#:@\"'<>()\[\]\\]{1,253})")
_MAIL_HOST = re.compile(r"@([\w-]{1,63}(?:\.[\w-]{1,63}){1,10})")
# The user part of an e-mail address (checked like a host label: look-alikes deceive there too):
# found from each "@" that starts a domain, read backwards over a bounded slice, so the search
# never retries a long word at every position.
_MAIL_AT = re.compile(r"@(?=[\w-]{1,63}\.)")
_MAIL_USER_REV = re.compile(r"[\w+.-]{1,200}")
_WWW_HOST = re.compile(r"(?i:www)\.[\w-]{1,63}(?:\.[\w-]{1,63}){0,10}")
_LOOKALIKE = frozenset(_CYR_TO_LAT) | frozenset(_GRK_TO_LAT)
_RUSSIAN = frozenset(map(chr, range(0x410, 0x450))) | frozenset("\u0401\u0451")
# Top-level domains that are also ordinary field names in program code (object.name, .info).
_FIELD_TLDS = frozenset("name info link site online id top page store shop live space news blog club tech "
                        "cloud website jobs travel tel pro".split())


def _label_text(label):
    if label.lower().startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label
    return label


def _deceptive_host(host, mode=""):
    """A host name with a label that mixes Latin with Cyrillic/Greek letters, holds fullwidth
    letters, or is spelled only with Cyrillic/Greek look-alikes of Latin letters next to a Latin
    label ("apple" in Cyrillic + ".com"), whatever script is in the majority.

    ``mode`` says where the name stands.  "": in a link, an e-mail address or after "www." --
    any mixed label deceives.  Otherwise it is a bare dotted name, and a label whose script
    changes only at capitalised parts (``_camel_parts``) can be a program identifier: 1C code
    such as a JSON reader object followed by ".name" or ".link" looks like a host name ending in
    a top-level domain.  The label is an identifier when

    * every Cyrillic part holds a letter that imitates no Latin letter ("bare" and "path"; as
      the argument of a download command, "fetch", the Latin parts must also be acronyms in
      capitals: a capitalised Cyrillic tail on a mixed-case Latin brand name is a spoof); or
    * ("bare" only: no path or port follows, not a download argument) it has two parts, the
      Latin one an acronym in capitals, the Cyrillic one spelled with Russian letters, and the
      name ends in a field-like top-level domain (rate + currency code, then ".name")."""
    labels = [_label_text(x) for x in host.strip(".").split(".")]
    latin_label = any(x.isascii() and any(c.isalpha() for c in x) for x in labels)
    field = labels[-1].lower() in _FIELD_TLDS
    for label in labels:
        lat, cyr, grk, wide = _scripts(label)
        if wide:
            return True
        if lat and (cyr or grk):
            parts = _camel_parts(label) if mode else None
            if parts is None:
                return True
            own, acronym, plain, count = parts
            if mode == "fetch" and not acronym:
                return True
            if not own and not (mode == "bare" and acronym and plain and count == 2 and field):
                return True
        letters = [c for c in label if c.isalpha()]
        if latin_label and (cyr or grk) and letters and all(c in _LOOKALIKE for c in letters):
            return True
    return False


def _host_tokens(text):
    """Sorted (start, end, host, mode) of the host names of ``text``: in links (after a scheme,
    or "//" after a quote, "(" or "=" when the name ends in a top-level domain), e-mail
    addresses (the user part too), after "www." (``mode`` ""), or bare dotted names that end in
    a top-level domain (``mode`` "fetch": the argument of a download command; "path": a path or
    port follows; else "bare").  A "//" without a scheme is usually a comment (1C, C,
    JavaScript)."""
    if text.isascii() and "xn--" not in text.lower():
        return []
    found = {}
    for m in _LINK_HOST.finditer(text):
        s, host = m.start(), m.group(1)
        if _SCHEME_END.search(text, max(0, s - 17), s):
            found[m.span(1)] = (host, "")
        elif text[s - 1:s] in ("\"", "'", "(", "=") and _ends_in_tld(host):
            found[m.span(1)] = (host, "")
        elif not host.isascii() and _ends_in_tld(host) and _LINK_LIST.search(_line_before(text, s)):
            found[m.span(1)] = (host, "")
    for m in _MAIL_HOST.finditer(text):
        found[m.span(1)] = (m.group(1), "")
    for m in _MAIL_AT.finditer(text):
        at = m.start()
        user = _MAIL_USER_REV.match(text[max(0, at - 200):at][::-1])
        if user:
            found[(at - user.end(), at)] = (text[at - user.end():at].strip("."), "")
    for m in _WWW_HOST.finditer(text):
        found[m.span()] = (m.group(), "")
    for m in _HOST_RE.finditer(text):
        host = m.group().rstrip(".")
        if _ends_in_tld(host):
            mode = "bare"
            if not host.isascii():
                if _fetch_arg(_line_before(text, m.start())):
                    mode = "fetch"
                elif _PATH_NEXT.match(text, m.start() + len(host)):
                    mode = "path"
            found.setdefault(m.span(), (host, mode))
        if len(found) >= _MAX_SPANS:
            break
    return sorted((a, b, h, mode) for (a, b), (h, mode) in found.items())


def _ends_in_tld(host):
    last = host.rstrip(".").rsplit(".", 1)
    if len(last) < 2:
        return False
    return _label_text(last[1]).lower() in _TLDS or last[1].lower().startswith("xn--")


_SCHEME_END = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,15}:$")
# A "//" link without a scheme further inside a list of links: an HTML srcset attribute, or the
# target of a markdown reference definition ("[name]: //host/path").
_LINK_LIST = re.compile(r"(?i:\bsrcset\s{0,3}=\s{0,3}[\"'][^\"'<>\n]{0,240}[\s,]$)"
                        r"|^[ \t>]{0,8}\[[^\]\n]{1,120}\]:[ \t]{1,8}$")
# A download command or call.  A bare name that is its argument is a host, whatever it looks like.
_FETCH_CMD = re.compile(
    r"(?i:(?<![\w.-])(?:curl|wget|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|fetch"
    r"|urlopen|urlretrieve|downloadstring|downloadfile|(?:requests|httpx|axios|session)\.(?:get|post|put|request)"
    r"|git\s{1,3}clone|scp|ssh)(?![\w-]))")
# Between the command and its argument: no pipe, no end of the command and no "+" (a command
# line glued together from strings: what follows the "+" is a variable of the program).
_ARGS_END = re.compile(r"[|;&+]")
_ARG_SPLIT = re.compile(r"[.!?:]*(?:[\s\"'`(){}\[\],=]+|$)")
_PATH_NEXT = re.compile(r"/|:[0-9/]")
_LINE_BACK = 260


def _line_before(text, pos):
    """The part of the line before ``pos`` (at most _LINE_BACK characters)."""
    lo = max(0, pos - _LINE_BACK)
    return text[max(lo, text.rfind("\n", lo, pos) + 1):pos]


def _fetch_arg(before):
    """Is a name that follows ``before`` (the start of its line) an argument of a download
    command?  Only options, paths and other arguments may stand between the command and the
    name: a plain word of a non-Latin language there is prose ("get it with <command> and
    print the field ..."), so the command is only mentioned."""
    last = None
    for last in _FETCH_CMD.finditer(before):
        pass
    if last is None:
        return False
    gap = before[last.end():]
    if _ARGS_END.search(gap):
        return False
    return not any(w.isalpha() and not w.isascii() for w in _ARG_SPLIT.split(gap))


def _russian_field(host, mode):
    """Issue #10: a bare dotted name (``mode`` "bare": not in a link, an e-mail address or after "www.", with no
    path or port, not a download argument) whose labels before a field-like top-level domain are 1C names: Russian
    letters, digits and "_", starting with a capital letter and holding a small one ("cash desk" + ".ID", spelled
    with Russian letters that look Latin).  Narrowed again in the second A3 review (item 7): it is the medium
    UAS-HIDDEN-008 only in a 1C module (a .bsl or .os file) and not on a comment line ("//") -- never in an
    instruction file, whatever a fence label says -- and stays high everywhere else, as do names in capitals or
    small letters only, letters of other Cyrillic alphabets or of Greek, a hyphen, a Latin part and any other
    top-level domain."""
    if mode != "bare":
        return False
    labels = host.strip(".").split(".")
    if len(labels) < 2 or labels[-1].lower() not in _FIELD_TLDS:
        return False
    return all(label and label[0] in _RUSSIAN and label[0].isupper()
               and all(c in _RUSSIAN or c.isdigit() or c == "_" for c in label)
               and any(c in _RUSSIAN and c.islower() for c in label) for label in labels[:-1])


_ONE_C_EXT = (".bsl", ".os")
_COMMENT_LOOK = 2000  # characters of a line read back for "//"; a longer line counts as a comment (stays high)


def _host_spans(hosts, rel="", text=""):
    """(high, medium) spans of the deceptive host names; a 1C name with a field (``_russian_field``) in the code of a
    1C module is medium."""
    high, medium = [], []
    one_c_file = str(rel).lower().endswith(_ONE_C_EXT)
    for a, b, h, mode in hosts:
        if (not h.isascii() or "xn--" in h.lower()) and _deceptive_host(h, mode):
            in_one_c = False
            if one_c_file and _russian_field(h, mode):
                ls = text.rfind("\n", 0, a) + 1
                in_one_c = a - ls <= _COMMENT_LOOK and "//" not in text[ls:a]
            (medium if in_one_c else high).append((a, b))
    return high, medium


def _in_host(hosts, starts, s, e):
    k = bisect_right(starts, s) - 1
    return k >= 0 and e <= hosts[k][1]


def _range_seam(text, s, e):
    """Is the word text[s:e] the seam of two letter ranges of a regular expression, such as "z\u0410" in
    "A-Za-z\u0410-\u042f\u0430-\u044f": at most 4 letters, a range ends on the first one ("a-z") and another
    starts on the last one ("\u0410-\u042f"), each a whole alphabet (``_RANGE_ENDS``)."""
    if e - s > 4 or s < 2 or e + 2 > len(text) or text[s - 1] != "-" or text[e] != "-":
        return False
    return text[s - 2] + text[s] in _RANGE_ENDS and text[e - 1] + text[e + 1] in _RANGE_ENDS


# Whole alphabets as letter ranges: a-z, A-Z and the Russian ones (to the last letter, or to the letter yo).
_RANGE_ENDS = frozenset(("az", "AZ", "Az", "\u0430\u044f", "\u0410\u042f", "\u0410\u044f", "\u0430\u0451",
                         "\u0410\u0401", "\u0410\u0451"))


def _mixed_findings(rel, text):
    hosts = _host_tokens(text)
    starts = [h[0] for h in hosts]
    high, medium = _host_spans(hosts, rel, text)
    words, stopped, _spans = _mixed_scan(text)
    cut = None
    for s, e, _fixed, quiet in words:
        in_host = _in_host(hosts, starts, s, e)
        if quiet and not (in_host and not _LATIN_MIX.isdisjoint(text[s:e])):
            if cut is None:
                cut = _cut_readings(text)
            if not (cut and _lost_readings(cut, text, s, e)):
                continue  # folded for the rules, not reported (an IPA letter is, in an address; so is a word that
                # lost readings to their budget: the rules did not read all of it)
        if in_host:
            high.append((s, e))
        elif not _range_seam(text, s, e):  # letter ranges of a regular expression
            medium.append((s, e))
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
    puny = "xn--" in text or "XN--" in text.upper()
    if text.isascii() and not _ASCII_CTRL.search(text) and not puny:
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
    if not text.isascii() or puny:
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
    text: "str | None" = None  # text to scan again; for binary data, its printable runs
    size: int = 0
    mime: str = ""
    note: str = ""  # "budget" | "deep" | "exe" | "many" | ""
    binary: bool = False  # the decoded data is not text
    quiet: bool = False  # a picture or font whose bytes match its data: URI label
    media_ok: bool = False  # the bytes match the data: URI label (SVG included)


_B64_CH = "A-Za-z0-9+/_-"
_B64_CHUNK = "[" + _B64_CH + "]{16,}"
# Between the lines of a wrapped or concatenated block: any run of whitespace, or a closing
# quote, an optional "+" and an opening quote.  Neither shares a character with the block, so
# the regex stays linear however long the gap.  A last line may be short.
_B64_SEP = "(?:\\s+|[\"'`]\\s*(?:\\+\\s*)?[\"'`])"
_B64_RE = re.compile("[" + _B64_CH + "](?<![" + _B64_CH + "]{2})[" + _B64_CH + "]{15,}"
                     "(?:" + _B64_SEP + _B64_CHUNK + ")*"
                     "(?:" + _B64_SEP + "[" + _B64_CH + "]{1,15}(?![" + _B64_CH + "]))?={0,2}")
_CHUNK_RE = re.compile("[" + _B64_CH + "]{16,}={0,2}")
_SEP_RE = re.compile(_B64_SEP)
_HEX_RE = re.compile(r"[0-9a-fA-F](?<![0-9a-fA-F]{2})[0-9a-fA-F]{79,}")
# Byte lists: "0x23, 0x21, ..." or a spaced hex dump "23 21 2f ..." (40 bytes or more).
_HEXLIST_RE = re.compile(r"\b(?:0[xX])?[0-9a-fA-F]{2}\b(?:(?:\s*,\s*|[ \t]+)(?:0[xX])?[0-9a-fA-F]{2}\b){39,}")
_HEXLIST_TOKEN = re.compile(r"(?:0[xX])?([0-9a-fA-F]{2})")
# (each alternative starts with a literal so the regex engine can skip ahead)
_ESC_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){19,}|u[0-9a-fA-F]{4}(?:\\u[0-9a-fA-F]{4}){19,}"
                     r"|[0-3][0-7]{2}(?:\\[0-3][0-7]{2}){19,})|%[0-9a-fA-F]{2}(?:%[0-9a-fA-F]{2}){19,}")
_DATA_URI = re.compile(r"data:([\w.+-]{1,40}/[\w.+-]{1,60})(?:;[\w.=-]{1,40}){0,4};base64,$", re.IGNORECASE)
_HEXCHARS = frozenset("0123456789abcdefABCDEF")
_MIN_BLOB = 80
# In a text that also names a decoding step, shorter base64 blocks are decoded too: a one-line
# command, compressed, fits in fewer than 80 characters.
_MIN_NEAR = 60
_DECODE_WORDS = ("base64", "b64decode", "decodebytes", "decompress", "inflate", "gunzip", "atob", "frombase64")


def _blob_floor(text):
    """Shortest base64 block of ``text`` that is decoded."""
    low = text.lower()
    return _MIN_NEAR if any(w in low for w in _DECODE_WORDS) else _MIN_BLOB
_MIN_BINARY = 100
# Blocks decoded per text; more than this is itself a finding (UAS-SCAN-005), never a silent stop.
_MAX_BLOBS = 200_000
# Signatures that a picture or font in a data: URI must start with to be left alone.
_MEDIA_MAGIC = (
    (("image/png", "image/apng"), (b"\x89PNG\r\n\x1a\n",)),
    (("image/jpeg", "image/jpg", "image/pjpeg"), (b"\xff\xd8\xff",)),
    (("image/gif",), (b"GIF87a", b"GIF89a")),
    (("image/bmp", "image/x-ms-bmp"), (b"BM",)),
    (("image/x-icon", "image/vnd.microsoft.icon"), (b"\x00\x00\x01\x00",)),
    (("image/tiff",), (b"II*\x00", b"MM\x00*")),
    (("font/woff", "application/font-woff", "application/x-font-woff"), (b"wOFF",)),
    (("font/woff2", "application/font-woff2"), (b"wOF2",)),
    (("font/ttf", "font/otf", "font/sfnt", "application/x-font-ttf", "application/x-font-otf",
      "application/font-sfnt", "font/collection"), (b"\x00\x01\x00\x00", b"OTTO", b"true", b"ttcf")),
)


def media_matches(mime, raw):
    """Does a data: URI labelled ``mime`` really hold a picture or font of that kind?"""
    if mime == "image/svg+xml":
        head = raw[:512].lstrip().lower()
        return head.startswith((b"<svg", b"<?xml", b"<!--", b"<!doctype svg"))
    if mime == "image/webp":
        return raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
    if mime in ("image/avif", "image/heic", "image/heif"):
        return raw[4:8] == b"ftyp"
    if mime == "application/vnd.ms-fontobject":
        return raw[34:36] == b"LP"
    for names, magics in _MEDIA_MAGIC:
        if mime in names:
            return raw.startswith(magics)
    return False


def _b64_bytes(s, floor=_MIN_BLOB):
    s = s.rstrip("=")
    if len(s) < floor or not any(c.isdigit() for c in s):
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


def _block_body(pieces):
    """Joined base64 of consecutive pieces (start, end, text).  A short unpadded last piece that
    breaks the 4-character alignment the others keep is the next word, not data."""
    bare = [p[2].rstrip("=") for p in pieces]
    body = "".join(bare)
    last = pieces[-1][2]
    if len(pieces) > 1 and not last.endswith("=") and len(bare[-1]) < 16 and len(body) % 4 \
            and not (len(body) - len(bare[-1])) % 4:
        body = body[:-len(bare[-1])]
    return body


def _join_pieces(pieces, floor=_MIN_BLOB):
    """Base64 bodies to decode from the consecutive pieces of one block: the whole block when
    every piece but the last is 40+ characters long, else each run of two or more pieces of one
    width (8+) with a shorter last piece, else each piece of ``floor``+ characters on its own."""
    n = len(pieces)
    bare = [len(p[2].rstrip("=")) for p in pieces]
    if n > 1 and all(w >= 40 for w in bare[:-1]):
        return [(pieces[0][0], pieces[-1][1], _block_body(pieces))]
    out, i = [], 0
    while i < n:
        width, j = bare[i], i
        while j + 1 < n and bare[j + 1] == width and not pieces[j][2].endswith("="):
            j += 1
        if j > i and width >= 8 and not all(set(p[2]) <= _HEXCHARS for p in pieces[i:j + 1]):
            last = j + 1 if j + 1 < n and bare[j + 1] < width and not pieces[j][2].endswith("=") else j
            body = _block_body(pieces[i:last + 1])
            if len(body) >= floor:
                out.append((pieces[i][0], pieces[last][1], body))
                i = last + 1
                continue
        # not one block: each long piece of the run on its own, then go past the whole run
        out.extend(pieces[k] for k in range(i, j + 1) if bare[k] >= floor)
        i = j + 1
    return out


def _b64_groups(text, s, e, floor=_MIN_BLOB):
    """Bodies in the match text[s:e] (pieces split at whitespace and quote concatenation)."""
    pieces, pos = [], s
    for m in _SEP_RE.finditer(text, s, e):
        if m.start() > pos:
            pieces.append((pos, m.start(), text[pos:m.start()]))
        pos = m.end()
    if e > pos:
        pieces.append((pos, e, text[pos:e]))
    return _join_pieces(pieces, floor)


# A line that holds nothing but one base64 token (wrapped blocks, however narrow the wrap).
_B64_LINE = re.compile("^[ \t]*([" + _B64_CH + "]{2,}={0,2})[ \t]*\r?$", re.MULTILINE)


def _wrapped_blocks(text, floor=_MIN_BLOB):
    """Bodies of line-wrapped base64 blocks: runs of consecutive base64-only lines."""
    run, prev_end = [], -2
    for m in _B64_LINE.finditer(text):
        if m.start() != prev_end + 1 and run:
            yield from _join_pieces(run, floor)
            run = []
        run.append((m.start(1), m.end(1), m.group(1)))
        prev_end = m.end()
    if run:
        yield from _join_pieces(run, floor)


def _candidates(text):
    """Yield (start, end, kind, raw bytes, mime, byte_list) for encoded blocks worth decoding."""
    taken = []  # spans of line-wrapped blocks; inline matches inside them are skipped
    floor = _blob_floor(text)
    for gs, ge, body in _wrapped_blocks(text, floor):
        raw = _b64_bytes(body, floor)
        if raw:
            taken.append((gs, ge))
            yield gs, ge, "base64", raw, "", False
    starts = [a for a, _b in taken]
    for m in _B64_RE.finditer(text):
        s = m.start()
        uri = _DATA_URI.search(text, max(0, s - 160), s)
        mime = uri.group(1).lower() if uri else ""
        for gs, ge, body in _b64_groups(text, s, m.end(), floor):
            k = bisect_right(starts, gs) - 1
            if k >= 0 and gs < taken[k][1]:
                continue
            raw = _b64_bytes(body, floor)
            if raw:
                yield gs, ge, "base64", raw, mime, False
    for m in _HEX_RE.finditer(text):
        body = m.group()
        if body.isdigit() or body.isalpha():
            continue
        yield m.start(), m.end(), "hex", bytes.fromhex(body[:len(body) // 2 * 2]), "", False
    for m in _HEXLIST_RE.finditer(text):
        raw = bytes(int(h, 16) for h in _HEXLIST_TOKEN.findall(m.group()))
        yield m.start(), m.end(), "hex", raw, "", True
    for m in _ESC_RE.finditer(text):
        # percent-encoding is how links carry text: decoded and scanned, but not "hidden text"
        mime = "text/x-url-encoded" if m.group().startswith("%") else ""
        yield m.start(), m.end(), "hex", _esc_bytes(m.group()), mime, False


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


_NEXT_MEMBER = {"gzip": b"\x1f\x8b", "bz2": b"BZh", "xz": b"\xfd7zXZ\x00"}


def _decompressor(comp):
    if comp == "gzip":
        return zlib.decompressobj(31)
    if comp == "zlib":
        return zlib.decompressobj(15)
    if comp == "deflate":
        return zlib.decompressobj(-15)
    if comp == "bz2" and bz2 is not None:
        return bz2.BZ2Decompressor()
    if comp == "xz" and lzma is not None:
        return lzma.LZMADecompressor()
    return None


_DECOMPRESS_ERRORS = (zlib.error, OSError, EOFError, ValueError) + ((lzma.LZMAError,) if lzma else ())


def _plausible_text(chunk, floor=64, distinct=16):
    """Partial zlib/deflate output worth keeping: 64+ bytes of printable text using 16+ distinct
    byte values (garbage from random bytes that merely look like a header never is)."""
    return (len(chunk) >= floor and len(set(chunk[:4096])) >= distinct
            and as_text(chunk[:65536]) is not None)


def decompress_stream(data, comp, cap):
    """Unpack ``data`` (every member of a multi-member gzip/bzip2/xz stream) up to ``cap`` bytes.

    Returns (output, complete, truncated); (None, False, False) when nothing valid comes out.
    ``complete`` is False when the output would exceed ``cap``.  A gzip/bzip2/xz member that is
    cut short keeps what it produced (``gzip -dc`` would run it too) and sets ``truncated``.  A
    zlib or raw deflate stream that does not end properly keeps its output only when that is
    plausible text (``_plausible_text``): their short headers occur in random bytes.  A zlib
    stream (its header checked out) that was read to the end without an error, only its end
    missing, needs just 16 bytes of text: ``decompressobj`` hands a caller that much as well."""
    out, total, rest, truncated = [], 0, data, False
    while rest:
        d = _decompressor(comp)
        if d is None:
            break
        try:
            chunk = d.decompress(rest, cap - total + 1) if comp in ("gzip", "zlib", "deflate") \
                else d.decompress(rest, max_length=cap - total + 1)
        except _DECOMPRESS_ERRORS:
            chunk, broken, cut_only = b"", True, False
        else:
            broken = cut_only = not d.eof
        if total + len(chunk) > cap:
            return (b"".join(out) + chunk)[:cap], False, truncated
        if broken:
            if chunk and (comp in _NEXT_MEMBER or _plausible_text(chunk)
                          or comp == "zlib" and cut_only and _plausible_text(chunk, 16, 8)):
                out.append(chunk)
                truncated = True
            elif out:
                truncated = True
            break
        out.append(chunk)
        total += len(chunk)
        rest = d.unused_data
        if comp not in _NEXT_MEMBER or not rest.startswith(_NEXT_MEMBER[comp]):
            break
    result = b"".join(out)
    if not result:
        return None, False, False
    return result, True, truncated


_LENGTH_PIECE = 1 << 20


def _drain(d, rest, zl, room):
    """Unpack ``rest`` with decompressor ``d`` in pieces of at most _LENGTH_PIECE bytes that are
    dropped at once; returns the number of bytes produced, or None when the stream is cut short
    or produces more than ``room`` bytes."""
    total = 0
    chunk = d.decompress(rest, _LENGTH_PIECE) if zl else d.decompress(rest, max_length=_LENGTH_PIECE)
    while True:
        total += len(chunk)
        if total > room:
            return None
        if d.eof:
            return total
        if zl:
            tail = d.unconsumed_tail
            chunk = d.decompress(tail, _LENGTH_PIECE)
            if not chunk and len(d.unconsumed_tail) >= len(tail) and not d.eof:
                return None  # no input left and no progress: cut short
        else:
            if d.needs_input:
                return None
            chunk = d.decompress(b"", max_length=_LENGTH_PIECE)


def stream_length(data, comp, cap):
    """How many bytes of ``data`` the compressed stream at its start takes (every member of a
    multi-member gzip/bzip2/xz stream), or None when it does not unpack cleanly to at most
    ``cap`` bytes.  What follows the stream is not compressed data.

    Only the end of the stream is needed, so the output is unpacked in pieces of 1 MiB and
    dropped: memory stays small however large ``cap`` is."""
    rest, total = data, 0
    zl = comp in ("gzip", "zlib", "deflate")
    while True:
        d = _decompressor(comp)
        if d is None:
            return None
        try:
            got = _drain(d, rest, zl, cap - total)
        except _DECOMPRESS_ERRORS:
            return None
        if got is None:
            return None
        total += got
        rest = d.unused_data
        if comp not in _NEXT_MEMBER or not rest.startswith(_NEXT_MEMBER[comp]):
            return len(data) - len(rest)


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
    return s if looks_like_text(s) else None


def looks_like_text(s):
    """At least 90 % of the first 64 Ki characters are printable (tab and line breaks count)."""
    sample = s[:65536]
    return len(_NON_PRINTABLE.findall(sample)) * 10 <= len(sample)


# 1.1.4 (full run of 1.1.4): the noise of a picture went through every rule, a second for each 100 KB, so a repository
# with 30 MB of pictures took nine minutes. Its readable places are what a rule can say something about.
_READABLE = re.compile("(?:[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]\x00?){8,}")
_LONG_RUN, _AROUND = 12, 80


def readable_parts(text):
    """Binary noise (a text that ``looks_like_text`` denies) without the stretches where nobody can read anything:
    every run of 12 readable characters stays, and of 8 with a space in it, as a command has (also wide ones, a NUL
    after each), with ``_AROUND`` characters on both sides; of the rest only the line breaks stay, so that line numbers
    hold. Noise has a run of 8 every few thousand characters, one that passes for words every few ten thousand."""
    out, end = [], 0
    for m in _READABLE.finditer(text):
        run = m.group().replace("\0", "")
        if len(run) < _LONG_RUN and " " not in run:
            continue
        start = max(end, m.start() - _AROUND)
        if start > end:
            out.append("\n" * text.count("\n", end, start) or "\ufffd")
        end = max(end, min(len(text), m.end() + _AROUND))
        out.append(text[start:end])
    out.append("\n" * text.count("\n", end))
    return "".join(out)


# Control characters (tab and line breaks excepted), DEL, C1 controls and the replacement mark.
_NON_PRINTABLE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]")


# What the hidden-character checks still look for in a line of binary noise.  Each shape is
# rare in random bytes (together about one in 15 MB) and each is what hides text from a
# reader: a terminal escape sequence with parameters that conceals, recolours or erases text or
# moves the cursor back (without parameters: when another sequence follows), an OSC sequence (a
# hyperlink, a window title), a run of invisible characters or one inside a word, a run of tag
# characters, a bidirectional override beside text, and a link.
_SEEN = "[^\x00-\x1f\x7f-\x9f\ufffd]"
_ZW3 = "\u200b-\u200d\u2060-\u2064\ufeff\u180e\u206a-\u206f"
_BIDI9 = "\u202a-\u202e\u2066-\u2069"
_CSI = "(?:\x1b\\[|\x9b)"
_SIGNAL = re.compile(
    _CSI + "[0-9;?]{1,16}[mKJHfADFG]|" + _CSI + "[mKJHfADFGsu](?=[\x1b\x9b])|\x1b\\][0-9]{1,4};"
    "|[" + _ZW3 + "]{2,}|[" + _ZW3 + "](?<=\\w\\w[" + _ZW3 + "])(?=\\w\\w)"
    "|[" + _TAG + "]{2,}"
    "|[" + _BIDI9 + "](?=" + _SEEN + "{6})|[" + _BIDI9 + "](?<=" + _SEEN + "{6}[" + _BIDI9 + "])"
    "|://[^\\s\"'<>\\\\\x00-\x1f\x7f-\x9f\ufffd]{1,300}")
# Control characters other than the two that start an escape sequence: a terminal acts on them
# (or drops them) in the middle of a sequence, so they are dropped before the shapes are matched.
_NOISE_CTRL = re.compile("[\x00-\x1a\x1c-\x1f\x7f-\x9a\x9c-\x9f]")
_SEEN_RUN = re.compile(_SEEN + "{0,24}")


def _signals(line):
    """The parts of a noisy line that the hidden-character checks must still see (the matches
    of ``_SIGNAL`` with the readable text around them), joined by spaces."""
    line = _NOISE_CTRL.sub("", line)
    out = []
    for m in _SIGNAL.finditer(line):
        lo, hi = m.span()
        if line.startswith("://", lo):
            scheme = _SCHEME_END.search(line, max(0, lo - 17), lo + 1)
            if scheme is None:
                continue
            lo = scheme.start()
        lo -= _SEEN_RUN.match(line[max(0, lo - 24):lo][::-1]).end()
        out.append(line[lo:_SEEN_RUN.match(line, hi).end()])
    return " ".join(out)


def noisy_lines(text):
    """``text`` that is partly binary, as the hidden-character checks should see it: a line that
    is not text-like (over 10 % non-printable characters) keeps only its ``_signals``, so random
    bytes are not reported as hidden characters, and padding a line with control characters
    does not switch the checks off for what the line hides.  Line numbers stay the same."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if not line.isascii() or not line.isprintable():
            if len(_NON_PRINTABLE.findall(line)) * 10 > len(line):
                lines[i] = _signals(line)
    return "\n".join(lines)


# Runs of 8+ printable characters (the "strings" of binary data), UTF-8 letters included.
_PRINTABLE_RUN = re.compile("[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]{8,}")


def strings_of(raw):
    """The printable runs of binary data, one per line (None if there are none)."""
    runs = _PRINTABLE_RUN.findall(raw.decode("utf-8", errors="replace"))
    return "\n".join(runs) if runs else None


def _unpack(raw, kinds, depth, budget):
    """Follow compression layers: (kinds, text or None, size, note, binary).

    Text comes back as is; binary data comes back as its printable runs (``binary`` True)."""
    note = ""
    while True:
        comp = _compression(raw)
        if comp is None:
            break
        if len(kinds) >= depth:
            return kinds, None, len(raw), "deep", True
        out, complete, truncated = decompress_stream(raw, comp, budget.left)
        if out is None:
            break
        budget.take(len(out))
        kinds, raw = kinds + ("gzip",), out
        if not complete:
            note = "budget"
            break
        if truncated:  # the part that unpacked gets the rules; the cut is a finding
            return kinds, strings_of(raw), len(raw), "truncated", True
    text = as_text(raw)
    if text is not None:
        return kinds, text, len(raw), note, False
    if not note and len(kinds) < depth:  # raw deflate data has no header to recognise
        out, complete, cut = decompress_stream(raw, "deflate", budget.left)
        if out and len(out) >= 16 and as_text(out[:65536]) is not None:
            # no checksum proves this is real data, so the output gets the rules only
            budget.take(len(out))
            note = "budget" if not complete else "truncated" if cut else ""
            return kinds + ("gzip",), strings_of(out), len(out), note, True
    if not note and executable_signature(raw):
        note = "exe"
    return kinds, strings_of(raw), len(raw), note, True


def iter_blobs(text, depth=3, budget=None):
    """Decode the encoded blocks of ``text`` (one text layer; compression layers followed)."""
    if depth <= 0:
        return []
    budget = budget if budget is not None else Budget.for_text(text)
    out = []
    for s, e, kind, raw, mime, byte_list in _candidates(text):
        if len(out) >= _MAX_BLOBS:
            out.append(Blob(s, e, (kind,), note="many"))
            return out
        if not budget.take(len(raw)):
            out.append(Blob(s, e, (kind,), note="budget"))
            return out
        media_ok = bool(mime) and media_matches(mime, raw)
        if media_ok and mime not in _TEXT_MEDIA:  # a real picture or font: its printable runs only
            out.append(Blob(s, e, (kind,), strings_of(raw), len(raw), mime, binary=True, quiet=True,
                            media_ok=True))
            continue
        kinds, decoded, size, note, binary = _unpack(raw, (kind,), depth, budget)
        if byte_list and binary and not note:
            mime = _BYTE_LIST  # a table of bytes that is not text: no finding, printable runs scanned
        out.append(Blob(s, e, kinds, decoded, size, mime, note, binary, media_ok=media_ok))
        if note == "budget":
            return out
    for s, e, kind, hidden in _hidden_candidates(text):
        if not budget.take(len(hidden)):
            out.append(Blob(s, e, (kind,), note="budget"))
            break
        out.append(Blob(s, e, (kind,), hidden, len(hidden), "text/x-hidden"))
    return out


def decode_blobs(text, depth=3, _budget=None):
    """[(kind, decoded text)] for every encoded block that decodes to text, recursively."""
    budget = _budget if _budget is not None else Budget.for_text(text)
    out = []
    for b in iter_blobs(text, depth, budget):
        if b.text is not None and not b.binary:
            out.append((b.kinds[-1], b.text))
            out.extend(decode_blobs(b.text, depth - len(b.kinds), budget))
    return out


def has_encoded(text):
    """Does ``text`` still hold an encoded block (used when the depth limit is reached)?"""
    return any((b.text is not None and not b.binary) or b.note == "deep"
               for b in iter_blobs(text, 1, Budget.for_text(text)))


_BLOB_RULES = {
    "budget": ("UAS-SCAN-004", H, "unscannable",
               "An encoded block expands beyond the decoding limit and was not fully inspected"),
    "many": ("UAS-SCAN-005", H, "unscannable",
             "Contains more encoded blocks than the scanner decodes, so some were not inspected"),
    "deep": ("UAS-EVADE-004", H, "evasion", "Contains data encoded in more layers than the scanner follows"),
    "exe": ("UAS-BIN-003", H, "binary", "Contains an executable program hidden in encoded data"),
    "binary": ("UAS-OBF-010", M, "obfuscation", "Contains a large block of encoded binary data"),
    "readable": ("UAS-OBF-011", M, "obfuscation",
                 "Contains an encoded block of readable text that the agent can read but a reviewer cannot"),
    "truncated": ("UAS-SCAN-008", M, "unscannable",
                  "Compressed data in an encoded block is cut short; the part that unpacked was inspected"),
    "mislabelled": ("UAS-OBF-012", M, "obfuscation",
                    "An embedded data block is labelled as a picture or font but holds something else"),
}
_TEXT_MEDIA = ("image/svg+xml",)
_BYTE_LIST = "application/x-byte-list"
_MEDIA_PREFIX = ("image/", "font/", "application/font", "application/x-font", "application/vnd.ms-fontobject")


def blob_findings(rel, text, scope, blobs):
    """Findings about the encoded blocks themselves (their decoded text is scanned separately)."""
    spans = {}
    for b in blobs:
        if b.note:
            key = b.note
        elif b.quiet:
            continue
        elif b.mime.startswith(_MEDIA_PREFIX) and not b.media_ok:
            key = "mislabelled"
        elif b.binary:
            if b.size < _MIN_BINARY or b.mime == _BYTE_LIST or b.media_ok:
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


# ---- shell view: quoting that splits a word without changing it -------------------
# Quoting that splits a word: a pair (or run) of empty quotes inside a word, a backslash
# before a letter inside a word, and a backslash where a command starts (it only skips an
# alias; after any space it would make this view, a second pass over the whole text, for
# every string with a newline escape).  Every alternative starts with a literal and checks
# its context after it, so the regex engine can skip ahead and every match is an edit.
# Where a command starts: the start of the text or a line, a pipe, a semicolon, an ampersand, a parenthesis
# or a backtick, then up to four spaces or tabs; or a word that runs the next one (sudo and the like).  The
# command is a word of two ASCII letters or more followed by a space, the end or an operator: not "(\d+)" in a
# regular expression, not a newline escape after a semicolon in a string.
_CMD_BEFORE = tuple("(?<=%s[ \\t]{%d}\\\\)" % (b, n) for b in ("\\A", "[|;&(`\\n]") for n in range(5)) + tuple(
    "(?<=%s \\\\)" % w for w in ("sudo", "exec", "env", "nohup", "xargs", "then", "do"))
_SHELL_SPLIT = re.compile(
    "((?:''(?<=[\\w/.-]'')|\"\"(?<=[\\w/.-]\"\"))(?:''|\"\")*(?=[\\w/.-])"
    "|\\\\(?<=\\w\\\\)(?=[cdghijklmopqswyz]|u(?![0-9a-fA-F]{4})|x(?![0-9a-fA-F]{2}))"
    "|\\\\(?:" + "|".join(_CMD_BEFORE) + ")(?=[A-Za-z][A-Za-z0-9_.-]{1,40}(?:\\s|$|[;|&)`])))")
# A quoted piece of a word directly followed by more of the word (the quotes disappear in a shell)
_SHELL_PIECE = re.compile("((?:'[\\w./-]{1,40}'|\"[\\w./-]{1,40}\")(?=[A-Za-z0-9_]))")
# ANSI-C quoting (a dollar sign before single quotes)
_SHELL_ANSI = re.compile("(\\$'(?:[^'\\\\\\n]|\\\\.){0,400}')")
_ANSI_ESC = re.compile("\\\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{4})|([0-7]{1,3})|(.))", re.DOTALL)
_ANSI_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\x07", "b": "\x08", "e": "\x1b", "E": "\x1b",
                "f": "\x0c", "v": "\x0b"}


def _ansi_c(body):
    def one(m):
        hx, uni, octal, other = m.groups()
        if hx:
            return chr(int(hx, 16))
        if uni:
            return chr(int(uni, 16))
        if octal:
            return chr(int(octal, 8) & 0xFF)
        return _ANSI_SIMPLE.get(other, other)
    return _ANSI_ESC.sub(one, body)



def shell_view(text):
    """The text as a shell would read words split by quoting: a pair of empty quotes inside a
    word, a backslash before a letter inside a word, and the quotes around a word piece that is
    followed by more of the word are removed, and ANSI-C strings (a dollar sign before single
    quotes) are decoded.  Returns (view, map to offsets in ``text``) or None
    if nothing changes.  The rules run on this view in addition to the text itself."""
    view, m1 = _splice(text, _SHELL_SPLIT)
    view, m2 = _splice(view, _SHELL_ANSI, lambda tok: _ansi_c(tok[2:-1]))
    view, m3 = _splice(view, _SHELL_PIECE, lambda tok: tok[1:-1])
    if m1 is None and m2 is None and m3 is None:
        return None
    return view, compose_maps([m1, m2, m3])
