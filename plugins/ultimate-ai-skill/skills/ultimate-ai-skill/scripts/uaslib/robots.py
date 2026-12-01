"""robots.txt rules (RFC 9309): which paths of a site we may request.

The group for our product token is used when there is one (``UltimateAISkill``, also written with a
version, ``UltimateAISkill/1.0``), else the ``*`` group. The most specific (longest) matching rule decides;
on a tie ``Allow`` wins; ``*`` and a final ``$`` are understood. Percent-encoding is normalised in patterns
and paths alike (RFC 9309 2.2.2: ``%62%61%7A`` is ``baz``; a reserved character such as ``%2F`` stays
encoded). A leading byte order mark is ignored.

Failing closed: a file longer than ``MAX_CHARS`` (more than the 500 KiB the RFC asks a crawler to read),
with more than ``MAX_RULES`` rules for us, or with a pattern longer than ``MAX_PATTERN`` in a group that
applies to us is never half read: it gives a single "disallow everything" rule (only ``/robots.txt`` itself
stays allowed). Other agents' groups are not looked at.

The standard library's ``urllib.robotparser`` is not used because before Python 3.14 it applies the first
matching rule, so a leading ``Allow: /`` (as on skills.sh) would allow ``/api/`` as well.
"""
from __future__ import annotations

import re

PRODUCT = "UltimateAISkill"
MAX_CHARS = 512_000  # RFC 9309: at least 500 KiB must be parsed
MAX_RULES = 10_000
MAX_PATTERN = 2_000
DISALLOW_ALL = [(False, "/")]
BOM = chr(0xFEFF)  # a byte order mark (written as a number: our scanner reports an invisible literal)

_PCT = re.compile(r"%([0-9A-Fa-f]{2})")
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def normalize(value: str) -> str:
    """Percent-encoding made comparable: an encoded unreserved character is decoded, other escapes are
    upper-cased, and a character outside ASCII is UTF-8 percent-encoded."""
    def unescape(m):
        ch = chr(int(m.group(1), 16))
        return ch if ch in _UNRESERVED else "%" + m.group(1).upper()
    text = _PCT.sub(unescape, value)
    if text.isascii():
        return text
    return "".join(c if ord(c) < 128 else "".join("%%%02X" % b for b in c.encode("utf-8", "replace")) for c in text)


def _token(value: str) -> str:
    """The product token of a ``User-agent`` value (``UltimateAISkill/1.0`` -> ``ultimateaiskill``)."""
    words = value.split()
    return words[0].split("/", 1)[0].lower() if words else ""


def read_robots(text, product: str = PRODUCT) -> tuple[list[tuple[bool, str]], bool]:
    """``(rules for product, has_groups)``. ``has_groups`` is False when the file names no user agent at
    all (an empty file or, often, an HTML page served in its place)."""
    if not isinstance(text, str):
        return [], False
    if len(text) > MAX_CHARS:
        return list(DISALLOW_ALL), True
    groups: list[tuple[list[str], list[tuple[bool, str]]]] = []
    agents: list[str] = []
    rules: list[tuple[bool, str]] = []
    in_rules = False
    for raw in text.lstrip(BOM).splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = (part.strip() for part in line.split(":", 1))
        key = key.lower()
        if key == "user-agent":
            if in_rules:
                groups.append((agents, rules))
                agents, rules, in_rules = [], [], False
            agents.append(value.strip() if value.strip() == "*" else _token(value))
        elif key in ("allow", "disallow"):
            in_rules = True
            if agents and value:  # an over-long pattern is kept as None: it closes everything only if it is ours
                rules.append((key == "allow", normalize(value) if len(value) <= MAX_PATTERN else None))
    if agents:
        groups.append((agents, rules))
    token = _token(product)
    named = [rs for names, rs in groups if token in names]
    chosen = named or [rs for names, rs in groups if "*" in names]
    out = [r for rs in chosen for r in rs]
    if len(out) > MAX_RULES or any(pattern is None for _allow, pattern in out):
        return list(DISALLOW_ALL), True
    return out, bool(groups)


def parse_robots(text, product: str = PRODUCT) -> list[tuple[bool, str]]:
    """``(allow, pattern)`` rules that apply to ``product``; an empty list allows everything."""
    return read_robots(text, product)[0]


def _matches(pattern: str, path: str) -> bool:
    anchored = pattern.endswith("$")
    if anchored:
        pattern = pattern[:-1]
    parts = pattern.split("*")
    if not path.startswith(parts[0]):
        return False
    pos = len(parts[0])
    if len(parts) == 1:
        return not anchored or pos == len(path)
    for middle in parts[1:-1]:
        found = path.find(middle, pos)
        if found < 0:
            return False
        pos = found + len(middle)
    last = parts[-1]
    if anchored:
        return len(path) - len(last) >= pos and path.endswith(last)
    return path.find(last, pos) >= 0


def robots_allows(rules, path: str) -> bool:
    """Whether ``path`` (with its query, if any) may be requested under ``rules``."""
    if path == "/robots.txt":
        return True
    path = normalize(path)
    best: tuple[int, bool] | None = None
    for allow, pattern in rules or ():
        if _matches(pattern, path):
            key = (len(pattern), allow)  # longer wins; on a tie True (allow) is the larger
            if best is None or key > best:
                best = key
    return True if best is None else best[1]
