"""robots.txt rules (RFC 9309): which paths of a site we may request.

The group for our product token is used when there is one, else the ``*`` group. The most specific
(longest) matching rule decides; on a tie ``Allow`` wins; ``*`` and a final ``$`` are understood. The
standard library's ``urllib.robotparser`` is not used because before Python 3.14 it applies the first
matching rule, so a leading ``Allow: /`` (as on skills.sh) would allow ``/api/`` as well.
"""
from __future__ import annotations

PRODUCT = "UltimateAISkill"
MAX_LINES = 20_000
MAX_RULES = 1000
MAX_PATTERN = 500


def parse_robots(text, product: str = PRODUCT) -> list[tuple[bool, str]]:
    """``(allow, pattern)`` rules that apply to ``product``; an empty list allows everything."""
    if not isinstance(text, str):
        return []
    groups: list[tuple[list[str], list[tuple[bool, str]]]] = []
    agents: list[str] = []
    rules: list[tuple[bool, str]] = []
    in_rules = False
    for raw in text.splitlines()[:MAX_LINES]:
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = (part.strip() for part in line.split(":", 1))
        key = key.lower()
        if key == "user-agent":
            if in_rules:
                groups.append((agents, rules))
                agents, rules, in_rules = [], [], False
            agents.append(value.lower())
        elif key in ("allow", "disallow"):
            in_rules = True
            if agents and value and len(value) <= MAX_PATTERN and len(rules) < MAX_RULES:
                rules.append((key == "allow", value))
    if agents:
        groups.append((agents, rules))
    token = product.lower()
    mine = [r for names, rs in groups if token in names for r in rs]
    if any(token in names for names, _rs in groups):
        return mine[:MAX_RULES]
    return [r for names, rs in groups if "*" in names for r in rs][:MAX_RULES]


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
    best: tuple[int, bool] | None = None
    for allow, pattern in rules or ():
        if _matches(pattern, path):
            key = (len(pattern), allow)  # longer wins; on a tie True (allow) is the larger
            if best is None or key > best:
                best = key
    return True if best is None else best[1]
