"""1.2.0: a JavaScript program put together from many files (a bundle), as packages are published. One file there is
the work of many hands: the usual key files of an SSH tunnel stand in one part, the address of the documentation in
another. ``apart`` marks a finding that names a key file in a part with no outside address, so that the two together do
not say "reads a key and sends it out" (``verdict._taken_away``); a program written as one file is read as before."""
import re
from bisect import bisect_right
from dataclasses import replace

from ..verdict import KEY_FILES, SECRETS
from . import network

_JS = re.compile(r"\.[cm]?[jt]sx?\Z", re.I)
# the line a bundler writes before each part: "// src/config/env.ts" (esbuild), "//#region src/env.ts" (rolldown)
_MARK = re.compile(r"^//(?:#region)? ((?:[\w@.$+ -]{1,80}/){0,30}[\w@.$+-]{1,80}\.[cm]?[jt]sx?)[ \t\r]*$", re.M)
_PARTS = 3  # different files named so: a hand-written program has a line like this now and then, not one per file
_NEAR = 3000  # characters to each side where the parts are not marked
_LONG_LINE = 200  # characters in a line on average: a program without its spaces ...
_SMALL = 20_000  # ... of more than this size
_BIG = 300_000  # no program is written by hand as one file of this size


def _part(text):
    """A function that gives the part (start, end) of an offset; None for a program written as one file."""
    marks = {m.start(): m.group(1) for m in _MARK.finditer(text)}
    if len(set(marks.values())) >= _PARTS:
        at = [0] + sorted(marks) + [len(text)]

        def part(pos):
            i = bisect_right(at, pos, 1, len(at) - 1)
            return at[i - 1], at[i]
        return part
    if len(text) > _BIG or len(text) > _SMALL and len(text) > _LONG_LINE * (text.count("\n") + 1):
        return lambda pos: (max(0, pos - _NEAR), pos + _NEAR)
    return None


def apart(rel, text, findings):
    """``findings`` of one program with ``apart`` set where it holds."""
    if not _JS.search(rel) or not any(f.rule in SECRETS and f.line and KEY_FILES.search(f.evidence) for f in findings):
        return findings
    part = _part(text)
    if part is None:
        return findings
    lines = text.split("\n")
    starts = [0]
    for ln in lines:
        starts.append(starts[-1] + len(ln) + 1)
    known = {}

    def address(where):
        if where not in known:
            known[where] = bool(network.network_findings(rel, text[slice(*where)], "code")[0])
        return known[where]

    def alone(f):
        if f.rule not in SECRETS or not f.line or not KEY_FILES.search(f.evidence):
            return False
        spots = [starts[f.line - 1] + m.start() for m in KEY_FILES.finditer(lines[f.line - 1])]
        return bool(spots) and not any(address(part(pos)) for pos in spots)
    return [replace(f, apart=True) if alone(f) else f for f in findings]
