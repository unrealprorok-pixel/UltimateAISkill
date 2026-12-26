"""A short scan answer for a big candidate (self-test of 0.9.0).

code-review-graph gave 281 findings, 100 of them lowered in its tests and documentation, and 160 paths read outside the
project: an answer of 111 KB, and Codex ran the scan three times to read it all.  Over ``FOLD_OVER`` findings,
``findings`` keeps the first ones of each group (one rule, severity and message: five of high and critical, two of the
rest), in the order they came, and ``findings_folded`` counts the others, one entry per group, with the files they are
in.  The verdict and its explanation are computed from every finding before this; ``uas.py scan <qid> --full`` lists
them all.  An answer that is still too long for one piece names fewer places of each rule (``fitted``).
"""
from collections import Counter

from . import jsonout
from .models import to_jsonable

FOLD_OVER = 40
KEEP = {"critical": 5, "high": 5}
KEEP_OTHER = 2
MAX_FILES = 5
MAX_PATHS = 20
# each step of ``fitted``: the findings kept of a high or critical group and of another one, the files named of the
# rest, and the paths read outside the project
TIGHTER = ((3, 1, 3, 10), (2, 1, 1, 5), (1, 1, 1, 3), (1, 1, 0, 0))
FOLDED_NOTE = ("Only the first findings of each rule are in findings; findings_folded counts the rest of each (more, "
               "and the files they are in). Show a folded rule as one line with its count. uas.py scan <qid> --full "
               "lists every finding.")


def _severity(f) -> str:
    return getattr(f.severity, "value", f.severity)


def findings(found, over=FOLD_OVER, serious=None, other=KEEP_OTHER, max_files=MAX_FILES) -> dict:
    """``{"findings": [...]}`` as it is up to ``over`` findings; above, the first of each group (``serious``: how many
    of a high or critical one, ``other``: of the rest), and ``findings_total``, ``findings_folded`` and ``folded_note``."""
    found = list(found)
    if len(found) <= over:
        return {"findings": found}
    groups = {}
    for f in found:
        groups.setdefault((f.rule, _severity(f), f.message), []).append(f)
    kept, folded = set(), []
    for (rule, severity, message), group in groups.items():
        n = (serious or KEEP[severity]) if severity in KEEP else other
        kept.update(id(f) for f in group[:n])
        rest = group[n:]
        if not rest:
            continue
        counts = Counter(f.file for f in rest if isinstance(f.file, str) and f.file)
        top = counts.most_common(max_files)  # most first; equal counts in the order first seen
        entry = {"rule": rule, "severity": severity, "category": group[0].category, "message": message,
                 "more": len(rest), "files": dict(top)}
        if len(counts) > len(top):
            entry["other_files"] = len(counts) - len(top)
        folded.append(entry)
    return {"findings": [f for f in found if id(f) in kept], "findings_total": len(found),
            "findings_folded": folded, "folded_note": FOLDED_NOTE}


def fitted(out: dict, found, caps) -> dict:
    """The answer of ``scan`` in one piece: ``out`` as it is when it fits, else with fewer places of each rule. No rule
    is dropped, and the counts stay those of every finding."""
    for serious, other, files, paths in TIGHTER:
        if jsonout.size(dict(out, ok=True)) <= jsonout.MAX_BYTES:
            break
        short = findings(found, 0, serious, other, files)
        rest = {k: v for k, v in out.items() if k not in ("verdict", "findings", "findings_total", "findings_folded",
                                                          "folded_note", "capabilities")}
        out = {"verdict": out["verdict"], **short, "capabilities": capabilities(caps, paths), **rest}
    return out


def capabilities(caps, most=MAX_PATHS) -> dict:
    """The capabilities with at most ``most`` paths read outside the project, and how many more there are."""
    out = to_jsonable(caps)
    paths = out.get("reads_outside_project") or []
    if len(paths) > most:
        out["reads_outside_project"] = paths[:most]
        out["reads_outside_project_more"] = len(paths) - most
    return out
