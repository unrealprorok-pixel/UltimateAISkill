"""A short scan answer for a big candidate (self-test of 0.9.0).

code-review-graph gave 281 findings, 100 of them lowered in its tests and documentation, and 160 paths read outside the
project: an answer of 111 KB, and Codex ran the scan three times to read it all.  Over ``FOLD_OVER`` findings,
``findings`` keeps the first ones of each group (one rule, severity and message: five of high and critical, two of the
rest), in the order they came, and ``findings_folded`` counts the others, one entry per group, with the files they are
in.  The verdict and its explanation are computed from every finding before this; ``uas.py scan <qid> --full`` lists
them all.
"""
from collections import Counter

from .models import to_jsonable

FOLD_OVER = 40
KEEP = {"critical": 5, "high": 5}
KEEP_OTHER = 2
MAX_FILES = 5
MAX_PATHS = 20
FOLDED_NOTE = ("Only the first findings of each rule are in findings; findings_folded counts the rest of each (more, "
               "and the files they are in). Show a folded rule as one line with its count. uas.py scan <qid> --full "
               "lists every finding.")


def _severity(f) -> str:
    return getattr(f.severity, "value", f.severity)


def findings(found) -> dict:
    """``{"findings": [...]}`` as it is up to ``FOLD_OVER`` findings; above, the first of each group, and
    ``findings_total``, ``findings_folded`` and ``folded_note``."""
    found = list(found)
    if len(found) <= FOLD_OVER:
        return {"findings": found}
    groups = {}
    for f in found:
        groups.setdefault((f.rule, _severity(f), f.message), []).append(f)
    kept, folded = set(), []
    for (rule, severity, message), group in groups.items():
        n = KEEP.get(severity, KEEP_OTHER)
        kept.update(id(f) for f in group[:n])
        rest = group[n:]
        if not rest:
            continue
        counts = Counter(f.file for f in rest if isinstance(f.file, str) and f.file)
        top = counts.most_common(MAX_FILES)  # most first; equal counts in the order first seen
        entry = {"rule": rule, "severity": severity, "category": group[0].category, "message": message,
                 "more": len(rest), "files": dict(top)}
        if len(counts) > len(top):
            entry["other_files"] = len(counts) - len(top)
        folded.append(entry)
    return {"findings": [f for f in found if id(f) in kept], "findings_total": len(found),
            "findings_folded": folded, "folded_note": FOLDED_NOTE}


def capabilities(caps) -> dict:
    """The capabilities with at most ``MAX_PATHS`` paths read outside the project, and how many more there are."""
    out = to_jsonable(caps)
    paths = out.get("reads_outside_project") or []
    if len(paths) > MAX_PATHS:
        out["reads_outside_project"] = paths[:MAX_PATHS]
        out["reads_outside_project_more"] = len(paths) - MAX_PATHS
    return out
