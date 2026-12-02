"""Live coverage of all subcategories (manual, needs the network and, best, GITHUB_TOKEN).

    python tests/live/category_coverage.py [--scratch DIR] [--only ID ...] [--redo ID ...] [--report PATH]

Runs the plugin's own CLI (``uas.py search --category ID --quick-check 0 --limit 30``) for every
subcategory of data/categories.json, one process each, so the real code path (default_http, robots,
deny-lists, token only to api.github.com) is the one measured. The quick check is off: this run is about
finding candidates; the scan is covered by popular20.py.

Pacing: GitHub search allows 30 requests/minute, a category search with a token spends about 15, so at
least ~35 s pass between two subcategories. Results go to ``results.json`` in the scratch folder after
each subcategory (the resume file); a re-run skips what is already there (``--redo ID`` forces one).
The token is never printed or stored. Report: Markdown table.
"""
import argparse
import datetime
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SKILL = ROOT / "plugins" / "ultimate-ai-skill" / "skills" / "ultimate-ai-skill"
UAS = SKILL / "scripts" / "uas.py"
CATS = SKILL / "data" / "categories.json"
MIN_GAP = 35.0  # seconds between two subcategories
FEW = 3


def subcategory_ids():
    data = json.loads(CATS.read_text(encoding="utf-8"))
    return [(g["id"], s["id"], s.get("name_en", s["id"])) for g in data["groups"] for s in g["subcategories"]]


def run_one(sid: str, home: str, retries: int = 1) -> dict:
    env = dict(os.environ, UAS_HOME=home, PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
    for attempt in range(retries + 1):
        t0 = time.monotonic()
        p = subprocess.run([sys.executable, "-B", str(UAS), "search", "--category", sid, "--quick-check", "0",
                            "--limit", "30"], capture_output=True, env=env, timeout=600, shell=False)
        try:
            out = json.loads(p.stdout.decode("utf-8"))
        except Exception:
            out = {"ok": False, "error": {"code": "bad_output", "message": p.stderr.decode("utf-8", "replace")[:200]}}
        codes = {w.get("code") for w in out.get("warnings", []) if isinstance(w, dict)}
        if "github_rate_limited" in codes and attempt < retries:
            time.sleep(70)  # the limit window is a minute
            continue
        break
    cands = out.get("candidates", []) if out.get("ok") else []
    sources = sorted({s for c in cands for s in (c.get("sources") or [c.get("source")]) if s})
    return {
        "id": sid, "ok": bool(out.get("ok")), "count": len(cands),
        "top3": [c.get("name") or c.get("repo") for c in cands[:3]],
        "top3_repo": [c.get("repo") for c in cands[:3]],
        "sources": sources,
        "relevant": sum(1 for c in cands if any(m.get("field") in ("name", "description")
                                                for m in (c.get("matched") or []) if isinstance(m, dict))),
        "top3_relevant": [any(m.get("field") in ("name", "description") for m in (c.get("matched") or [])
                              if isinstance(m, dict)) for c in cands[:3]],
        "warnings": sorted(codes),
        "missing": out.get("missing_sources", []),
        "error": (out.get("error") or {}).get("code") if not out.get("ok") else None,
        "seconds": round(time.monotonic() - t0, 1),
    }


def report(rows: dict, order, path: Path) -> None:
    lines = ["# Category coverage (live)", "",
             "Run of `search --category <id> --quick-check 0 --limit 30` for every subcategory, with a read-only "
             "GitHub token (never printed). Date: " + datetime.date.today().isoformat() + ".", ""]
    ok = [r for r in rows.values() if r["ok"]]
    n3 = sum(1 for r in ok if r["count"] >= FEW)
    few = [r for r in ok if 0 < r["count"] < FEW]
    zero = [r for r in ok if r["count"] == 0]
    failed = [r for r in rows.values() if not r["ok"]]
    lines += ["Summary: %d subcategories run; %d with 3 or more candidates, %d \u00ab\u043c\u0430\u043b\u043e\u00bb (1-2), "
              "%d with 0, %d failed." % (len(rows), n3, len(few), len(zero), len(failed)), ""]
    lines += ["Column «match»: candidates (of the list) whose own name or description matched a query "
              "word, the rest matched only by keywords, topics or the README; the top three marked with `*` when they "
              "matched by name or description.", ""]
    lines += ["| group | subcategory | candidates | match | top 3 | sources | warnings | note |", "|---|---|---|---|---|---|---|---|"]
    for gid, sid, _name in order:
        r = rows.get(sid)
        if r is None:
            lines.append("| %s | %s | not run | | | | | |" % (gid, sid))
            continue
        note = "FAILED %s" % r["error"] if not r["ok"] else (
            "0" if r["count"] == 0 else ("\u043c\u0430\u043b\u043e" if r["count"] < FEW else ""))
        top = ["%s%s" % (n, "*" if flag else "") for n, flag in zip(r["top3"], r.get("top3_relevant", [False] * 3)) if n]
        lines.append("| %s | %s | %d | %s | %s | %s | %s | %s |" % (
            gid, sid, r["count"], r.get("relevant", "?"), "; ".join(top).replace("|", "/"),
            ", ".join(r["sources"]), ", ".join(r["warnings"] + ["missing:" + m for m in r["missing"]]), note))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch", required=True)
    ap.add_argument("--only", nargs="*", default=[])
    ap.add_argument("--redo", nargs="*", default=[])
    ap.add_argument("--gap", type=float, default=MIN_GAP, help="seconds between subcategories")
    ap.add_argument("--report", default=str(ROOT / "docs" / "acceptance" / "2026-12-02-categories.md"))
    args = ap.parse_args(argv)
    scratch = Path(args.scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    home = str(scratch / "uas-home")
    resume = scratch / "results.json"
    rows = json.loads(resume.read_text(encoding="utf-8")) if resume.exists() else {}
    order = subcategory_ids()
    last = 0.0
    for gid, sid, _name in order:
        if args.only and sid not in args.only:
            continue
        if sid in rows and sid not in args.redo:
            continue
        wait = args.gap - (time.monotonic() - last)
        if last and wait > 0:
            time.sleep(wait)
        last = time.monotonic()
        rows[sid] = run_one(sid, home)
        resume.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
        r = rows[sid]
        print("%-28s %3d %s %s" % (sid, r["count"], r["error"] or "", ",".join(r["warnings"])), flush=True)
    report(rows, order, Path(args.report))
    notes = scratch / "notes.md"  # the hand-written remarks, appended as they are
    if notes.exists():
        with open(args.report, "a", encoding="utf-8") as fh:
            fh.write(chr(10) + notes.read_text(encoding="utf-8").rstrip() + chr(10))
    print("report:", args.report)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
