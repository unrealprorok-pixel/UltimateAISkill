"""Acceptance run on the most installed community skills (manual, needs the network).

    python tests/live/popular20.py collect --scratch DIR     # step 1: candidates + install counts
    python tests/live/popular20.py scan    --scratch DIR     # step 2: fetch + scan each of the top 20
    python tests/live/popular20.py report  --scratch DIR [--report PATH]

collect: the skills.sh catalog is read the way the ``skills_sh_sitemap`` provider reads it (robots.txt
first, the deny-list, no redirects, ``skills_sh_get``), then the first ``--pool`` entries in sitemap order
(the order is by popularity today, which the run checks against the counts) get their skill page read for
the JSON-LD install count: one page per second, stop at the first 403/429/network failure. Official
repositories (data/official.json) are left out. The top 20 by installs are kept in ``top20.json``.

scan: ``uas.py fetch`` then ``uas.py scan`` for each one (subprocess of our own CLI, a temporary
UAS_HOME in the scratch folder), results in ``scans.json`` (resumable). Nothing of the candidate is ever
executed or imported. The GitHub token is never printed or stored.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SKILL = ROOT / "plugins" / "ultimate-ai-skill" / "skills" / "ultimate-ai-skill"
SCRIPTS = SKILL / "scripts"
UAS = SCRIPTS / "uas.py"
sys.path.insert(0, str(SCRIPTS))
sys.dont_write_bytecode = True

POOL = 90
TOP = 20
PAGE_PAUSE = 1.0


def collect(scratch: Path, pool: int) -> int:
    os.environ["UAS_HOME"] = str(scratch / "uas-home")
    from uaslib import official
    from uaslib.http import HttpError, default_http
    from uaslib.models import RepoRef
    from uaslib.robots import read_robots, robots_allows
    from uaslib.search import providers_skills_sh as sh

    http = default_http()
    text = sh.skills_sh_get(http, sh.ROBOTS_URL, max_bytes=sh.ROBOTS_MAX_BYTES).decode("utf-8", "replace")
    rules, has_groups = read_robots(text)
    if not has_groups:
        print("robots.txt has no rules: stop", file=sys.stderr)
        return 1
    index = sh.skills_sh_get(http, sh.SITEMAP_URL, max_bytes=sh.INDEX_MAX_BYTES)
    first = [u for u in sh.parse_sitemap_index(index) if robots_allows(rules, sh._site_path(u))][:1]
    body = sh.skills_sh_get(http, first[0], max_bytes=sh.FILE_MAX_BYTES)
    entries = sh.parse_skills_sitemap(body, limit=2000)
    lst = official.load_official()
    chosen = []
    for owner, repo, skill in entries:
        if official.is_official_repo(RepoRef(owner, repo), lst):
            continue
        chosen.append((owner, repo, skill))
        if len(chosen) >= pool:
            break
    out_path = scratch / "pool.json"
    got = json.loads(out_path.read_text(encoding="utf-8")) if out_path.exists() else {}
    stopped = None
    for owner, repo, skill in chosen:
        key = "%s/%s/%s" % (owner, repo, skill)
        if key in got:
            continue
        path = "/" + key
        if sh.denied(path) or not robots_allows(rules, path):
            got[key] = {"installs": None, "note": "robots"}
            continue
        time.sleep(PAGE_PAUSE)
        url = sh.page_url(owner, repo, skill)
        try:
            page = sh.skills_sh_get(http, url, use_cache=False, max_bytes=sh.PAGE_MAX_BYTES).decode("utf-8", "replace")
        except HttpError as e:
            stopped = "%s %s" % (getattr(e, "status", None), type(e).__name__)
            print("stop at %s: %s" % (key, stopped), file=sys.stderr)
            break
        installs, _desc = sh.parse_skill_page(page, url)
        got[key] = {"installs": installs, "position": len(got) + 1}
        out_path.write_text(json.dumps(got, indent=1), encoding="utf-8")
    out_path.write_text(json.dumps(got, indent=1), encoding="utf-8")
    ranked = sorted(((v["installs"] or 0, k) for k, v in got.items()), reverse=True)
    top = [{"key": k, "installs": n} for n, k in ranked[:TOP] if n]
    (scratch / "top20.json").write_text(json.dumps({"stopped": stopped, "pool": len(got), "top": top}, indent=1),
                                        encoding="utf-8")
    print("pool %d, with a count %d, stopped: %s" % (len(got), sum(1 for v in got.values() if v["installs"]), stopped))
    for t in top:
        print("%8d  %s" % (t["installs"], t["key"]))
    return 0


def cli(home: str, *args, timeout=300) -> dict:
    env = dict(os.environ, UAS_HOME=home, PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run([sys.executable, "-B", str(UAS), *args], capture_output=True, env=env, timeout=timeout,
                       shell=False)
    try:
        return json.loads(p.stdout.decode("utf-8"))
    except Exception:
        return {"ok": False, "error": {"code": "bad_output", "message": p.stderr.decode("utf-8", "replace")[:200]}}


def scan_all(scratch: Path, only=None) -> int:
    home = str(scratch / "uas-home")
    top = json.loads((scratch / "top20.json").read_text(encoding="utf-8"))["top"]
    path = scratch / "scans.json"
    done = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    for t in top:
        key = t["key"]
        if only and key not in only:
            continue
        owner, repo, skill = key.split("/")
        f = cli(home, "fetch", "https://www.skills.sh/" + key)
        row = {"key": key, "installs": t["installs"], "owner": owner, "repo": repo, "skill": skill}
        if not f.get("ok"):
            row.update(error=(f.get("error") or {}).get("code"), message=(f.get("error") or {}).get("message", "")[:200])
        else:
            s = cli(home, "scan", f["quarantine_id"])
            row.update(qid=f["quarantine_id"], sha=f.get("sha"), kind=f.get("kind"), official=f.get("official"),
                       rejected=f.get("rejected"))
            if s.get("ok"):
                row.update(verdict=s["verdict"], findings=s["findings"], capabilities=s["capabilities"],
                           text_only=s.get("text_only"), stats=s.get("stats"))
            else:
                row.update(error=(s.get("error") or {}).get("code"))
        done[key] = row
        path.write_text(json.dumps(done, indent=1, ensure_ascii=False), encoding="utf-8")
        print(key, row.get("verdict") or row.get("error"), flush=True)
    return 0


def anonymise(text: str) -> str:
    text = re.sub(r"[A-Za-z]:[\\/]Users[\\/][^\\/\s\"']+", "C:/Users/user", text)
    return text.replace("\\", "/")


def cell(s) -> str:
    text = "".join(ch if ch.isprintable() else " " for ch in anonymise(str(s)))
    return text.replace("|", "/")


def caps_text(c: dict) -> str:
    parts = ["%s: %s" % (k, ", ".join(map(str, v))[:80]) for k, v in (c or {}).items() if v]
    return "; ".join(parts) or "none"


def report(scratch: Path, path: Path) -> int:
    scans = json.loads((scratch / "scans.json").read_text(encoding="utf-8"))
    top = json.loads((scratch / "top20.json").read_text(encoding="utf-8"))
    lines = ["# Popular 20 community skills (live scan)", "",
             "Date: 2026-12-02. Source: skills.sh catalog (sitemap, robots-allowed) and the install count in each "
             "skill page's JSON-LD; the pool is the first %d non-official entries in sitemap order; stopped: %s. "
             "Each skill was fetched into a temporary quarantine and scanned with the plugin's own CLI; no "
             "candidate code was run." % (top["pool"], top["stopped"] or "no (no refusal)"), ""]
    verdicts = {}
    for r in scans.values():
        verdicts[r.get("verdict") or "error"] = verdicts.get(r.get("verdict") or "error", 0) + 1
    lines += ["Verdicts: " + ", ".join("%s %d" % kv for kv in sorted(verdicts.items())), ""]
    lines += ["| # | name | installs | repo | sha | verdict | high/critical findings (rule, file) | capabilities |",
              "|---|---|---|---|---|---|---|---|"]
    for n, t in enumerate(top["top"], 1):
        r = scans.get(t["key"], {})
        hc = [f for f in r.get("findings", []) if f.get("severity") in ("high", "critical")]
        fl = "; ".join(("%s %s:%s" % (f["rule"], f["file"], f.get("line", ""))) if f.get("file") else f["rule"]
                       for f in hc[:6]) + (" (+%d)" % (len(hc) - 6) if len(hc) > 6 else "")
        lines.append("| %d | %s | %s | %s | %s | %s | %s | %s |" % (
            n, r.get("skill", ""), t["installs"], "%s/%s" % (r.get("owner"), r.get("repo")),
            (r.get("sha") or "")[:10], r.get("verdict") or ("error " + str(r.get("error"))), cell(fl),
            cell(caps_text(r.get("capabilities")))))
    notes = scratch / "notes.md"  # the hand-written manual review, appended as it is
    if notes.exists():
        lines += ["", notes.read_text(encoding="utf-8").rstrip()]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("wrote", path)
    return 0


def main(argv) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["collect", "scan", "report"])
    ap.add_argument("--scratch", required=True)
    ap.add_argument("--pool", type=int, default=POOL)
    ap.add_argument("--only", nargs="*", default=[])
    ap.add_argument("--report", default=str(ROOT / "docs" / "acceptance" / "2026-12-02-popular-20.md"))
    a = ap.parse_args(argv)
    scratch = Path(a.scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    if a.step == "collect":
        return collect(scratch, a.pool)
    if a.step == "scan":
        return scan_all(scratch, a.only)
    return report(scratch, Path(a.report))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
