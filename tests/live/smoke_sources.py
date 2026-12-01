"""Live smoke test of every ENABLED source in data/sources.json (manual, needs the network).

    python tests/live/smoke_sources.py [query]          # default query: excel

For each enabled source one real query goes through the existing provider (``build_providers``):
the same ``default_http()`` as the plugin (generic User-Agent, cache, per-host pauses, robots.txt and the
skills.sh deny-list inside the providers). No request path of its own is added here. Curated lists,
review sources and the skills.sh audit have no ``search``; they are exercised through the plugin's own
entry points (``curated_repos``, ``collect_reviews``, ``skills_sh_get``). Output: a Markdown table.
The GitHub token is never printed. A fresh temporary UAS_HOME is used, so the answers are live ones.
"""
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPTS = ROOT / "plugins" / "ultimate-ai-skill" / "skills" / "ultimate-ai-skill" / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.dont_write_bytecode = True

AUDIT_PROBE = "https://www.skills.sh/tele/audit?source=anthropics%2Fskills&skills=xlsx"


def row(sid, tier, count, error, secs, note=""):
    return "| %s | %s | %s | %s | %.1f | %s |" % (sid, tier, count, error or "", secs, note)


def main(argv) -> int:
    query = argv[0] if argv else "excel"
    if not query.isalnum():
        print("usage: smoke_sources.py [one-word query]", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="uas-smoke-") as home:
        os.environ["UAS_HOME"] = home
        from uaslib.github import GitHub
        from uaslib.http import default_http
        from uaslib.search.providers_extra import audit_url
        from uaslib.search.providers_mkt import curated_repos
        from uaslib.search.providers_skills_sh import skills_sh_get
        from uaslib.search.registry import PROVIDER_CLASSES, _load_builtin, load_sources
        from uaslib import reviews

        http = default_http()
        gh = GitHub(http)
        specs = [s for s in load_sources() if s.enabled]
        _load_builtin()
        print("query: %s; user agent: %s; github token: %s" % (
            query, http.user_agent, "set" if http.github_token else "none (anonymous)"))
        print("| source | tier | candidates | error | seconds | note |")
        print("|---|---|---|---|---|---|")
        for spec in specs:
            cls = PROVIDER_CLASSES.get(spec.id)
            t0 = time.monotonic()
            if cls is not None and spec.tier in ("main", "marketplace", "extra") and spec.id != "skills_sh_audit":
                try:
                    provider = cls(spec, http, gh)
                    found = provider.search(query, 20)
                    warns = ",".join(sorted({w.get("code", "?") for w in (getattr(provider, "warnings", None) or [])
                                             if isinstance(w, dict)}))
                    print(row(spec.id, spec.tier, len(found), "", time.monotonic() - t0, warns))
                except Exception as e:
                    print(row(spec.id, spec.tier, 0, "%s %s" % (type(e).__name__, getattr(e, "status", "") or ""),
                              time.monotonic() - t0))
            elif spec.tier == "curated":
                continue  # all curated lists are read together below
            elif spec.tier == "reviews":
                continue  # all review sources are read together below
            elif spec.id == "skills_sh_audit":
                try:
                    body = skills_sh_get(http, audit_url("anthropics/skills", ["xlsx"]), allow_query=True,
                                         max_bytes=200_000)
                    print(row(spec.id, spec.tier, "n/a", "", time.monotonic() - t0,
                              "answered %d bytes, no redirect (%s)" % (len(body), AUDIT_PROBE.split("?")[0])))
                except Exception as e:
                    print(row(spec.id, spec.tier, "n/a", "%s %s" % (type(e).__name__, getattr(e, "status", "") or ""),
                              time.monotonic() - t0))
            else:
                print(row(spec.id, spec.tier, "n/a", "", 0.0, "no search entry point (read through another source)"))
        t0 = time.monotonic()
        warnings: list = []
        try:
            lists = curated_repos(http, specs, warnings)
            ids = sorted({i for v in lists.values() for i in v})
            print(row("curated (%d lists)" % len(ids), "curated", len(lists), "", time.monotonic() - t0,
                      "repos linked; warnings: %s" % (",".join(w.get("code", "?") for w in warnings) or "none")))
        except Exception as e:
            print(row("curated", "curated", 0, type(e).__name__, time.monotonic() - t0))
        t0 = time.monotonic()
        try:
            r = reviews.collect_reviews("anthropics/skills", "xlsx", http, gh)
            counts = {k: len(r[k]) for k in ("habr", "vcru", "hn", "devto")}
            counts["github_issues"] = len(r["github_issues"]["titles"])
            print(row("reviews", "reviews", sum(counts.values()), "missing: %s" % ",".join(r["missing_sources"]),
                      time.monotonic() - t0, "%s; disabled: %s; warnings: %s" % (
                          counts, ",".join(r["disabled_sources"]),
                          ",".join(w.get("code", "?") for w in r["warnings"]) or "none")))
        except Exception as e:
            print(row("reviews", "reviews", 0, type(e).__name__, time.monotonic() - t0))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
