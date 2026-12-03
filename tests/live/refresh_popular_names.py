"""Refresh data/popular_names.json (manual, needs the network; GITHUB_TOKEN recommended).

    python tests/live/refresh_popular_names.py --scratch DIR [--top20 PATH] [--write]

Sources of names:
  1. the official skills and plugins: the trees of the repositories in data/official.json (skills/<name>/SKILL.md,
     plugins/<name>/, external_plugins/<name>/, <name>/.claude-plugin/plugin.json); owner = the repository owner;
  2. the most installed skills of skills.sh: ``top20.json`` written by popular20.py; owner = the repository owner,
     and when the same skill name sits in several repositories of the collected pool, the oldest non-fork
     repository (GitHub's own ``created_at``) is taken as the original.
The ``brands`` section (with its ``exact`` flags) is copied as it is. Existing names are never removed or
re-owned: a conflict is only reported. Third-party owners already in the file are verified against GitHub (the
owner has a repository that really holds a skill or plugin of that name); the table is printed and, with
``--scratch``, kept in ``owners.json``. Without ``--write`` nothing is changed. Requests go through ``default_http``
(the token only to api.github.com); nothing of a candidate is run.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SKILL = ROOT / "plugins" / "ultimate-ai-skill" / "skills" / "ultimate-ai-skill"
sys.path.insert(0, str(SKILL / "scripts"))
sys.dont_write_bytecode = True

DATA = SKILL / "data" / "popular_names.json"
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{2,63}\Z")
# Only compound (hyphenated) names are added. A live run over 10,000 skills.sh names showed why: single common
# words (gmail, notion, slack, sales, marketing, operations, triage) turned parts of ordinary names such as
# "cold-email" or "sales-motion" into near-copy findings (17 high before, 146 after).
COMPOUND_ONLY = True
# where a third-party owner's skills are known to live (checked, not trusted)
OWNER_REPOS = {
    "vercel-labs": ["skills", "agent-skills", "agent-browser"],
    "heygen-com": ["hyperframes"],
    "obra": ["superpowers"],
    "openclaw": ["openclaw", "clawhub", "wacli"],
    "remotion-dev": ["skills", "remotion"],
}
MAX_RAW = 40


VENDOR_WORDS = ("anthropic", "openai")


def _authored_by_vendor(gh, owner, repo, sha, path, vendor):
    """True when the plugin manifest at ``path`` names the vendor as author (a catalog also lists plugins
    of other companies: their names are not the vendor's own and are left out)."""
    try:
        manifest = json.loads(gh.raw(owner, repo, sha, path, max_bytes=300_000).decode("utf-8", "replace"))
    except Exception:
        return False
    author = manifest.get("author") if isinstance(manifest, dict) else None
    text = json.dumps(author if author is not None else {}, ensure_ascii=False).lower()
    return vendor in text


def official_names(gh, repos):
    """{name: owner} from the trees of the official repositories; (names, notes).

    Skills: skills/<name>/SKILL.md. Plugins: plugins/<name>/ or <name>/ at the root (never external_plugins/,
    which are other companies' plugins) whose manifest names the vendor as author."""
    names, notes = {}, []
    for full in repos:
        owner, repo = full.split("/")
        vendor = "anthropic" if owner == "anthropics" else owner
        try:
            info = gh.repo(owner, repo)
            sha = gh.resolve_ref(owner, repo, None, default_branch=info.default_branch)
            tree = gh.tree(owner, repo, sha)
        except Exception as e:
            notes.append("%s: not read (%s)" % (full, type(e).__name__))
            continue
        skills, plugins, skipped = set(), {}, 0
        for e in tree:
            parts = e.path.split("/")
            if e.type != "blob":
                continue
            if parts[-1] == "SKILL.md" and len(parts) == 3 and parts[0] == "skills":
                skills.add(parts[1])
            elif len(parts) >= 3 and parts[-1] == "plugin.json" and parts[-2] in (".claude-plugin", ".codex-plugin"):
                if len(parts) == 4 and parts[0] == "plugins":
                    plugins.setdefault(parts[1], e.path)
                elif len(parts) == 3:
                    plugins.setdefault(parts[0], e.path)
        for n in sorted(plugins):
            if _authored_by_vendor(gh, owner, repo, sha, plugins[n], vendor):
                skills.add(n)
            else:
                skipped += 1
        for n in sorted(skills):
            if NAME_RE.fullmatch(n) and (not COMPOUND_ONLY or "-" in n):
                names.setdefault(n, owner)
        notes.append("%s: %d names (%d plugins by other authors left out)" % (full, len(skills), skipped))
    return names, notes


def skills_sh_names(gh, top20, pool):
    """{name: owner} for the most installed skills; the oldest non-fork repository wins a clash."""
    out, notes = {}, []
    for t in top20:
        owner, repo, skill = t["key"].split("/")
        if not NAME_RE.fullmatch(skill) or (COMPOUND_ONLY and "-" not in skill):
            continue
        same = sorted({k.rsplit("/", 1)[0] for k in pool if k.rsplit("/", 1)[1] == skill} | {"%s/%s" % (owner, repo)})
        pick = owner
        if len(same) > 1:
            dated = []
            for full in same:
                o, r = full.split("/")
                try:
                    i = gh.repo(o, r)
                    dated.append((i.fork, i.created_at, o))
                except Exception:
                    notes.append("%s: repo of %s not readable" % (skill, full))
            if dated:
                pick = sorted(dated)[0][2]
                notes.append("%s: in %s -> original taken as %s (oldest non-fork repository)" % (skill, ", ".join(same), pick))
        out.setdefault(skill, pick)
    return out, notes


def _front_name(text):
    m = re.search(r"^name:\s*[\"']?([A-Za-z0-9._-]{1,64})", text[:3000], re.M)
    return m.group(1).lower() if m else None


def verify_owner(gh, name, owner):
    """(ok, evidence): the owner has a repository that holds a skill or plugin called ``name``."""
    for repo in OWNER_REPOS.get(owner, []):
        try:
            info = gh.repo(owner, repo)
        except Exception:
            continue
        if info.owner_login.lower() != owner.lower():
            continue
        base = "%s/%s (%s, %d stars, created %s%s)" % (owner, repo, info.owner_type, info.stars,
                                                        info.created_at[:10], ", archived" if info.archived else "")
        if repo == name:
            return True, "repository name " + base
        try:
            sha = gh.resolve_ref(owner, repo, None, default_branch=info.default_branch)
        except Exception:
            continue
        try:
            tree = gh.tree(owner, repo, sha)
        except Exception:
            tree = None  # truncated: ask for the likely paths directly
        if tree is None:
            paths = ["skills/%s/SKILL.md" % name, "plugins/%s/.claude-plugin/plugin.json" % name]
        else:
            paths = [e.path for e in tree if e.type == "blob" and (e.path.endswith("/SKILL.md") or e.path == "SKILL.md")]
            direct = [p for p in paths if p.rsplit("/", 2)[-2:-1] == [name]]
            if direct:
                return True, "%s in %s" % (direct[0], base)
            plug = [e.path for e in tree if e.type == "blob" and e.path.endswith("/.claude-plugin/plugin.json")
                    and e.path.split("/")[-3] == name]
            if plug:
                return True, "%s in %s" % (plug[0], base)
            paths = paths[:MAX_RAW]
        for p in paths:
            try:
                head = gh.raw(owner, repo, sha, p, max_bytes=300_000).decode("utf-8", "replace")
            except Exception:
                continue
            if _front_name(head) == name or (p.endswith("plugin.json") and '"name": "%s"' % name in head):
                return True, "%s (frontmatter name) in %s" % (p, base)
    return False, "not found in %s" % ", ".join("%s/%s" % (owner, r) for r in OWNER_REPOS.get(owner, [])) or "no repository hint"


def corpus_names(http, gh):
    """[(owner, name)] of every name a user could meet: all skills.sh sitemap files (read through the provider's
    own loader: robots.txt first, deny-list, no redirects) and the plugin / skill names of the enabled
    marketplaces (``owner`` is the marketplace repository's owner). Returns (corpus, notes, missing): ``missing``
    names every enabled source that was not read in full (a failure, or a skills sitemap file that failed), so a
    partial corpus never passes for a whole one (issue #18)."""
    from uaslib.search import providers_mkt as mk
    from uaslib.search import providers_skills_sh as sh
    from uaslib.search.registry import _load_builtin, PROVIDER_CLASSES, load_sources

    _load_builtin()
    corpus, notes, missing = [], [], []
    for spec in load_sources():
        if not spec.enabled:
            continue
        cls = PROVIDER_CLASSES.get(spec.id)
        try:
            if spec.id == sh.SOURCE_ID:
                sitemap = sh.SkillsShSitemap(spec, http, gh, pages=False)
                entries = sitemap._load()
                corpus += [(e.owner, e.skill) for e in entries]
                notes.append("skills.sh sitemap: %d names" % len(entries))
                if sitemap._files_failed:
                    missing.append(spec.id)
                    notes.append("skills.sh sitemap: a skills sitemap file could not be read")
            elif cls is mk.MarketplaceProvider or cls is mk.Sickn33Provider:
                prov = cls(spec, http, gh)
                data = prov._load()
                items = mk._plugins(data) if cls is mk.MarketplaceProvider else mk._index_entries(data)
                owner = prov.repo.split("/")[0]
                names = [i.get("name") or i.get("id") for i in items if isinstance(i, dict)]
                names = [n for n in names if isinstance(n, str) and n]
                corpus += [(owner, n) for n in names]
                notes.append("%s: %d names" % (spec.id, len(names)))
        except Exception as e:
            missing.append(spec.id)
            notes.append("%s: not read (%s)" % (spec.id, type(e).__name__))
    return corpus, notes, missing


def write_refusal(corpus, missing):
    """Why ``--write`` must not rewrite the file, or None: the noise gate needs the whole corpus (fail closed)."""
    if not corpus:
        return "the noise gate had no corpus"
    if missing:
        return "the corpus is partial (not read in full: %s)" % ", ".join(missing)
    return None


# Ruling R37: an ADDED name is kept only when it identifies one product, i.e. one of its parts is a coined or brand
# word (not an ordinary English word and not a generic platform/tool name). Purely descriptive names
# (product-management, pdf-viewer, build-web-apps) and <platform>-<generic> names (outlook-email, twitter-automation)
# are dropped: an exact copy is never flagged, so they protect almost nothing and turn ordinary neighbours red
# (project-management, outlook-mail, reddit-automator ...). The list is reviewed by hand; add a part only for a
# real, distinctive product or author name.
# Each part is bound to the GitHub owners whose product it is (issue #18): it counts only in a name its own owner
# publishes. A repository of copies named after a product (101-skills/superpowers) is not obra.
BRAND_PARTS = {
    "hyperframes": {"heygen-com"}, "heygen": {"heygen-com"},
    "remotion": {"remotion-dev"},
    "superpowers": {"obra"},
    "clawhub": {"openclaw"}, "openclaw": {"openclaw"}, "wacli": {"openclaw"},
    "pocock": {"mattpocock"},
    "cowork": {"anthropics"},
    "vercel": {"vercel-labs", "vercel"},
}


def distinctive(name, owner):
    """(ok, why): True only when a part of ``name`` is in BRAND_PARTS and ``owner`` is one of that part's owners."""
    hit = sorted(set(name.split("-")) & set(BRAND_PARTS))
    own = [p for p in hit if (owner or "").lower() in BRAND_PARTS[p]]
    if own:
        return True, "coined/brand part of its owner: " + ", ".join(own)
    if hit:
        return False, "brand part of another owner: %s (owned by %s)" % (
            ", ".join(hit), ", ".join(sorted({o for p in hit for o in BRAND_PARTS[p]})))
    return False, "no coined/brand part (purely descriptive or platform + generic word)"


def count_high(names, brands, corpus):
    from uaslib.scanner import typosquat
    return sum(1 for o, s in corpus
               if (f := typosquat.check(s, o, names, brands)) is not None and f.severity.value == "high")


def noise_gate(old, added, brands, corpus):
    """Drop added names that make ordinary names of the corpus look like typosquats (a high finding that the
    old list did not give). Returns (kept {name: owner}, dropped [(name, example)])."""
    from uaslib.scanner import typosquat
    base = {(o, s) for o, s in corpus
            if (f := typosquat.check(s, o, old, brands)) is not None and f.severity.value == "high"}
    kept, dropped = dict(added), []
    for _round in range(5):
        names = dict(old)
        names.update(kept)
        bad = {}
        for o, s in corpus:
            f = typosquat.check(s, o, names, brands)
            if f is not None and f.severity.value == "high" and (o, s) not in base:
                m = re.search(r"'([^']+)' by", f.message)
                if m and m.group(1) in kept:
                    bad.setdefault(m.group(1), "%s/%s" % (o, s))
        if not bad:
            break
        for n, ex in bad.items():
            dropped.append((n, ex))
            kept.pop(n, None)
    return kept, dropped


def main(argv) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch", required=True)
    ap.add_argument("--top20", default=None)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args(argv)
    scratch = Path(a.scratch)
    os.environ["UAS_HOME"] = str(scratch / "uas-home")
    from uaslib.github import GitHub
    from uaslib.http import default_http

    gh = GitHub(default_http())
    data = json.loads(DATA.read_text(encoding="utf-8"))
    names = dict(data["names"])
    official = json.loads((SKILL / "data" / "official.json").read_text(encoding="utf-8"))["repos"]
    new_official, notes = official_names(gh, official)
    top_path = Path(a.top20) if a.top20 else scratch / "p20b" / "top20.json"
    pool_path = top_path.with_name("pool.json")
    top = json.loads(top_path.read_text(encoding="utf-8"))["top"]
    pool = json.loads(pool_path.read_text(encoding="utf-8")) if pool_path.exists() else {}
    new_sh, notes2 = skills_sh_names(gh, top, pool)
    added, conflicts = {}, []
    for source in (new_official, new_sh):
        for n, o in source.items():
            if n in names and names[n] != o:
                conflicts.append("%s: file has %s, found %s (kept)" % (n, names[n], o))
            elif n not in names:
                names[n] = o
                added[n] = o
    skipped = []
    for n in list(added):
        ok, why = distinctive(n, added[n])
        if ok:
            print("kept %s (%s)" % (n, why))
        else:
            skipped.append((n, why))
            names.pop(n, None)
            added.pop(n)
    print("not distinctive, skipped %d:" % len(skipped), *["%s (%s)" % d for d in skipped], sep="\n  ")
    try:
        corpus, corpus_notes, missing = corpus_names(gh.http, gh)
    except Exception as e:
        corpus, corpus_notes, missing = [], ["not read (%s)" % type(e).__name__], ["all sources"]
    print("corpus:", *corpus_notes, sep="\n  ")
    if corpus:
        before = count_high(data["names"], data["brands"], corpus)
        kept, dropped = noise_gate(data["names"], added, data["brands"], corpus)
        for n in added:
            if n not in kept:
                names.pop(n, None)
        added = kept
        print("noise gate (%d corpus names): dropped %d:" % (len(corpus), len(dropped)),
              *["%s (would flag %s)" % d for d in dropped], sep="\n  ")
        print("high near-copy findings over the corpus: old file %d, new file %d" % (
            before, count_high(names, data["brands"], corpus)))
    else:
        print("noise gate skipped: no corpus")
    owners = sorted({o for o in names.values() if o not in ("anthropics", "openai")})
    results = {}
    for n, o in sorted(names.items()):
        if o in OWNER_REPOS and o != "anthropics":
            ok, ev = verify_owner(gh, n, o)
            results[n] = {"owner": o, "ok": ok, "evidence": ev}
    print("official notes:", *notes, sep="\n  ")
    print("skills.sh notes:", *notes2, sep="\n  ")
    print("added %d names:" % len(added), json.dumps(added, sort_keys=True))
    print("conflicts:", *conflicts, sep="\n  ")
    print("owner verification (third-party owners, best-knowledge entries):")
    for n, r in results.items():
        print("  %-30s %-13s %-5s %s" % (n, r["owner"], "OK" if r["ok"] else "NO", r["evidence"]))
    unverified_owners = [o for o in owners if o not in OWNER_REPOS]
    print("owners without a verification hint:", unverified_owners)
    (scratch / "owners.json").write_text(json.dumps({"results": results, "added": added, "conflicts": conflicts,
                                                     "notes": notes + notes2}, indent=1), encoding="utf-8")
    refusal = write_refusal(corpus, missing)
    if a.write and refusal:
        print("refusing --write: %s (fail closed)" % refusal, file=sys.stderr)
        return 2
    if a.write:
        data["names"] = names  # existing order kept, new names appended; brands and the comment stay as they are
        with open(DATA, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        print("written", DATA)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
