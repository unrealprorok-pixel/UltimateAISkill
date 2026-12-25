"""Is a package, or one that it depends on, known to be malicious? (1.3.0, the owner, 2026-12-25)

OSV.dev is a public database of malicious packages and known vulnerabilities, free and without a key. ``look_up`` asks
it for one package of an MCP server at the version that was read and for what it depends on: for npm the whole chain, as
far as time allows, worked out from the registry the way npm does; for PyPI the direct dependencies only (its
robots.txt keeps the pages with the lists from robots, so only a name with a record is looked up there). It sends names
and versions, nothing else. deps.dev would know the chains, but its robots.txt closes it.

A record counts only for the version that the installer takes today: npm removes a malicious version within hours
(chalk 5.6.1, debug 4.4.2). What could not be compared is counted, never guessed.
"""
import re
import threading
import time
import urllib.parse

from . import pinning, versions

BATCH_URL = "https://api.osv.dev/v1/querybatch"
QUERY_URL = "https://api.osv.dev/v1/query"
NPM_LIST = "https://registry.npmjs.org/%s"
_NPM_SHORT = "application/vnd.npm.install-v1+json"  # the lists without the texts: megabytes less
MAX_CHAIN = 1000
_ANSWER_SECONDS = 3  # kept of the time for the database itself
MAX_RECORDS = 12  # packages whose records are opened
MAX_NAMED = 10  # packages of each kind in the answer
_BATCH = 1000  # questions in one request, the limit of OSV.dev
_MAX_PARTS = 20  # parts of one long answer: it is cut from about 3000 records on
_MAX_LIST = 40_000_000  # "next" has 26 MB
_THREADS = 10
_ID = re.compile(r"[A-Z]{2,12}-[0-9A-Za-z-]{1,40}", re.ASCII)
_ELSEWHERE = re.compile(r"[:/]")  # a git address, a folder, an archive: not from the registry
_NEED = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]{0,99})\s{0,9}(?:\[[^\]]{0,200}\])?\s{0,9}(?:\(([^()]{0,200})\)|(@)|([^;@]{0,300}))[^;]{0,500}(?:;(.{0,500}))?\Z", re.S)
_EXTRA = re.compile(r"\bextra\s{0,9}==\s{0,9}[\"']([^\"']{1,60})[\"']")


def together(jobs, until) -> list:
    """What each job returns, None for one that fails or is not done at the time ``until``: nobody waits longer."""
    out, todo, lock = [None] * len(jobs), iter(range(len(jobs))), threading.Lock()

    def work():
        while time.monotonic() < until:
            with lock:
                i = next(todo, None)
            if i is None:
                return
            try:
                out[i] = jobs[i]()
            except Exception:
                continue
    threads = [threading.Thread(target=work, daemon=True) for _ in range(min(_THREADS, len(jobs)))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, until - time.monotonic()))
    return list(out)


def name_key(ecosystem, name) -> str:
    return (re.sub(r"[-_.]+", "-", name) if ecosystem == "pypi" else name).lower()


def valid_name(ecosystem, name) -> bool:
    if not isinstance(name, str):
        return False
    return (len(name) <= 214 and pinning._NPM_NAME.fullmatch(name) is not None if ecosystem == "npm"
            else len(name) <= 100 and pinning._PY_NAME.fullmatch(name) is not None)


# ---- what a package asks for ---------------------------------------------------------------------
def npm_needs(doc) -> dict:
    """{name: (name, range)} of what npm installs with a package, from its version document of the registry."""
    out = {}
    doc = doc if isinstance(doc, dict) else {}
    meta = doc.get("peerDependenciesMeta")
    meta = meta if isinstance(meta, dict) else {}
    for field in ("dependencies", "optionalDependencies", "peerDependencies"):
        rows = doc.get(field)
        for name, wanted in rows.items() if isinstance(rows, dict) else ():
            if not isinstance(wanted, str) or field == "peerDependencies" and isinstance(meta.get(name), dict) and meta[name].get("optional"):
                continue
            if wanted.startswith("npm:"):  # another name for a package: "npm:@acme/real@^1.2"
                body = wanted[4:]
                at = body.find("@", 1)
                name, wanted = (body[:at], body[at + 1:]) if at > 0 else (body, "")
            if valid_name("npm", name):
                out.setdefault(name, (name, wanted))
    return out


def pypi_needs(rows, extras) -> dict:
    """The same for ``requires_dist`` of PyPI; ``extras`` are the ones of the command ("[cli,db]"). A dependency for
    another system or Python counts too."""
    asked = {name_key("pypi", e.strip()) for e in (extras or "").strip("[]").split(",")}
    out = {}
    for row in rows if isinstance(rows, list) else ():
        m = _NEED.match(row.strip()) if isinstance(row, str) and len(row) < 2000 else None
        if not m:
            continue
        only_for = {name_key("pypi", e) for e in _EXTRA.findall(m[5] or "")}
        if only_for and not only_for & asked:
            continue
        name = name_key("pypi", m[1])
        out.setdefault(name, (name, None if m[3] else (m[2] or m[4] or "").strip()))
    return out


# ---- the questions -------------------------------------------------------------------------------
def _switched_on(source) -> bool:
    from .search.registry import load_sources
    return any(s.id == source and s.enabled for s in load_sources())


def _question(ecosystem, name, version=None) -> dict:
    q = {"package": {"name": name, "ecosystem": "npm" if ecosystem == "npm" else "PyPI"}}
    return dict(q, version=version) if version else q


def _batch(http, questions) -> list:
    """The ids of the records for each question; an answer that is not one, or that does not end, is an error."""
    out = [[] for _q in questions]
    for i in range(0, len(questions), _BATCH):
        part = list(enumerate(questions[i:i + _BATCH], i))
        for _ in range(_MAX_PARTS):
            rows = http.post_json(BATCH_URL, {"queries": [q for _at, q in part]})["results"]
            if not isinstance(rows, list) or len(rows) != len(part):
                raise ValueError("not an answer")
            following = []
            for (at, q), row in zip(part, rows):
                found = row.get("vulns") or []  # an AttributeError for anything else: an error too
                out[at] += [v["id"] for v in found if _ID.fullmatch(str(v["id"]))]
                if row.get("next_page_token"):
                    following.append((at, dict(q, page_token=row["next_page_token"])))
            part = following
            if not part:
                break
        else:
            raise ValueError("an answer without an end")
    return out


def _npm_page(http, name) -> tuple:
    """({version: what it says of itself}, the tags) that npm offers today."""
    doc = http.get_json(NPM_LIST % urllib.parse.quote(name, safe="@"), use_cache=False, max_bytes=_MAX_LIST, accept=_NPM_SHORT)
    have = doc.get("versions")
    return (have if isinstance(have, dict) else {}), doc.get("dist-tags")


def _listed(http, ecosystem, name) -> tuple:
    """(the versions the registry offers today, its tags)."""
    if ecosystem == "npm":
        return _npm_page(http, name)
    doc = http.get_json(pinning.PYPI_URL % urllib.parse.quote(name_key("pypi", name), safe=""), use_cache=False, max_bytes=_MAX_LIST,
                        accept="application/json")
    # a version without files, or with all of them withdrawn ("yanked"), is not taken
    return [v for v, files in doc["releases"].items() if any(not f.get("yanked") for f in files)], None


def _offered(http, ecosystem, name) -> tuple:
    """``_listed``, empty for a package that the registry does not have (npm keeps an empty page for a removed one)."""
    from .http import HttpError
    try:
        return _listed(http, ecosystem, name)
    except HttpError as e:
        if e.status in (404, 410):
            return [], None
        raise


def is_gone(http, ecosystem, name) -> bool:
    return not _offered(http, ecosystem, name)[0]


def _bad(ids) -> list:
    return [i for i in ids if i.startswith("MAL-")]


def _records(http, question) -> dict:
    """{id: {"back": was it taken back, "names": all its numbers, "fixed": the first version after this one without it}}"""
    eco, version = "npm" if question["package"]["ecosystem"] == "npm" else "pypi", question.get("version")
    here, out, rows, answer = versions.key(eco, version), {}, [], {"next_page_token": None}
    for _ in range(_MAX_PARTS):
        more = answer.get("next_page_token")
        answer = http.post_json(QUERY_URL, dict(question, page_token=more) if more else question)
        rows += answer.get("vulns") or ()
        if not answer.get("next_page_token"):
            break
    for v in rows:  # one that is missing counts as it stands in the first answer
        fixes = []
        for a in v.get("affected") or ():
            if (a.get("package") or {}).get("name", "").lower() == question["package"]["name"].lower():
                fixes += [e["fixed"] for r in a.get("ranges") or () if r.get("type") != "GIT" for e in r.get("events") or () if "fixed" in e]
        fixes = [f for f in fixes if versions.key(eco, f) and here and versions.key(eco, f) > here]
        out[v["id"]] = {"back": bool(v.get("withdrawn")), "names": {v["id"], *(v.get("aliases") or ())},
                        "fixed": min(fixes, key=lambda f: versions.key(eco, f), default=None)}
    return out


def _flaw(eco, name, version, ids, records) -> "dict | None":
    """One row about known vulnerabilities: how many different ones, a number of each (its page is
    https://osv.dev/vulnerability/<number>), and the version that has none of them."""
    groups, fixes, numbers = [], [], []
    for i in ids:
        r = (records or {}).get(i, {"back": False, "names": {i}, "fixed": None})
        if r["back"]:
            continue
        fixes.append(r["fixed"])
        same = [g for g in groups if g & r["names"]]
        if not same:
            numbers.append(i)
        groups = [g for g in groups if not g & r["names"]] + [set(r["names"]).union(*same)]
    if not groups:
        return None
    return {"name": name, "version": version, "count": len(groups),
            "fixed": None if None in fixes else max(fixes, key=lambda f: versions.key(eco, f)), "ids": numbers[:MAX_NAMED]}


def _walk(http, needs, until) -> tuple:
    """What npm installs today for ``needs``: ({(name, version)}, [(name, range)] whose version could not be found out,
    was all of it followed?). The list of versions of a package says what each version asks for too."""
    found, rest, asked, lists = {}, [], set(needs), {}
    level = list(needs)
    while level and len(asked) <= MAX_CHAIN and time.monotonic() < until:
        new = list(dict.fromkeys(n for n, _wanted in level if n not in lists))
        lists.update(zip(new, together([lambda n=n: _npm_page(http, n) for n in new], until)))
        following = []
        for n, wanted in level:
            page = lists[n] or ({}, None)
            today = versions.npm_pick(wanted, page[0], page[1])
            if today is None:
                rest.append((n, wanted))
                continue
            found[n, today] = True
            for need in npm_needs(page[0][today]).values():
                if need not in asked:
                    asked.add(need)
                    following.append(need)
        level = following
    return found, rest + level, not rest and not level


def look_up(ecosystem, name, version, needs, http, until) -> "dict | None":
    """What the database knows of the package ``name`` at ``version`` and of what it depends on (``needs``). Without a
    version (a package that its registry has removed) every record of the name counts. None when it is switched off."""
    if not _switched_on("osv"):
        return None
    name = name if ecosystem == "npm" else name_key("pypi", name)
    needs = list(needs.values())
    found, rest, whole = _walk(http, needs, until - _ANSWER_SECONDS) if ecosystem == "npm" else ({}, needs, not needs)
    elsewhere = {n for n, wanted in rest if wanted is None or ecosystem == "npm" and _ELSEWHERE.search(wanted)}
    rest = [(n, wanted) for n, wanted in rest if n not in elsewhere]
    left, names = {n for n, _wanted in rest[MAX_CHAIN:]}, {n for n, _version in found}
    rest, pairs = rest[:MAX_CHAIN], list(found)
    own = _question(ecosystem, name, version)
    # without a version the answer says whether the name has any record at all: most have none
    first = together([lambda: _batch(http, [own] + [_question(ecosystem, *p) for p in pairs] + [_question(ecosystem, n) for n, _wanted in rest])],
                     until)[0]
    if first is None:
        return {"error": "unavailable"}
    hits = [(name, version, first[0])] + [(n, v, ids) for (n, v), ids in zip(pairs, first[1:])]
    recorded = []
    for (n, wanted), ids in zip(rest, first[1 + len(pairs):]):
        if ids:
            recorded.append((n, wanted))
        else:
            names.add(n)
    if recorded:  # only these need the version that is installed today
        pages = together([lambda n=n: _offered(http, ecosystem, n) for n, _wanted in recorded], until)
        ids_of = {n: ids for (n, _wanted), ids in zip(rest, first[1 + len(pairs):])}
        gone = [n for (n, _wanted), page in zip(recorded, pages) if page and not page[0]]
        hits += [(n, None, ids_of[n]) for n in gone]
        names |= set(gone)
        today = [(n, (versions.npm_pick(wanted, *page) if ecosystem == "npm" else versions.pypi_pick(wanted, page[0])) if page else None)
                 for (n, wanted), page in zip(recorded, pages)]
        today = [p for p in today if p[0] not in gone]
        known = [p for p in today if p[1]]
        second = together([lambda: _batch(http, [_question(ecosystem, *p) for p in known])], until)[0] if known else []
        left |= {n for n, v in today if v is None or second is None}
        if second is not None:
            hits += [(n, v, ids) for (n, v), ids in zip(known, second)]
            names |= {n for n, _version in known}
    hits = sorted((h for h in hits if h[2]), key=lambda h: not _bad(h[2]))  # stable: the package itself comes first
    opened = together([lambda q=_question(ecosystem, *h[:2]): _records(http, q) for h in hits[:MAX_RECORDS]], until)
    malicious, flaws = [], []
    for (n, v, ids), records in zip(hits, opened + [None] * len(hits)):
        bad = [i for i in _bad(ids) if not (records or {}).get(i, {}).get("back")]
        if bad:
            malicious.append({"name": n, "version": v, "id": bad[0]})
            continue
        row = _flaw(ecosystem, n, v, [i for i in ids if i not in _bad(ids)], records)
        if row:
            flaws.append(row)
    out = {"compared": 1 + len(names - {name}), "chain": whole and version is not None, "left": len(left - names),
           "malicious": malicious[:MAX_NAMED], "flaws": flaws[:MAX_NAMED]}
    if elsewhere:  # a git address, an archive of some site: no database of packages knows it
        out["elsewhere"] = sorted(elsewhere)[:MAX_NAMED]
    if len(flaws) > MAX_NAMED:
        out["more_flaws"] = len(flaws) - MAX_NAMED
    return out
