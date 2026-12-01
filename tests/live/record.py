"""Record real responses of a source as test samples (manual, needs the network).

    python tests/live/record.py skills_sh excel
    python tests/live/record.py github excel
    python tests/live/record.py aitmpl excel
    python tests/live/record.py skillselion excel
    python tests/live/record.py claudeskills_info excel

Before the three aggregators the source's robots.txt is read (once) and the API path is checked for
our User-Agent. A disallowed path is not requested and nothing is recorded (spec 6.2: sources must
be allowed by robots.txt).

The requests go through ``default_http()``: the generic User-Agent, the cache and the per-host
pauses. The GitHub token is removed first, so a sample is always an anonymous answer and holds
nothing personal. Lists are cut to their first 10 items; every field is kept as the source sent it.
Samples are written to tests/data/responses/ (test data: they are not part of the plugin).
"""
import json
import os
import sys
import tempfile
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPTS = ROOT / "plugins" / "ultimate-ai-skill" / "skills" / "ultimate-ai-skill" / "scripts"
OUT = ROOT / "tests" / "data" / "responses"
KEEP = 10

sys.path.insert(0, str(SCRIPTS))
sys.dont_write_bytecode = True

from uaslib.github import GitHub  # noqa: E402
from uaslib.http import default_http  # noqa: E402
from uaslib.robots import read_robots, robots_allows  # noqa: E402
from uaslib.search.providers_main import (  # noqa: E402
    AITMPL_API, CLAUDESKILLS_TYPES, GITHUB_TOPICS, claudeskills_url, skills_sh_url, skillselion_url,
)


def save(name: str, body) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps(body, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print("wrote", OUT / name)


def record_skills_sh(http, query: str) -> None:
    body = http.get_json(skills_sh_url(query))
    body["skills"] = body["skills"][:KEEP]
    save("skills_sh_%s.json" % query, body)


def record_github(http, query: str) -> None:
    for topic, _kind in GITHUB_TOPICS:
        url = GitHub.search_repos_url('"%s" topic:%s' % (query, topic), KEEP, sort="stars")
        body = http.get_json(url)
        body["items"] = body["items"][:KEEP]
        save("github_%s_%s.json" % (query, topic), body)


def robots_allow(http, url: str) -> bool:
    """True when robots.txt of the host of ``url`` lets our User-Agent fetch it (read through ``http``)."""
    parts = urllib.parse.urlsplit(url)
    robots = "%s://%s/robots.txt" % (parts.scheme, parts.netloc)
    try:
        rules, _has_groups = read_robots(http.get_text(robots, max_bytes=500_000), http.user_agent.split("/")[0])
    except Exception as e:  # cannot read it: do not guess, do not record
        print("robots.txt of %s not readable (%s): not recording" % (parts.netloc, e), file=sys.stderr)
        return False
    path = parts.path or "/"
    return robots_allows(rules, path + ("?" + parts.query if parts.query else ""))


def record_aitmpl(http, query: str) -> None:
    body = http.get_json(AITMPL_API, max_bytes=20_000_000)
    items = body["components"]
    word = query.lower()
    skills = [c for c in items if c.get("type") == "skills"]
    hits = [c for c in skills if word in (c.get("name", "") + " " + c.get("description", "")).lower()
            or word in c.get("category", "").lower()]
    # a representative subset: skills that match, one with its own upstream repository, one with a
    # repo link but no pinned source, and one component of each other type (the provider leaves them out)
    upstream = next(c for c in skills if isinstance(c.get("source"), dict) and c["source"].get("repo"))
    linked = next(c for c in skills if c.get("repo") and not c.get("source"))
    others = [next(c for c in items if c.get("type") == t) for t in ("agents", "mcps", "commands")]
    body["components"] = hits[:5] + [upstream, linked] + others
    for c in body["components"]:
        c["author"] = None  # a person's name is not needed for a sample
    save("aitmpl_%s.json" % query, body)


def record_skillselion(http, query: str) -> None:
    save("skillselion_%s.json" % query, trim(http.get_json(skillselion_url(query, 10))))


def record_claudeskills_info(http, query: str) -> None:
    for kind in CLAUDESKILLS_TYPES:
        save("claudeskills_info_%s_%s.json" % (query, kind), trim(http.get_json(claudeskills_url(query, kind, 50))))


def trim(body):
    """Lists inside the answer are cut to ``KEEP`` items."""
    if isinstance(body, list):
        return body[:KEEP]
    if isinstance(body, dict):
        return {k: (v[:KEEP] if isinstance(v, list) else v) for k, v in body.items()}
    return body


RECORDERS = {"skills_sh": record_skills_sh, "github": record_github, "aitmpl": record_aitmpl,
             "skillselion": record_skillselion, "claudeskills_info": record_claudeskills_info}
ROBOTS_CHECKED = {"aitmpl": AITMPL_API, "skillselion": skillselion_url("x", 1),
                  "claudeskills_info": claudeskills_url("x", "skill", 1)}


def main(argv) -> int:
    if len(argv) != 2 or argv[0] not in RECORDERS or not argv[1].isalnum():
        print("usage: record.py {%s} <query: one word>" % "|".join(RECORDERS), file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="uas-record-") as home:
        os.environ["UAS_HOME"] = home  # a fresh cache: the answer is the live one
        http = default_http()
        http.github_token = None  # anonymous: nothing of the person's account in a sample
        probe = ROBOTS_CHECKED.get(argv[0])
        if probe is not None and not robots_allow(http, probe):
            print("robots.txt disallows %s for our User-Agent: nothing recorded" % probe, file=sys.stderr)
            return 3
        RECORDERS[argv[0]](http, argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
