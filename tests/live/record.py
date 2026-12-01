"""Record real responses of a source as test samples (manual, needs the network).

    python tests/live/record.py skills_sh excel
    python tests/live/record.py github excel

The requests go through ``default_http()``: the generic User-Agent, the cache and the per-host
pauses. The GitHub token is removed first, so a sample is always an anonymous answer and holds
nothing personal. Lists are cut to their first 10 items; every field is kept as the source sent it.
Samples are written to tests/data/responses/ (test data: they are not part of the plugin).
"""
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPTS = ROOT / "plugins" / "ultimate-ai-skill" / "skills" / "ultimate-ai-skill" / "scripts"
OUT = ROOT / "tests" / "data" / "responses"
KEEP = 10

sys.path.insert(0, str(SCRIPTS))
sys.dont_write_bytecode = True

from uaslib.github import GitHub  # noqa: E402
from uaslib.http import default_http  # noqa: E402
from uaslib.search.providers_main import GITHUB_TOPICS, skills_sh_url  # noqa: E402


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


RECORDERS = {"skills_sh": record_skills_sh, "github": record_github}


def main(argv) -> int:
    if len(argv) != 2 or argv[0] not in RECORDERS or not argv[1].isalnum():
        print("usage: record.py {%s} <query: one word>" % "|".join(RECORDERS), file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="uas-record-") as home:
        os.environ["UAS_HOME"] = home  # a fresh cache: the answer is the live one
        http = default_http()
        http.github_token = None  # anonymous: nothing of the person's account in a sample
        RECORDERS[argv[0]](http, argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
