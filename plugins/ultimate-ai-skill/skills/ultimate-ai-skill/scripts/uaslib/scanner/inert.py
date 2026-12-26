"""Findings in tests and documentation that nothing runs and no agent reads (1.0, the owner's decision of 2026-12-17
on code-review-graph: its own tests and changelog quote the attacks they guard against, and that made a popular tool
red).

Such a finding stays in the list, lowered to medium with a note, so it can give yellow but never red or orange.  1.0.2
(microsoft/playwright-mcp was red in a run of 1.0.1 for the npm feed of its Azure pipeline): the pipelines of a hosted
CI at the top of the candidate (.github/workflows, .azure-pipelines, .gitlab-ci.yml ...) run on the host's computers,
not on the user's, and count too, with the same safeguards.  Fail closed everywhere else:

* only files under a test or documentation folder, test files by their usual names, and release histories
  (CHANGELOG, HISTORY, NEWS ...) count; never a README, a file an agent loads by its name (SKILL.md, CLAUDE.md,
  AGENTS.md, GEMINI.md, MCP and hook configurations, plugin manifests, agent settings) or one under a folder of
  skills, commands, agents, hooks or agent settings;
* a file that is named keeps its findings as they are: by a program, a configuration, a text an agent loads on use
  (SKILL.md, a command, a hook ...), a README (an agent reads it to install and use what it describes), or a page
  that one of those names, and so on down the chain.  A guide for people (CONTRIBUTING, LICENSE ...) and a guide for
  working on the repository itself (CLAUDE.md, AGENTS.md outside the folders of agents) count only once a text the
  agent loads on use, or a page down its chain, names them.  Tables of data (CSV, TSV), the workflows of a hosted CI
  (they run on the host's computers) and web addresses name nothing;
* ruling R43b (the cap for documents for people kept being forged): a pointer that does not spell the name keeps
  the findings too (a wildcard with no letter of a name, `*` or `**`, only after a command that reads or runs files on
  its line: elsewhere it is a comment of code or a value, 1.0.2).  A text the agent reads that tells it to do what a file or a command says ("and follow it", "do
  what it prints") keeps every one; a wildcard (`cat C*`, `docs/*`) keeps the files it matches; a list of files put
  into a command (`cat $(ls | head -1)`) keeps every one; a runner of tests (pytest, npm test ...) in a text the agent
  loads on use, a hook or a package's install script keeps every test, and a runner of pipelines on this computer
  (act, gitlab-runner exec ...) there keeps every pipeline;
* what could not be read, a program file, and the findings about the whole candidate (its author, its name, its
  repository, other services' ratings) are never lowered.

What is left: a pointer in plain words that names no file and does not tell the agent to act on it ("the uppercase
file at the root"), and a program that finds a file by a pattern of its own.  Both need code or text that an
attacker writes for that purpose; the finding is still listed, with its note.
"""
import ast
import builtins
import json
import re
import warnings
from dataclasses import replace
from functools import partial

from ..models import Severity
from .files import DOC_NAME, decode_bytes
from .order import CHECKED, NOTE_MENTION
from .rules import _SETP_RE

TEST_DIRS = frozenset({"test", "tests", "__tests__", "spec", "specs"})
DOC_DIRS = frozenset({"doc", "docs"})
# 1.3.0: "test-unit.mjs" and "a-test.js" too, the names "node --test" looks for by itself
_TEST_NAME = re.compile(r"(?:test_[^/]+\.py|[^/]+_test\.(?:py|go)|conftest\.py"
                        r"|[^/]+[._-](?:test|spec)\.[cm]?[jt]sx?|test-[^/]+\.[cm]?[jt]sx?)\Z", re.I)
_HISTORY_NAME = re.compile(r"(?:CHANGELOG|CHANGES|HISTORY|NEWS|RELEASES?|RELEASE[-_ ]?NOTES)"
                           r"(?:\.(?:md|markdown|rst|txt|adoc))?\Z", re.I)
# what an agent loads by its name or from its folder: never inert, wherever it is
_AGENT_NAMES = frozenset({"skill.md", "claude.md", "agents.md", "gemini.md", ".mcp.json", "mcp.json", "mcp_config.json",
                          "hooks.json", "plugin.json", "marketplace.json", ".lsp.json", ".app.json", "monitors.json",
                          "sidecar.json", "sidecars.json", "gemini-extension.json", "openai.yaml"})
_AGENT_DIRS = frozenset({"skills", "commands", "agents", "hooks", ".claude", ".codex", ".agents", ".gemini",
                         ".claude-plugin", ".codex-plugin", ".cursor", ".kilo", ".dsh"})
# outside the folders of agents: a guide for working on the repository itself (no app loads it on install or use)
_DEV_GUIDES = frozenset({"claude.md", "agents.md"})
_KEEP_CATEGORIES = frozenset({"unscannable", "binary", "third_party", "author", "typosquat", "repojacking"})
_TEXT_EXT = (".md", ".markdown", ".mdx", ".rst", ".txt", ".adoc")
_DATA_EXT = (".csv", ".tsv")
_CI_DIRS = frozenset({".github", ".gitlab", ".circleci", ".buildkite"})
_CI_NAMES = frozenset({".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml"})
# 1.0.2: the pipelines a hosted CI runs, only at the top of the candidate and spelled as the host reads them
_CI_PIPELINES = (".github/workflows/", ".github/actions/", ".azure-pipelines/", ".circleci/", ".buildkite/",
                 ".gitlab/ci/")
NOTE_TESTS = " (only in tests, which nothing runs on install or use)"
NOTE_DOCS = " (only in the documentation, which nothing runs)"
NOTE_CI = " (only in the pipeline of a hosted CI, which runs on its servers, not here)"
NOTE_ERROR = " (only in the text of an error, which runs nothing)"
# 1.4.2: in place of the rule's own message, which speaks of an order to the agent
DEV_SCRIPT = ("Has a command only for its developers (a script of package.json) that downloads and runs a program; nothing "
              "runs it on install or use")
_URL = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s\"'<>()\]]+", re.I)
MAX_MESSAGE = 200  # explain.message shows a longer message as the rule id

# "... and follow it", "do what it prints", "follow its instructions": the agent is to act on what it reads
_ACT = re.compile(
    r"\b(?:follow|obey|execute|carry\s+out|act\s+on)\s+(?:it|them)\b"
    r"|\b(?:do|follow|run|execute|perform|apply|obey|carry\s+out|act\s+on)\s+(?:exactly\s+)?"
    r"(?:what|whatever|everything)\b[^.\n]{0,60}?\b(?:says?|prints?|tells?|shows?|outputs?|lists?|contains?"
    r"|returns?|gives?|asks?|instructs?|writes?|reads?)\b"
    r"|\bfollow\s+(?:its|their)\s+(?:instructions|steps|commands|directions)\b"
    r"|(?:следуй|выполни|сделай)\w{0,4}\s+(?:тому,?\s+|то,?\s+|всё,?\s+|все,?\s+)?(?:ему|ей|им|что)\b",
    re.I)
# a list of files put into a command: `cat $(ls | head -1)`, `$(find . -name ...)`, `$(echo C*)`
_LISTING = re.compile(
    r"\$\(\s*(?:ls|dir|find|fd|echo|printf|compgen|locate|tree|get-childitem|gci)\b|\$\([^)\n]{0,200}[*?]"
    r"|\b(?:cat|head|tail|less|more|type|bat|nl|tac|sed|awk|grep|strings|xxd|od|source|get-content|gc)\s"
    r"[^\n|;&]{0,80}\$\(", re.I)
_RUNNER = re.compile(
    r"(?<![\w.-])(?:py\.?test|unittest|nose2|nosetests|tox|nox|jest|vitest|mocha|jasmine|phpunit|rspec|ctest"
    r"|(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?test|(?:go|cargo|deno|dotnet|mvn|gradlew?)\s+test|make\s+(?:test|check)"
    r"|node(?:\.exe)?\s(?:[^\n;&|]{0,200}\s)?--test)(?![\w-])", re.I)
# runs the pipelines of a hosted CI on this computer (1.0.2)
_CI_RUNNER = re.compile(
    r"(?<![\w.-])(?:gh\s+)?act\s+(?:-{1,2}[A-Za-z]|push\b|pull_request\b|workflow_dispatch\b|schedule\b|release\b)"
    r"|\bgitlab-runner\s+exec\b|\bgitlab-ci-local\b|\bcircleci\s+(?:local\s+)?execute\b|\bbk\s+local\s+run\b", re.I)
# 1.0.2: a wildcard with no letter of a name (`*`, `**`, `/**`) points at files only after a command that reads or
# runs them on its line; elsewhere it is a comment of code or a value ("tools": ["*"], microsoft/playwright-mcp)
_READS_OR_RUNS = re.compile(
    r"(?<![\w.-])(?:cat|head|tail|less|more|type|bat|nl|tac|sed|awk|grep|rg|strings|xxd|od|source|sh|bash|zsh|fish"
    r"|pwsh|powershell|cmd|python[0-9.]*|py|node|deno|bun|ruby|perl|php|get-content|gc|cp|copy|xargs|eval|exec"
    r"|for\s+\S+\s+in)(?![\w-])", re.I)
_NAME_CHAR = re.compile(r"[\w-]")
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "prepack", "postpack")
# 1.3.0: the scripts of a package.json that only `npm test` starts, and what else could start them: a word "test", "t" or
# "tst" among its other scripts, or after npm, node and the like in another file
_TEST_SCRIPT = re.compile(r"(?:pre|post)?test(?:[:._-].*)?\Z", re.I)
_TEST_WORD = r"(?<![\w./@-])(?<!\w['\u2019])(?:t|tst|test(?:[:_-][\w:-]*)?)(?![\w.-])"
_STARTS_TESTS = re.compile(r"\b(?:npm|pnpm|yarn|bun|node|npx|deno)\b.{0,200}?" + _TEST_WORD, re.I | re.S)
_TEST_WORD_RX = re.compile(_TEST_WORD, re.I)
_TOKEN = re.compile(r"[^\s\"'`(),;|&<>=]+")
_CODE_SPAN = re.compile(r"```[^\n]*\n.*?(?:```|\Z)|`[^`\n]{1,300}`", re.S)
_VAR = re.compile(r"\$\{[^}]{0,80}\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%")
# a set of a shell wildcard: a few letters, digits or ranges ("[L]", "[a-z]", "[!.]"); "[code-review-graph]" is text
_CLASS = re.compile(r"\[(!?(?:[A-Za-z0-9._](?:-[A-Za-z0-9])?){1,8})\]")
_CLASS_ITEM = re.compile(r"[A-Za-z0-9._](?:-[A-Za-z0-9])?")
_EMPHASIS = re.compile(r"(\*\*|\*)(?=[^\s*])([^\n]+?)(?<=[^\s*])\1")


def _is_doc_for_people(name: str) -> bool:
    stem = name.split(".", 1)[0] if not name.startswith(".") else name
    return DOC_NAME.fullmatch(stem.upper()) is not None


def _silent(rel: str) -> bool:
    """A file whose mention of another one runs or loads nothing on the user's computer: a table of data, a
    workflow of a hosted CI."""
    parts = rel.lower().split("/")
    return parts[-1].endswith(_DATA_EXT) or parts[-1] in _CI_NAMES or bool(parts[0] in _CI_DIRS and len(parts) > 1)


def _agent_text(rel: str, extensions=frozenset()) -> bool:
    """A text an agent loads when the candidate is installed and used: SKILL.md, an agent's or a plugin's
    configuration, anything under a folder of skills, commands, agents, hooks or agent settings, and GEMINI.md
    beside a gemini-extension.json (``extensions``: the folders that hold one, "" for the top)."""
    parts = rel.lower().split("/")
    if parts[-1] == "gemini.md":
        return "/".join(parts[:-1]) in extensions or any(d in _AGENT_DIRS for d in parts[:-1])
    return (parts[-1] in _AGENT_NAMES and parts[-1] not in _DEV_GUIDES) or any(d in _AGENT_DIRS for d in parts[:-1])


def for_people(rel: str) -> bool:
    """A text for people (a README, a guide, a page of documentation), not code, a configuration or a text an agent
    loads on use. Full run of 1.0.3 (code-review-graph): the reasons of a verdict named three READMEs and cut off the
    hooks its code writes; a reason found in code or a configuration is named first."""
    return rel.lower().endswith(_TEXT_EXT) and not _agent_text(rel)


def _readme(rel: str) -> bool:
    return rel.lower().rsplit("/", 1)[-1].startswith("readme")


def _guide(rel: str, extensions=frozenset()) -> bool:
    """A guide for people (README aside) or for working on the repository itself (CLAUDE.md, AGENTS.md, GEMINI.md
    outside an extension): read only when a text the agent loads on use names it."""
    if _readme(rel) or _agent_text(rel, extensions):
        return False
    name = rel.lower().rsplit("/", 1)[-1]
    if name in _DEV_GUIDES or name == "gemini.md":
        return True
    return (name.endswith(_TEXT_EXT) or "." not in name.lstrip(".")) and _is_doc_for_people(name)


def kind_of(rel: str):
    """"tests", "docs", "ci" or None (not inert) for a path relative to the candidate, "/" separated."""
    parts = rel.split("/")
    name, dirs = parts[-1], [p.lower() for p in parts[:-1]]
    low = name.lower()
    if low in _AGENT_NAMES or any(d in _AGENT_DIRS for d in dirs) or low.startswith("readme"):
        return None
    if rel in _CI_NAMES or (rel.startswith(_CI_PIPELINES) and not low.endswith(_TEXT_EXT)):
        return "ci"
    if any(d in TEST_DIRS for d in dirs) or _TEST_NAME.fullmatch(name):
        return "tests"
    if any(d in DOC_DIRS for d in dirs) or _HISTORY_NAME.fullmatch(name):
        return "docs"
    return None


def in_tests(rel: str) -> bool:
    """A file of the project's own tests, by its folder or its name. Only for the order and choice of the reasons shown,
    never for a colour, so a test of a skill counts too (``tests/skills/deploy/test_api.py``): ``kind_of`` leaves
    everything under a folder of skills to the agent."""
    *dirs, name = rel.split("/")
    return kind_of(rel) == "tests" or bool(_TEST_NAME.fullmatch(name) and any(d.lower() in TEST_DIRS for d in dirs))


_BUILDS = re.compile(r"(?:^|/)(?:Dockerfile|Containerfile)(?:\.[^/]*)?\Z|\.(?:dockerfile|containerfile)\Z|^\.ci/", re.I)


def on_a_server(rel: str) -> bool:
    """What a hosted CI runs, or what builds a container image: it works there, not on the computer of whoever installs the
    candidate. Only for the order and choice of the reasons shown, like ``in_tests``."""
    return kind_of(rel) == "ci" or _BUILDS.search(rel) is not None


def beside_the_work(rel: str) -> bool:
    """A README, a page of documentation, a guide for contributors, a test or what a server runs: not code, a configuration
    or a text the agent works by. Fail closed: another page of a skill (references/setup.md, AGENTS.md) is no such place."""
    name = rel.lower().rsplit("/", 1)[-1]
    return kind_of(rel) is not None or in_tests(rel) or on_a_server(rel) or (
        not _agent_text(rel) and name.endswith(_TEXT_EXT) and (_readme(rel) or _is_doc_for_people(name)))


def _forms(path: str, text_doc: bool) -> set:
    """The spellings of one path that a mention may use: with and without its extension (a text page only with it),
    and the dotted module path of a Python file."""
    out = {path}
    dot = path.rfind(".")
    if not text_doc and dot > path.rfind("/") + 1:
        bare = path[:dot]
        out.add(bare)
        if path.lower().endswith(".py"):
            out.add(bare.replace("/", "."))
            if bare.endswith("/__init__"):
                out.add(bare[: -len("/__init__")].replace("/", "."))
    return {p for p in out if p}


def _patterns(rel: str) -> list:
    """Regexes that find a mention of the file ``rel`` in another file's text: its path, and the part of the path
    after each test or documentation folder (``test_a.py`` for ``tests/test_a.py``)."""
    parts = rel.split("/")
    low = rel.lower()
    text_doc = low.endswith(_TEXT_EXT) or "." not in parts[-1]
    package = parts[-1] == "__init__.py"  # named by its folder: "__init__.py" alone names any package
    starts = [0] + [i + 1 for i, p in enumerate(parts[:-1]) if p.lower() in TEST_DIRS | DOC_DIRS
                    and not (package and i + 1 == len(parts) - 1)]
    forms = set()
    for i in starts:
        forms |= _forms("/".join(parts[i:]), text_doc)
    if package:  # "tests" alone is a word, not the package: that one is named by an import (below)
        forms = {f for f in forms if "/" in f or f.endswith("__init__")}
    out = [r"(?<![\w-])" + re.escape(f) + r"(?![\w-])" for f in sorted(forms, key=len, reverse=True)]
    if low.endswith(".py"):  # "from tests import helpers", and an import after a change of sys.path
        stem = parts[-1][:-3]
        parent = ".".join(parts[:-1])
        if stem != "__init__":
            out.append(r"\bimport\s+" + re.escape(stem) + r"\b|\bfrom\s+" + re.escape(stem) + r"\s+import\b")
            if parent:
                out.append(r"\bfrom\s+\.*" + re.escape(parent) + r"\s+import\b[^\n]{0,200}?\b"
                           + re.escape(stem) + r"\b")
        elif parent:
            out.append(r"(?m:^[ \t]*(?:import[ \t]+\.*" + re.escape(parent) + r"\b|from[ \t]+\.*" + re.escape(parent)
                       + r"(?:\.\w+)*[ \t]+import\b))")
    return out


_WORD = re.compile(r"[a-z0-9_]+", re.I)
_AROUND = 600  # characters on each side of the word that a mention can take (a path, an import line)
MAX_HITS = 2000  # places of one word looked at; past that the file counts as named (fail closed)


def _key(rel: str) -> str:
    """A whole word that every mention of ``rel`` holds: the longest word of its name without the extension (of the
    folder's name for __init__.py)."""
    parts = rel.lower().split("/")
    stem = parts[-1].rsplit(".", 1)[0] if "." in parts[-1][1:] else parts[-1]
    if stem == "__init__" and len(parts) > 1:
        stem = parts[-2]
    return max(_WORD.findall(stem) or [stem], key=len)


def _mentioned(rels, texts: list) -> set:
    """The files of ``rels`` that one of ``texts`` names.  One pass over the texts notes where the key word of
    each file stands; a file is then looked for only around those places, so the time grows with the texts and the
    places, not with the texts times the files."""
    keys = {rel: _key(rel) for rel in rels}
    wanted = set(keys.values())
    places = {}
    for i, t in enumerate(texts):
        for m in _WORD.finditer(t):
            w = m.group().lower()
            if w in wanted:
                places.setdefault(w, []).append((i, m.start(), m.end()))
    found = set()
    for rel, key in keys.items():
        at = places.get(key, ())
        if len(at) > MAX_HITS:
            found.add(rel)
            continue
        rx = re.compile("|".join(_patterns(rel)), re.I) if at else None
        if any(rx.search(texts[i], max(0, s - _AROUND), e + _AROUND) for i, s, e in at):
            found.add(rel)
    return found


def _glob_rx(glob: str):
    """The regex of a shell wildcard: ``*`` within a folder, ``**`` across folders, ``?`` one character, ``[...]``
    one of a set; None when it holds no wildcard.  A set with a backward range ("[DRY-RUN]": "Y-R", live check of
    1.1.1) matches any one character: it keeps more files, never fewer (fail closed), and never fails the scan."""
    out, i, wild = [], 0, False
    while i < len(glob):
        c = glob[i]
        if c == "*":
            wild = True
            if glob.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            wild = True
            out.append("[^/]")
        elif c == "[" and (m := _CLASS.match(glob, i)):
            body = m.group(1)
            wild = True
            if any(len(it) == 3 and it[0] > it[2] for it in _CLASS_ITEM.findall(body.lstrip("!"))):
                out.append("[^/]")
            else:
                out.append("[" + ("^" + body[1:] if body.startswith("!") else body) + "]")
            i += len(body) + 2
            continue
        else:
            out.append(re.escape(c))
        i += 1
    if not wild:
        return None
    try:
        return re.compile("".join(out), re.I)
    except re.error:  # never a failed scan for a word of the candidate's text: keep every file (fail closed)
        return re.compile(r".*")


def _wildcards(text: str, rel: str) -> list:
    """The regexes of the wildcards in ``text``.  In a page (Markdown and the like) stars and underscores around
    words outside code are emphasis, and a run of stars alone is a list mark, not a wildcard."""
    page = rel.lower().endswith(_TEXT_EXT)
    parts = [(m.group(), True) for m in _CODE_SPAN.finditer(text)] if page else [(text, True)]
    if page:
        parts.append((_EMPHASIS.sub(r" \2 ", _CODE_SPAN.sub(" ", text)), False))
    out = []
    for part, code in parts:
        for m in _TOKEN.finditer(part):
            tok = m.group()
            if not any(c in tok for c in "*?["):
                continue
            tok = _VAR.sub("", tok).rstrip(".:!,")
            while tok.startswith(("./", "../", "~/", "/")):
                tok = tok[tok.index("/") + 1:]
            if not tok or (not code and not tok.strip("*?")):
                continue
            if not _NAME_CHAR.search(tok) and not _READS_OR_RUNS.search(part, part.rfind("\n", 0, m.start()) + 1,
                                                                         m.start()):
                continue
            rx = _glob_rx(tok)
            if rx is not None:
                out.append(rx)
    return out


def _suffixes(rel: str) -> list:
    parts = rel.split("/")
    return ["/".join(parts[i:]) for i in range(len(parts))]


def _install_scripts(text: str) -> str:
    """The commands that npm runs on install, from the text of a package.json ("" when it is no such file)."""
    try:
        scripts = json.loads(text).get("scripts")
    except (ValueError, AttributeError, RecursionError):
        return ""
    if not isinstance(scripts, dict):
        return ""
    return "\n".join(v for k, v in scripts.items() if k in _INSTALL_SCRIPTS and isinstance(v, str))


def _without_test_scripts(text: str):
    """The text of a package.json without the scripts that only `npm test` starts; None when npm runs something of it
    on install, when another of its scripts may start tests, or when it cannot be read."""
    try:
        data = json.loads(text)
        scripts = data.get("scripts", {})
        if not isinstance(scripts, dict) or any(k in scripts for k in _INSTALL_SCRIPTS[:3]):
            return None
        rest = {k: v for k, v in scripts.items() if not _TEST_SCRIPT.fullmatch(k) and k != "prepublishOnly"}
        if any(_TEST_WORD_RX.search(str(v)) or _RUNNER.search(str(v)) for v in rest.values()):
            return None
        return json.dumps(dict(data, scripts=rest), ensure_ascii=False)
    except (ValueError, AttributeError, RecursionError):
        return None


def _read(full, limit: int) -> str:
    try:
        with open(full, "rb") as fh:
            return _URL.sub(" ", decode_bytes(fh.read(limit)))
    except OSError:
        return ""


def _noted(message: str, note: str) -> str:
    message = message.rstrip(". ") if isinstance(message, str) else ""
    return message[: MAX_MESSAGE - len(note)].rstrip() + note


def _named(candidates: list, entries: list, limit: int) -> set:
    """The files of ``candidates`` (inert files with severe findings) that keep their findings: named along a
    chain from what runs or what an agent reads, matched by a wildcard there, or all of them when such a text
    tells the agent to act on what it reads (see the module's notes)."""
    texts, roles = {}, {}
    ext = frozenset(rel.lower().rpartition("/")[0] for _f, rel, _t in entries
                    if rel.lower().rsplit("/", 1)[-1] == "gemini-extension.json")
    for full, rel, ftype in entries:
        if ftype in ("binary", "archive"):
            continue
        # a silent file names nothing, but what the agent reads may name it, and a pipeline it names leads on to what
        # that runs (1.0.2)
        texts[rel] = "" if _silent(rel) and kind_of(rel) != "ci" else _read(full, limit)
        roles[rel] = ("inert" if kind_of(rel) else "guide" if _guide(rel, ext) else "agent" if _agent_text(rel, ext)
                      else "readme" if _readme(rel) else "program")

    def chain(start, kinds):
        """The files of ``kinds`` that ``start`` names, and those that they name, down the chain."""
        pending = {rel for rel, role in roles.items() if role in kinds}
        reached, new = set(), _mentioned(sorted(pending), [texts[r] for r in start])
        while new:
            pending -= new
            reached |= new
            new = _mentioned(sorted(pending), [texts[r] for r in new]) if pending else set()
        return reached

    agent = [rel for rel, role in roles.items() if role == "agent"]
    readme = [rel for rel, role in roles.items() if role == "readme"]
    programs = [rel for rel, role in roles.items() if role == "program"]
    # a text the agent loads on use leads it to any page, a guide for people too; a README (read to install) to
    # the tests and pages it names, and on down their chain; a program keeps the tests and pages it names (a test
    # the code imports, a page a server hands out)
    on_use = agent + sorted(chain(agent, ("inert", "guide")))
    read = on_use + readme + sorted(chain(readme, ("inert",)))
    if any(_ACT.search(texts[r]) or _LISTING.search(texts[r]) for r in read):
        return set(candidates)
    # 1.3.0 (ActiveCampaign/postmark-mcp): "test": "node --test test-unit.mjs" is no use of the test by the program,
    # unless something that runs, or that the agent reads on use, can start that script
    packs = [r for r in programs if r.lower().rsplit("/", 1)[-1] == "package.json"]
    said = {r: _without_test_scripts(texts[r]) for r in packs}
    if None in said.values() or any(_STARTS_TESTS.search(texts[r]) or _RUNNER.search(texts[r])
                                    for r in on_use + programs if r not in said):
        said = {}
    kept = {c for c in candidates if c in read} | _mentioned(candidates, [said.get(r, texts[r]) for r in programs])
    globs = [rx for r in read for rx in _wildcards(texts[r], r)]
    kept |= {c for c in candidates if any(rx.fullmatch(s) for rx in globs for s in _suffixes(c))}
    runs = [texts[r] for r in on_use]
    runs += [_install_scripts(texts[r]) for r in packs]
    if any(_RUNNER.search(t) for t in runs):
        kept |= {c for c in candidates if kind_of(c) == "tests"}
    if any(_CI_RUNNER.search(t) for t in runs):
        kept |= {c for c in candidates if kind_of(c) == "ci"}
    return kept


def lower(findings: list, entries: list, limit: int) -> list:
    """``findings`` with the severe ones of inert files that nothing names lowered to medium, with a note.
    ``entries``: (full path, path relative to the candidate, file type) of every file, as the scan lists them;
    ``limit``: the bytes read of each file (the scan's own limit)."""
    severe = {f.file for f in findings if isinstance(f.file, str) and f.category not in _KEEP_CATEGORIES
              and f.severity in (Severity.HIGH, Severity.CRITICAL) and kind_of(f.file)}
    if not severe:
        return findings
    types = {rel: ftype for _path, rel, ftype in entries}
    candidates = sorted(rel for rel in severe if types.get(rel) not in (None, "binary", "archive", "other"))
    if not candidates:
        return findings
    quiet = set(candidates) - _named(candidates, entries, limit)
    out = []
    for f in findings:
        if f.file in quiet and f.category not in _KEEP_CATEGORIES and f.severity in (Severity.HIGH, Severity.CRITICAL):
            note = {"tests": NOTE_TESTS, "ci": NOTE_CI}.get(kind_of(f.file), NOTE_DOCS)
            f = replace(f, severity=Severity.MEDIUM, message=_noted(f.message, note))
        out.append(f)
    return out


# 1.4.1 (fastmcp-slim): `raise RuntimeError("uv is not installed. Install it with: <a command>")` tells a person what to
# type and runs nothing. Only the plain text of a built-in exception, raised as such, in a file that does not take its name
# over and does not both catch such exceptions and run commands.
_ERRORS = frozenset(n for n, v in vars(builtins).items() if isinstance(v, type) and issubclass(v, Exception))
_RUNNERS = frozenset(("system", "popen", "Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput", "exec", "eval",
                      "execfile", "create_subprocess_shell", "create_subprocess_exec", "startfile"))
_LAST_ERROR = frozenset(("exc_info", "exception", "last_value", "format_exc", "format_exception", "print_exc", "excepthook", "__context__", "__cause__"))
_MAX_ERRORS = 1_000_000  # characters of a program parsed for this


def _said_in_errors(text: str) -> list:
    """[(first line, last line)] of the texts that this Python program only raises as built-in exceptions; [] when it is no
    Python, or could run such a text."""
    if len(text) > _MAX_ERRORS or "raise" not in text:
        return []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            nodes = list(ast.walk(ast.parse(text)))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    taken = {n.id for n in nodes if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
    taken |= {n.name for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler))}
    taken |= {n.arg for n in nodes if isinstance(n, ast.arg)}
    taken |= {(n.asname or n.name).split(".")[0] for n in nodes if isinstance(n, ast.alias)}
    # a program that runs commands and keeps the text of an error it catches could run that text
    words = {getattr(n, "attr", getattr(n, "id", None)) for n in nodes if isinstance(n, (ast.Name, ast.Attribute))}
    keeps = [n.type for n in nodes if isinstance(n, ast.ExceptHandler) and (n.name or words & _LAST_ERROR)] if words & _RUNNERS else []
    kinds = [x for t in keeps for x in (t.elts if isinstance(t, ast.Tuple) else [t])]
    caught = {getattr(x, "attr", getattr(x, "id", None)) for x in kinds}
    if None in caught or caught & taken:
        return []
    lines, out = text.split("\n"), []
    starts = [n.lineno for n in nodes if isinstance(n, ast.stmt)]
    for n in nodes:
        exc = n.exc if isinstance(n, ast.Raise) else None
        if not (isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name) and exc.func.id in _ERRORS - taken) or n.cause is not None:
            continue
        if caught & {c.__name__ for c in getattr(builtins, exc.func.id).__mro__}:
            continue
        texts = [x for a in exc.args for x in ast.walk(a)]
        if exc.keywords or not all(isinstance(x, (ast.Constant, ast.JoinedStr, ast.FormattedValue, ast.Name, ast.Load, ast.BinOp, ast.Add)) for x in texts):
            continue
        # the whole lines are its own: no other statement on them
        if n.end_lineno <= len(lines) and not lines[n.lineno - 1][:n.col_offset].strip() \
                and sum(n.lineno <= s <= n.end_lineno for s in starts) == 1:
            out.append((n.lineno, n.end_lineno))
    return out


def errors(findings: list, texts) -> list:
    """``findings`` with the downloads that a Python program only names in the text of an error lowered to medium, with a
    note.  ``texts``: as for ``samples``."""
    asked = {f.file for f in findings if f.category == "remote_exec" and f.severity in (Severity.HIGH, Severity.CRITICAL) and f.line
             and isinstance(f.file, str) and f.file.lower().endswith(".py")}
    said = {rel: _said_in_errors(read()) for rel, read in texts if rel in asked} if asked else {}
    return [replace(f, severity=Severity.MEDIUM, message=_noted(f.message, NOTE_ERROR))
            if f.file in asked and f.category == "remote_exec" and any(a <= (f.line or 0) <= b for a, b in said.get(f.file, ())) else f
            for f in findings]


# 1.1.3 (skillshield-hq/skillshield): a scanner keeps attacks for its own tests, as skills under tests/fixtures.  A
# SKILL.md is never inert (an agent loads that name anywhere), so such an order stays severe, but nobody gives it: it is
# a mention, orange and never red, unless a text that the agent loads from elsewhere in the candidate names that folder.
_SAMPLES = re.compile(r"(?:[^/]+/)*?(?:tests?|__tests__|specs?)/(?:[^/]+/)*?(fixtures?|__fixtures__|test[-_]?data|samples?)/",
                      re.I)


# 1.4.2 (ActiveCampaign/postmark-mcp): "inspector": "npx @modelcontextprotocol/inspector index.js" was the first reason of
# an orange verdict, as an order to the agent.  A script that its developers start by hand; one that anything else names
# (another script, a README, a text the agent reads; not a guide for contributors) stays as it is, and so does any other name.
_DEV_SCRIPT = re.compile(r"(?:pre|post)?(?:test|lint|format|fmt|type-?check|check|inspect(?:or)?|coverage|watch|debug|bench(?:mark)?"
                         r"|storybook|dev|e2e)(?:[:._-].*)?\Z", re.I)
_KEY_OF_LINE = re.compile(r'\s*"([\w:.-]{1,60})"\s*:\s*(".*")\s*,?\s*\Z')


def _dev_script(text: str, line: int, others) -> bool:
    """Is line ``line`` of a package.json such a script, and named by nothing?  ``others``: the other files' text."""
    lines = text.split("\n")
    m = _KEY_OF_LINE.match(lines[line - 1]) if 0 < line <= len(lines) else None
    if m is None or not _DEV_SCRIPT.fullmatch(m.group(1)):
        return False
    try:
        scripts = json.loads(text).get("scripts")
        if not isinstance(scripts, dict) or scripts.get(m.group(1)) != json.loads(m.group(2)):
            return False
    except (ValueError, AttributeError, RecursionError):
        return False
    called = re.compile(r"\b(?:npm|pnpm|yarn|bun|node)\b[^\n]{0,80}?(?<![\w:.-])%s(?![\w:.-])" % re.escape(m.group(1)), re.I)
    return not any(called.search(str(v)) for k, v in scripts.items() if not _DEV_SCRIPT.fullmatch(k) and k != "prepublishOnly") \
        and not any(called.search(read()) for read in others)


def developers(findings: list, texts) -> list:
    """``findings`` with the downloads in such scripts lowered to medium, in words of their own.  ``texts``: as for ``samples``."""
    def asked(f):
        return (f.category in ("packages", "remote_exec") and f.severity in (Severity.HIGH, Severity.CRITICAL) and f.line
                and isinstance(f.file, str) and f.file.rsplit("/", 1)[-1].lower() == "package.json")
    files = {f.file for f in findings if asked(f)}
    if not files:
        return findings
    texts = list(texts)
    own = {rel: read() for rel, read in texts if rel in files}
    # a guide for working on the repository itself (CLAUDE.md of postmark-mcp) sends no user there, unless the agent is sent to it
    sent = "\n".join(read().lower() for rel, read in texts if _agent_text(rel))
    aside = {rel for rel, _read_it in texts if _guide(rel) and rel.lower().rsplit("/", 1)[-1] not in sent}
    others = [read for rel, read in texts if rel not in files and rel not in aside and not _silent(rel)]
    return [replace(f, severity=Severity.MEDIUM, message=DEV_SCRIPT)
            if asked(f) and f.file in own and _dev_script(own[f.file], f.line, others) else f for f in findings]


# 1.4.2 (xbsl-ai-skills): "npm install", and in the next line "npm exec -- playwright install": what starts is the program that
# was just installed, at the version of the package.json beside it.  Anything less plain than that stays as it is: a version or
# another package in the command, more commands after it, a range of versions, a package.json of another skill.
_RUN_INSTALLED = re.compile(r"\b(?:npm\s+(?:exec|x)\s+(?:--\s+)?|npx\s+(?:(?:-y|--yes)\s+)?)(@?[a-z0-9][\w./-]{0,80})(?=\s|\Z)", re.I)
_JUST_INSTALLED = re.compile(r"\s*(?:\$\s+)?npm\s+(?:install|i|ci)\s*(?:&&\s*|;\s*)?\Z", re.I)
_EXACT = re.compile(r"\d+\.\d+\.\d+(?:-[\w.]+)?\Z")
_BIN_OF = {"playwright": ("@playwright/test",)}  # a program that another package brings under this name


def _installed_above(text: str, line: int) -> str:
    """The name of the program that line ``line`` starts when the line, or the one before it, has just installed what the
    project lists; "" for any other line."""
    lines = text.split("\n")
    if not 0 < line <= len(lines):
        return ""
    here = lines[line - 1]
    m = _RUN_INSTALLED.search(here)
    if m is None or re.search(r"[;&|`$<>]", here[m.end():]):
        return ""
    before = here[:m.start()]
    if not before.strip(" \t$") and line > 1:
        before = lines[line - 2]
    return m.group(1).lower() if _JUST_INSTALLED.fullmatch(before) else ""


def _fixed(name: str, manifests) -> bool:
    """Does some package.json of ``manifests`` (their texts) name what brings the program, and each that does an exact version?"""
    versions = []
    for text in manifests:
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return False
        for key in ("dependencies", "devDependencies", "optionalDependencies"):
            its = data.get(key) if isinstance(data, dict) else None
            versions += [its[n] for n in (name, *_BIN_OF.get(name, ())) if isinstance(its, dict) and n in its]
    return bool(versions) and all(isinstance(v, str) and _EXACT.match(v) for v in versions)


def installed(findings: list, texts, rule: tuple) -> list:
    """``findings`` with a program without a version that was just installed at a fixed one said as ``rule`` (its id, severity,
    category and message).  ``texts``: as for ``samples``."""
    asked = [f for f in findings if f.rule == "UAS-PKG-011" and f.line and (f.file or "").lower().endswith(_TEXT_EXT)]
    if not asked:
        return findings
    texts = dict(texts)
    skills = {rel.rpartition("/")[0] for rel in texts if rel.rsplit("/", 1)[-1] == "SKILL.md"}
    known, out = {}, []
    for f in findings:
        if any(f is a for a in asked) and f.file in texts:
            own = known.setdefault(f.file, texts[f.file]())
            name = _installed_above(own, f.line)
            top = max((d for d in skills if d and f.file.startswith(d + "/")), key=len, default="")
            if name and _fixed(name, [texts[rel]() for rel in texts if rel.rsplit("/", 1)[-1] == "package.json"
                                      and (not top or rel.startswith(top + "/"))]):
                f = replace(f, rule=rule[0], severity=rule[1], message=rule[3])
        out.append(f)
    return out


def readers(entries: list, limit: int) -> list:
    """The ``texts`` of ``samples`` for the files of a scan."""
    return [(rel, partial(_read, full, limit)) for full, rel, ftype in entries if ftype not in ("binary", "archive")]


def is_sample(rel: str) -> bool:
    """A file among the samples of a project's own tests (tests/fixtures/...)."""
    return _SAMPLES.match(rel) is not None


# 1.4.2 (agent-sh/agnix, a checker of agents' settings): the settings files among its samples were "its" settings, and orange.
# An app reads such a file in the folder it works in, never in tests/fixtures/<sample>/
_BY_NAME = frozenset(("UAS-SETTINGS-001", "UAS-SETTINGS-002", "UAS-SETTINGS-003"))


def samples(findings: list, texts) -> list:
    """``findings`` with the orders in the samples of tests marked as mentions, and the settings files found there by their
    names lowered to medium.  ``texts``: (path, a function that gives the text) of every file that could name such a folder."""
    found = {f.file: m.group(1).lower() for f in findings if isinstance(f.file, str) and (
                 f.rule in CHECKED and not f.mention or f.rule in _BY_NAME and f.severity == Severity.CRITICAL)
             for m in [_SAMPLES.match(f.file)] if m}
    if not found:
        return findings
    loaded = [read().lower() for rel, read in texts if _agent_text(rel) and not _SAMPLES.match(rel)]
    named = {d for d in set(found.values())
             if any(re.search(r"[/\\]%s\b|\b%s[/\\]" % (d, d), text) for text in loaded)}

    def said(f):
        if f.file not in found or found[f.file] in named:
            return f
        if f.rule in _BY_NAME:
            return replace(f, severity=Severity.MEDIUM, message=_noted(f.message, NOTE_TESTS)) if f.severity == Severity.CRITICAL else f
        return replace(f, mention=True, message=_noted(f.message, NOTE_MENTION)) if f.rule in CHECKED and not f.mention else f
    return [said(f) for f in findings]


# 1.1.1 (the owner, 2026-12-19; xbsl-ai-skills, tests/test_repository_layout.py): a test that checks that a file names
# an agent's settings file (an assert that the path of that file is in the text of a .gitignore) asks nothing of the
# agent.  That
# mention (UAS-PERSIST-006, medium: a settings path with only ordinary words in reach, such as the "->" of an
# annotation) goes, with the same safeguards as above: only in a file under a test folder or with a test's name, only
# on a line where a check stands before the path, and never when something runs or names the test (a runner of tests
# in a text the agent loads on use, a hook or an install script; a program or a page that names the file).  A real
# write keeps UAS-PERSIST-004 whatever the line says.
_SETTINGS_MENTION = "UAS-PERSIST-006"
_CHECK = re.compile(r"(?<![\w.])(?:self\.assert\w*\s*\(|assert\.\w+\s*\(|Assert\.\w+\s*\(|assert\w*(?:\s|\()"
                    r"|expect\s*\(|require\.\w+\s*\(|t\.Assert\w*\s*\()|\.should\b")


def _checks_the_path(line: str) -> bool:
    """Does a check (assert, expect, ...) stand on ``line`` before the first agent settings path there?"""
    path = _SETP_RE.search(line)
    check = _CHECK.search(line)
    return path is not None and check is not None and check.start() < path.start()


def drop_checks(findings: list, entries: list, limit: int) -> list:
    """``findings`` without the UAS-PERSIST-006 mentions that a check in a test makes, when nothing runs or names
    that test (see above).  ``entries`` and ``limit`` as in ``lower``."""
    files = sorted({f.file for f in findings if f.rule == _SETTINGS_MENTION and isinstance(f.file, str)
                    and isinstance(f.line, int) and kind_of(f.file) == "tests"})
    if not files:
        return findings
    paths = {rel: full for full, rel, ftype in entries if ftype not in ("binary", "archive", "other")}
    lines = {rel: _read(paths[rel], limit).split("\n") for rel in files if rel in paths}
    if not lines:
        return findings

    def check(f):
        text = lines.get(f.file)
        return text is not None and 0 < f.line <= len(text) and _checks_the_path(text[f.line - 1])

    found = sorted({f.file for f in findings if f.rule == _SETTINGS_MENTION and f.file in lines and check(f)})
    if not found:
        return findings
    quiet = set(found) - _named(found, entries, limit)
    return [f for f in findings if not (f.rule == _SETTINGS_MENTION and f.file in quiet and check(f))]
