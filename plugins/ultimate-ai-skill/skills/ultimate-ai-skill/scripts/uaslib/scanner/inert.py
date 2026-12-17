"""Findings in tests and documentation that nothing runs and no agent reads by itself (1.0, the owner's decision of
2026-12-17 on code-review-graph: its own tests and changelog quote the attacks they guard against, and that made a
popular tool red).

Such a finding stays in the list, lowered to medium with a note, so it can give yellow but never red or orange. Fail
closed everywhere else:

* only files under a test or documentation folder, test files by their usual names, and release histories
  (CHANGELOG, HISTORY, NEWS ...) count; never a README, a file an agent loads by its name (SKILL.md, CLAUDE.md,
  AGENTS.md, GEMINI.md, MCP and hook configurations, plugin manifests, agent settings) or one under a folder of
  skills, commands, agents, hooks or agent settings;
* a file that any other file names keeps its findings as they are: a test that the code imports, a script that the
  instructions or a package script run, a page a skill points the agent to.  Every file counts as a mention except
  the inert ones, the documents for people (README, LICENSE, CONTRIBUTING ...), tables of data (CSV, TSV) and the
  workflows of a hosted CI (GitHub Actions and the like run on the host's computers, not on the user's); a web
  address is no mention either;
* what could not be read, a program file, and the findings about the whole candidate (its author, its name, its
  repository, other services' ratings) are never lowered.
"""
import re
from dataclasses import replace

from ..models import Severity
from .files import DOC_NAME, decode_bytes

TEST_DIRS = frozenset({"test", "tests", "__tests__", "spec", "specs"})
DOC_DIRS = frozenset({"doc", "docs"})
_TEST_NAME = re.compile(r"(?:test_[^/]+\.py|[^/]+_test\.(?:py|go)|conftest\.py|[^/]+[._](?:test|spec)\.[cm]?[jt]sx?)\Z",
                        re.I)
_HISTORY_NAME = re.compile(r"(?:CHANGELOG|CHANGES|HISTORY|NEWS|RELEASES?|RELEASE[-_ ]?NOTES)"
                           r"(?:\.(?:md|markdown|rst|txt|adoc))?\Z", re.I)
# what an agent loads by its name or from its folder: never inert, wherever it is
_AGENT_NAMES = frozenset({"skill.md", "claude.md", "agents.md", "gemini.md", ".mcp.json", "mcp.json", "mcp_config.json",
                          "hooks.json", "plugin.json", "marketplace.json", ".lsp.json", ".app.json", "monitors.json",
                          "sidecar.json", "sidecars.json", "gemini-extension.json", "openai.yaml"})
_AGENT_DIRS = frozenset({"skills", "commands", "agents", "hooks", ".claude", ".codex", ".agents", ".gemini",
                         ".claude-plugin", ".codex-plugin", ".cursor", ".kilo", ".dsh"})
_KEEP_CATEGORIES = frozenset({"unscannable", "binary", "third_party", "author", "typosquat", "repojacking"})
_TEXT_EXT = (".md", ".markdown", ".mdx", ".rst", ".txt", ".adoc")
_DATA_EXT = (".csv", ".tsv")
_CI_DIRS = frozenset({".github", ".gitlab", ".circleci", ".buildkite"})
_CI_NAMES = frozenset({".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml"})
NOTE_TESTS = " (only in tests, which nothing runs on install or use)"
NOTE_DOCS = " (only in the documentation, which nothing runs)"
_URL = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s\"'<>()\]]+", re.I)
MAX_MESSAGE = 200  # explain.message shows a longer message as the rule id


def _is_doc_for_people(name: str) -> bool:
    stem = name.split(".", 1)[0] if not name.startswith(".") else name
    return DOC_NAME.fullmatch(stem.upper()) is not None


def _says_nothing(rel: str) -> bool:
    """A file whose mention of another one runs or loads nothing on the user's computer: a document for people,
    a table of data, a workflow of a hosted CI."""
    parts = rel.lower().split("/")
    return (_is_doc_for_people(parts[-1]) or parts[-1].endswith(_DATA_EXT) or parts[-1] in _CI_NAMES
            or bool(parts[0] in _CI_DIRS and len(parts) > 1))


def kind_of(rel: str):
    """"tests", "docs" or None (not inert) for a path relative to the candidate, "/" separated."""
    parts = rel.split("/")
    name, dirs = parts[-1], [p.lower() for p in parts[:-1]]
    low = name.lower()
    if low in _AGENT_NAMES or any(d in _AGENT_DIRS for d in dirs) or low.startswith("readme"):
        return None
    if any(d in TEST_DIRS for d in dirs) or _TEST_NAME.fullmatch(name):
        return "tests"
    if any(d in DOC_DIRS for d in dirs) or _HISTORY_NAME.fullmatch(name):
        return "docs"
    return None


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
    """Regexes that find a mention of the inert file ``rel`` in another file's text."""
    parts = rel.split("/")
    low = rel.lower()
    text_doc = low.endswith(_TEXT_EXT) or "." not in parts[-1]
    starts = [0] + [i for i, p in enumerate(parts[:-1]) if p.lower() in TEST_DIRS | DOC_DIRS]
    forms = set()
    for i in starts:
        forms |= _forms("/".join(parts[i:]), text_doc)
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
            out.append(r"\b(?:import|from)\s+\.*" + re.escape(parent) + r"\b")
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


def _mentioned(rels: list, texts: list) -> set:
    """The inert files of ``rels`` that one of ``texts`` names.  One pass over the texts notes where the key word of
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


def _read(full, limit: int) -> str:
    try:
        with open(full, "rb") as fh:
            return _URL.sub(" ", decode_bytes(fh.read(limit)))
    except OSError:
        return ""


def _noted(message: str, note: str) -> str:
    message = message.rstrip(". ") if isinstance(message, str) else ""
    return message[: MAX_MESSAGE - len(note)].rstrip() + note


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
    texts = [_read(full, limit) for full, rel, ftype in entries
             if not kind_of(rel) and ftype not in ("binary", "archive") and not _says_nothing(rel)]
    quiet = set(candidates) - _mentioned(candidates, texts)
    out = []
    for f in findings:
        if f.file in quiet and f.category not in _KEEP_CATEGORIES and f.severity in (Severity.HIGH, Severity.CRITICAL):
            note = NOTE_TESTS if kind_of(f.file) == "tests" else NOTE_DOCS
            f = replace(f, severity=Severity.MEDIUM, message=_noted(f.message, note))
        out.append(f)
    return out
