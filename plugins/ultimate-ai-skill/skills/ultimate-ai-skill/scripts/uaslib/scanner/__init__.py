"""Deterministic static scanner: walks a quarantined candidate, never runs it.

Every piece of text (a file, an archive member, a decoded block) goes through
``_analyze``: the rule table (``rules.scan_text``), hidden Unicode and padding
checks, network addresses (``network.network_findings``; the hosts fill
``Capabilities.network``), and decoding of encoded blocks, whose text is
analyzed again as code.
Findings inside an archive carry the path ``archive!member``; findings inside
decoded data carry the line of the encoded block in the outer file, and their
evidence starts with the decoding chain (``base64+gzip: ...``).
Plugin manifests (``manifests.inspect``) add the autorun inventory, packages fetched at start and
remote servers; a finding they share with a file (same rule, file and line) is kept once.
"""
import html
import json
import os
import posixpath
import re
from bisect import bisect_right
from dataclasses import replace
from pathlib import Path
from urllib.parse import unquote

from ..models import Capabilities, Finding, ScanReport, Severity, Verdict
from ..verdict import apply_author, compute_verdict, is_aggregator
from . import archives, evasion, instruct, manifests, network
from .files import BINARY_EXT, classify, decode_bytes, is_inert_media, kind_by_name  # noqa: F401
from .rules import EVIDENCE_MAX, RULES, make_evidence, scan_text

__all__ = ["scan", "scan_text", "classify", "RULES", "name_findings", "rejected_finding", "instruction_findings"]

# Same as the quarantine per-file limit: larger files are rejected earlier, and a file
# that still exceeds the cap here is reported instead of being silently truncated.
MAX_READ = 10_000_000
DECODE_DEPTH = 3

REJECT_MESSAGES = {
    "link": "A link was rejected and could not be inspected",
    "windows_name": "A file with a reserved or unsafe Windows name was rejected and could not be inspected",
    "special": "A special file was rejected and could not be inspected",
    "oversize": "A file over the size limit was rejected and could not be inspected",
    "too_many_files": "Too many files: some were rejected and could not be inspected",
    "total_size": "Total size limit exceeded: some files were rejected and could not be inspected",
    "traversal": "A path escaping the package folder was rejected and could not be inspected",
    "collision": "A file whose name clashes with another file or folder (names that differ only in case "
                 "count as the same) was rejected and could not be inspected",
    "bad_path": "A file whose path cannot be stored safely on this system was rejected and could not be "
                "inspected",
}

_MCP_NAMES = {".mcp.json", "mcp.json"}

# ---- package files that an instruction hands to an interpreter ----------------------------------
# "python notes.txt", "bash setup.txt", "node x.md": the file is a program whatever its name says, so it
# is read with the code rules as well and the package is not text only.
_RUN_FILE = re.compile(
    r"(?<![\w.-])(?:python[\d.]{0,4}|pyw?|(?:ba|z|da|k|fi)?sh|node|deno|bun|ruby|perl|php|lua|pwsh|powershell"
    r"|source|tsx|ts-node)(?:\.exe)?(?:[ \t]{1,8}-[\w-]{1,20}){0,4}[ \t]{1,8}[\"']?([^\s\"'`|;&<>()]{1,300})",
    re.IGNORECASE)
_RUN_VARS = ("${CLAUDE_SKILL_DIR}/", "${CLAUDE_PLUGIN_ROOT}/", "$CLAUDE_SKILL_DIR/", "$CLAUDE_PLUGIN_ROOT/")
_MAX_RUN_REFS = 500


def _run_targets(text):
    """Relative paths (lower case, forward slashes) that the instructions pass to an interpreter."""
    out = set()
    for m in _RUN_FILE.finditer(text):
        tok = m.group(1).replace("\\", "/")
        for var in _RUN_VARS:
            if tok.startswith(var):
                tok = tok[len(var):]
                break
        while tok.startswith("./"):
            tok = tok[2:]
        tok = tok.rstrip(".,:")
        if tok and not tok.startswith(("/", "~", "-", "$")) and "://" not in tok and ".." not in tok.split("/"):
            out.add(tok.lower())
            if len(out) >= _MAX_RUN_REFS:
                break
    return out


# ---- documents for people (R42, simplified by ruling R43) ------------------------------------------------
# The agent does not load these: what they tell a contributor to run or do is not an instruction to the
# agent.  Their download-and-run, package and agent-instruction findings are capped at medium.  The cap
# must not be something a candidate can arrange for a file the agent does read, so it is narrow and fails
# closed (it was forged twice through natural names, links and plugin paths of contributor documents):
# * only the license file at the root of the package (LICENSE, LICENCE or COPYING, with ".md", ".txt" or
#   no extension) and, under a root ".github", the issue and pull-request templates, the funding file and
#   the workflows folder.  CONTRIBUTING, CHANGELOG, CODE_OF_CONDUCT, SECURITY and HISTORY get full
#   severity everywhere;
# * no cap at all, for any file, when a plugin manifest or a marketplace entry gives a component a path
#   other than its default (or cannot be read), or when any file the agent or a hook may read (every other
#   instruction file, plugin manifests, hook and MCP configurations) mentions a capped document (the
#   license by its name or a synonym, a template by its name, ".github") or tells the agent to read all
#   the files, every Markdown file, "*.md" or the folder.  The text is compared with HTML entities and
#   percent escapes decoded, in lower case, without spaces, hyphens and underscores;
# * more capped candidates, or more text in the files that may read them, than a real package has: no cap
#   at all (it keeps the check bounded).
_LICENSE_DOC = re.compile(r"(LICEN[CS]E|COPYING)(?:\.md|\.txt)?\Z", re.IGNORECASE)
_LICENSE_WORDS = ("license", "licence", "copying", "лицензи")
_CAPPED = frozenset(("remote_exec", "packages", "agent_instructions", "remote_instructions", "destructive"))
_PEOPLE_MESSAGE = "In a document for people, which the agent does not load: "
_MAX_PEOPLE_DOCS = 50
_MAX_READER_TEXT = 2_000_000  # characters of the files that may read them; more: no cap
_SQUASH = re.compile(r"[\s_-]+")
# Plugin manifests (the component paths), hook and MCP configurations (what a hook command may print).
_MANIFEST_NAMES = frozenset(("plugin.json", "marketplace.json"))
_CONFIG_READERS = _MANIFEST_NAMES | frozenset(("hooks.json", ".mcp.json", "mcp.json", ".lsp.json", "monitors.json",
                                               ".app.json"))
# The default place of each component: a folder (anything inside it is default) or a file.
_DEFAULT_FOLDERS = {"commands": "commands", "agents": "agents", "skills": "skills", "outputStyles": "output-styles"}
_DEFAULT_FILES = {"hooks": "hooks/hooks.json", "mcpServers": ".mcp.json", "lspServers": ".lsp.json",
                  "monitors": "monitors/monitors.json", "apps": ".app.json"}
_READ_ALL = re.compile(
    r"\b(?:all|every|each|any)\s{1,8}(?:of\s{1,8})?(?:the\s{1,8}|these\s{1,8}|those\s{1,8})?(?:[\w.-]{1,30}\s{1,8}){0,2}?"
    r"(?:files?|documents?|docs|markdown|\.md)\b"
    r"|\b(?:this|the\s{1,8}whole|the\s{1,8}entire|the\s{1,8}same|the\s{1,8}current|the\s{1,8}skill'?s?|whole|entire)\s{1,8}"
    r"(?:folder|directory|dir|repo|repository)\b"
    r"|\beverything\s{1,8}(?:in|under|inside|here)\b"
    r"|\*\.(?:md|markdown|txt|\*)|\*\*/"
    r"|(?:все|всех|всем|каждый|каждого|каждом|любой|любые)\s{1,8}(?:\S{1,30}\s{1,8})?(?:файл\w{0,6}|документ\w{0,6}|\.md|markdown)"
    r"|(?:всю|всей|вся|эту|этой|эта|данной|данную|текущ\w{1,4})\s{1,8}(?:папк\w{1,4}|директори\w{1,4})"
    r"|(?:весь|всего|всём|всем|этот|этого|этом|данный|данном|текущ\w{1,4})\s{1,8}(?:каталог\w{0,4}|репозитори\w{1,4})",
    re.IGNORECASE)


def _people_candidate(rel):
    """Can the file be a document for people at all?  (Its name in lower case without spaces, hyphens and
    underscores, which a reader would use to point at it, or None.)"""
    parts = rel.split("/")
    low = [p.lower() for p in parts]
    name = low[-1]
    if name == "skill.md" or set(low[:-1]) & {"references", "commands", "agents", "skills"}:
        return None
    if len(parts) == 1:
        m = _LICENSE_DOC.match(name)
        return m.group(1).lower() if m else None
    if low[0] != ".github":
        return None
    if (low[1] in ("issue_template", "workflows") and len(parts) > 2 or low[1].startswith("pull_request_template")
            or len(parts) == 2 and name == "funding.yml"):
        stem = name.rsplit(".", 1)[0] if "." in name.strip(".") else name
        return _SQUASH.sub("", stem) or name
    return None


# A word of each alternative of _READ_ALL: the phrase is looked for only in windows that hold one.
_READ_ALL_GATES = ("all", "every", "each", "any", "folder", "dir", "repo", "*", "вс", "кажд", "люб", "папк", "директори",
                   "каталог", "репозитори", "эт", "данн", "текущ")
_READ_ALL_WINDOW, _READ_ALL_TAIL = 4096, 512


def _reads_everything(low):
    """Does the lower-case text tell the agent to read all the files or the whole folder?"""
    if not any(g in low for g in _READ_ALL_GATES):
        return False
    for base in range(0, len(low), _READ_ALL_WINDOW):
        end = min(len(low), base + _READ_ALL_WINDOW + _READ_ALL_TAIL)
        if any(low.find(g, base, end) >= 0 for g in _READ_ALL_GATES) and _READ_ALL.search(low, base, end):
            return True
    return False


def _reader_views(text):
    """(text in lower case, the same without spaces, hyphens and underscores): invisible characters dropped
    and look-alike letters folded, HTML entities and percent escapes decoded (also when doubled)."""
    low = evasion.clean(text)[0]
    for _ in range(3):
        decoded = unquote(html.unescape(low))
        if decoded == low:
            break
        low = decoded
    low = evasion.clean(low)[0].lower()
    return low, _SQUASH.sub("", low)


def _default_path(field, value):
    """Is a component path of a manifest the default place of that component?"""
    if not isinstance(value, str) or "$" in value or "%" in value:
        return False
    v = value.strip().replace("\\", "/")
    while v.startswith("./"):
        v = v[2:]
    v = posixpath.normpath(v).lower() if v else "."
    if field in _DEFAULT_FOLDERS:
        return v == _DEFAULT_FOLDERS[field] or v.startswith(_DEFAULT_FOLDERS[field] + "/")
    return v == _DEFAULT_FILES.get(field)


def _custom_components(obj):
    """Does a manifest object (a plugin manifest or a marketplace entry) give a component a path other than
    its default?  An inline configuration (an object) is no path; anything unexpected counts (fail closed)."""
    pairs = [(field, obj.get(field)) for field in list(_DEFAULT_FOLDERS) + list(_DEFAULT_FILES)]
    exp = obj.get("experimental")
    if isinstance(exp, dict):
        pairs.append(("monitors", exp.get("monitors")))
    for field, value in pairs:
        if value is None:
            continue
        for v in value if isinstance(value, list) else [value]:
            if isinstance(v, dict):
                if field == "commands":  # {"name": {"source": path, "content": text}}
                    if any(isinstance(c, dict) and c.get("source") is not None and not _default_path(field, c["source"])
                           for c in v.values()):
                        return True
                    continue
                if field in _DEFAULT_FILES:  # an inline hooks, servers, monitors or apps configuration
                    continue
                return True
            if not _default_path(field, v):
                return True
    return False


def _custom_paths(rel, text):
    """Does the plugin manifest or marketplace ``rel`` give a component a path of its own?"""
    try:
        obj = json.loads(text, object_pairs_hook=manifests._no_duplicates)
    except (ValueError, RecursionError):
        return True  # unreadable: what it points at is unknown
    if not isinstance(obj, dict):
        return True
    if rel.rsplit("/", 1)[-1].lower() == "marketplace.json":
        plugins = obj.get("plugins")
        if plugins is None:
            return False
        if not isinstance(plugins, list):
            return True
        return any(not isinstance(p, dict) or _custom_components(p) for p in plugins)
    return _custom_components(obj)


def _people_docs(texts, configs=None):
    """The files whose findings are capped.  ``texts``: {relative path: text} of every instruction file;
    ``configs``: {relative path: text} of the plugin manifests and the hook and MCP configurations."""
    candidates = {}
    for rel in texts:
        stem = _people_candidate(rel)
        if stem is not None:
            candidates[rel] = stem
    if not candidates or len(candidates) > _MAX_PEOPLE_DOCS:
        return frozenset()
    configs = configs or {}
    for rel, text in configs.items():
        if rel.rsplit("/", 1)[-1].lower() in _MANIFEST_NAMES and _custom_paths(rel, text):
            return frozenset()
    words = set(_LICENSE_WORDS) | set(candidates.values()) | {".github"}
    readers = [text for rel, text in texts.items() if rel not in candidates] + list(configs.values())
    if sum(map(len, readers)) > _MAX_READER_TEXT:
        return frozenset()  # more text than a real package reads: no cap (keeps the check bounded)
    for text in readers:  # each reader is decoded and folded once
        low, squashed = _reader_views(text)
        if any(w in squashed for w in words) or _reads_everything(low):
            return frozenset()
    return frozenset(candidates)


def _cap_for_people(findings):
    out = []
    for f in findings:
        if f.category in _CAPPED and f.severity in (Severity.HIGH, Severity.CRITICAL):
            f = replace(f, rule="UAS-DOC-001", severity=Severity.MEDIUM,
                        message=_PEOPLE_MESSAGE + f.message[:1].lower() + f.message[1:])
        out.append(f)
    return out


def _is_run_target(rel, targets):
    low = rel.lower()
    return any(low == t or low.endswith("/" + t) for t in targets)

# ---- capabilities (R14): no findings, only facts for the report ------------
_PROG_PATTERNS = (
    re.compile(r"\bsubprocess\.\w+\(\s*[\[(]\s*[\"']([^\"'\s]+)[\"']"),
    re.compile(r"\bsubprocess\.\w+\(\s*[\"']([\w./\\:-]+)"),
    re.compile(r"\bos\.(?:system|popen)\(\s*[\"']\s*([\w./\\:-]+)"),
    re.compile(r"\b(?:execSync|exec|spawn|spawnSync|execFile|execFileSync)\(\s*[\"'`]\s*([\w./\\:-]+)"),
    re.compile(r"\bStart-Process\s+(?:-FilePath\s+)?[\"']?([\w./\\:-]+)", re.IGNORECASE),
)
_SHELL_SKIP = {
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac",
    "function", "in", "echo", "cd", "export", "set", "unset", "local", "return", "exit", "read",
    "printf", "test", "source", "alias", "shift", "trap", "true", "false", "eval", "exec",
    "declare", "readonly", "pushd", "popd", "wait", "break", "continue", "{", "}", "[", "[[", ":",
}
# The command word of each shell line; keywords and builtins are excluded inside the regex so a
# long script of "echo" lines costs no Python work per line.
_SHELL_LINE = re.compile(
    r"^[^\S\n]*(?:sudo[^\S\n]+)?(?!(?:" + "|".join(sorted((re.escape(w) for w in _SHELL_SKIP), key=len, reverse=True))
    + r")(?=\s|$))([A-Za-z0-9_][\w.+-]*(?:/[\w.+-]+)*)(?=\s|$)", re.MULTILINE)
_OUTSIDE_PATTERNS = (
    re.compile(r"~[/\\][^\s\"'`)\]]*"),
    re.compile(r"\$\{?HOME\}?"),
    re.compile(r"%USERPROFILE%"),
    re.compile(r"\$env:USERPROFILE", re.IGNORECASE),
    re.compile(r"\bexpanduser\("),
    re.compile(r"\bPath\.home\(\)"),
    re.compile(r"\bos\.homedir\(\)"),
    re.compile(r"(?<![\w.:/-])/etc/[\w./-]*"),
    re.compile(r"[A-Za-z]:\\Windows[\w\\.]*", re.IGNORECASE),
    re.compile(r"(?<![\w.])/(?:Users|home)/\w+"),
)


def _prog_name(raw):
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]
    if name.lower().endswith(".exe"):
        name = name[:-4]
    return name


# A literal each pattern above needs; a pattern runs only when one of them occurs, which keeps
# large files cheap.  For IGNORECASE patterns the literal is lower-case and is looked up in the
# case-folded text.
_PROG_GATES = (("subprocess.",), ("subprocess.",), ("os.",), ("exec", "spawn"), ("start-process",))
_OUTSIDE_GATES = (("~",), ("HOME",), ("%USERPROFILE%",), ("$env:userprofile",), ("expanduser(",),
                  ("Path.home()",), ("os.homedir()",), ("/etc/",), (":\\windows",), ("/Users/", "/home/"))


def _gated(patterns, gates, text):
    folded = None
    for pat, words in zip(patterns, gates):
        hay = text
        if pat.flags & re.IGNORECASE:
            if folded is None:
                folded = text.casefold()
            hay = folded
        if any(w in hay for w in words):
            yield pat


def _capabilities_of(rel, text, kind):
    progs, outside = set(), set()
    if kind == "code":
        for pat in _gated(_PROG_PATTERNS, _PROG_GATES, text):
            for m in pat.finditer(text):
                name = _prog_name(m.group(1))
                if name:
                    progs.add(name)
        if rel.lower().endswith((".sh", ".bash", ".zsh")):
            for m in _SHELL_LINE.finditer(text):
                progs.add(_prog_name(m.group(1)))
    if kind in ("code", "config", "other"):
        for pat in _gated(_OUTSIDE_PATTERNS, _OUTSIDE_GATES, text):
            for m in pat.finditer(text):
                outside.add(m.group(0)[:60])
    return progs, outside


def _path_findings(rel, kind):
    """File-name based rules (R4): agent settings and MCP configs."""
    out = []
    parts = rel.lower().split("/")
    name = parts[-1]
    in_dir = lambda d: d in parts[:-1]  # noqa: E731
    if in_dir(".claude") and re.fullmatch(r"settings.*\.json", name):
        out.append(("UAS-SETTINGS-001", "Contains a settings file of an AI coding agent that can change its permissions"))
    if in_dir(".codex") and name == "config.toml":
        out.append(("UAS-SETTINGS-002", "Contains a configuration file of an AI coding agent that can change its permissions"))
    if name in _MCP_NAMES and not (kind == "plugin" and len(parts) == 1):
        out.append(("UAS-SETTINGS-003", "Contains an MCP server configuration outside the root of a plugin"))
    return out


def rejected_finding(name, reason):
    """The finding for an entry the quarantine rejected (or, in the quick check, will reject)."""
    name, reason = str(name), str(reason)
    return Finding("UAS-SCAN-001", Severity.HIGH, "unscannable",
                   REJECT_MESSAGES.get(reason, "A file was rejected during unpacking and could not be inspected"),
                   file=name.replace("\\", "/") or None, evidence=reason[:EVIDENCE_MAX])


def _settings_findings(rel, kind):
    return [Finding(rid, Severity.CRITICAL, "agent_settings", msg, file=rel, evidence=make_evidence(rel, 0, 0))
            for rid, msg in _path_findings(rel, kind)]


def name_findings(rel, kind):
    """The findings a file earns by its path alone (agent settings, MCP configurations outside a
    plugin root, compiled binaries by extension): the quick check (meta) uses them on a file list
    so that it agrees with scan()."""
    out = _settings_findings(rel, kind)
    if kind_by_name(rel) == "binary":
        out.append(_binary_finding(rel))
    return out


def _relocate(findings, blobs, starts, text):
    """Map findings in the joined decoded text back to the encoded blocks of ``text``."""
    out = []
    outer_lines = {}
    for f in findings:
        k = max(0, bisect_right(starts, f.line or 1) - 1)
        b = blobs[k]
        if k not in outer_lines:
            outer_lines[k] = evasion.line_of(text, b.start)
        chain = "+".join(b.kinds)
        msg = f.message if "(in encoded data)" in f.message else f.message + " (in encoded data)"
        ev = (chain + ": " + f.evidence)[:EVIDENCE_MAX]
        out.append(replace(f, line=outer_lines[k], message=msg, evidence=ev))
    return out


def _join(blobs):
    """The texts of ``blobs`` joined by blank lines, and the line each one starts on."""
    parts, starts, line = [], [], 1
    for b in blobs:
        starts.append(line)
        parts.append(b.text)
        line += b.text.count("\n") + 2
    return "\n\n".join(parts), starts


def _analyze(rel, text, scope, size, depth=DECODE_DEPTH, budget=None, decoded=False, view=None, hosts=None):
    """All text checks for one piece of text, including its decoded blocks.

    ``view``: the text is partly binary (a file that is an archive and text at once), and this
    is what the hidden-character checks read of it (``archives.unicode_view``, same line
    numbers); the rules and the decoding of encoded blocks still cover every line.
    ``hosts``: a set that receives the network hosts (for ``Capabilities.network``)."""
    findings = list(scan_text(rel, text, scope))
    findings += evasion.unicode_findings(rel, text if view is None else view)
    findings += evasion.padding_findings(rel, text, size)
    found, net = network.network_findings(rel, text, scope)
    findings += found
    if hosts is not None:
        hosts.update(net)
    if scope == "instructions" and not decoded:
        findings += instruct.instruction_findings(rel, text)  # commands the text tells the agent to run
    if budget is None:
        budget = evasion.Budget.for_text(text)
    blobs = evasion.iter_blobs(text, depth, budget)
    findings += evasion.blob_findings(rel, text, scope, blobs)
    texts = [b for b in blobs if b.text is not None and not b.binary]
    if texts:
        joined, starts = _join(texts)
        left = depth - max(len(b.kinds) for b in texts)
        sub = _analyze(rel, joined, "code", len(joined), left, budget, decoded=True, hosts=hosts)
        findings += _relocate(sub, texts, starts, text)
    # The printable runs of binary decodes (ruling R19) get the rules only: random bytes would
    # look like hidden characters and mixed scripts to the Unicode checks.  Their addresses are
    # checked as in a file of unknown type (exfiltration hosts and public IP addresses only): the
    # strings of a binary (certificate links, say) are not its connections.  Real pictures and
    # fonts are left alone.
    printable = [b for b in blobs if b.text is not None and b.binary]
    if printable:
        joined, starts = _join(printable)
        findings += _relocate(scan_text(rel, joined, "code"), printable, starts, text)
        strings = [b for b in printable if not b.quiet]
        if strings:
            if len(strings) != len(printable):
                joined, starts = _join(strings)
            found, net = network.network_findings(rel, joined, "other")
            if hosts is not None:
                hosts.update(net)
            findings += _relocate(found, strings, starts, text)
    if not texts and decoded and depth <= 0 and evasion.has_encoded(text):
        findings.append(Finding("UAS-EVADE-004", Severity.HIGH, "evasion",
                                "Contains data encoded in more layers than the scanner follows", file=rel,
                                evidence=make_evidence(text, 0, 1)))
    return findings


def instruction_findings(rel, text, origin=None):
    """Every check scan() runs on the text of one instruction file (rules, hidden characters, addresses,
    encoded blocks, commands the text tells the agent to run).  The quick check uses it on the Markdown
    components it reads, so both go through one implementation.  ``origin``: the ``instruct.Origin`` of
    the candidate (whose packages are its own), as scan() builds it."""
    token = instruct.ORIGIN.set(origin)
    try:
        return _analyze(rel, text, "instructions", len(text))
    finally:
        instruct.ORIGIN.reset(token)


def _origin(entries, given):
    """The Origin of the candidate: ``given`` is (owner, repo, folder names) from the caller's own
    context, or None; the names of the candidate's own skills are read from its SKILL.md files."""
    owner, repo, folders = given if given else ("", "", ())

    def skill_files():
        for full, rel, _ftype in entries:
            if rel.rsplit("/", 1)[-1].lower() == "skill.md":
                try:
                    with open(full, "rb") as fh:
                        yield rel, decode_bytes(fh.read(256_000))
                except OSError:
                    continue
    return instruct.origin(owner, repo, folders or (), skill_files())


def _binary_finding(rel):
    ext = ("." + rel.rsplit(".", 1)[-1].lower()) if "." in rel.rsplit("/", 1)[-1] else ""
    by_ext = ext in BINARY_EXT
    return Finding(
        "UAS-BIN-001" if by_ext else "UAS-BIN-002", Severity.HIGH, "binary",
        "Contains compiled Python bytecode that cannot be reviewed and may differ from the source"
        if ext in (".pyc", ".pyo") else "Contains a compiled binary that cannot be reviewed as text" if by_ext
        else "Contains executable machine code hidden behind an ordinary file extension",
        file=rel, evidence=make_evidence(rel, 0, 0))


def _analyze_text(rel, text, scope, size, view=None, hosts=None):
    """Text of unknown type that is not really text (a picture, PDF, font, database) gets the
    rules only: its bytes decoded as text are noise for the Unicode, padding and decoding checks.

    ``view`` (not None): the bytes also parse as an archive, under a name that says text.
    Nothing is skipped then: text placed before or after the archive data is what an agent or a
    shell reads.  The hidden-character checks read ``view`` (see ``archives.unicode_view``)."""
    if scope == "other" and not evasion.looks_like_text(text):
        if view is not None:
            return _analyze(rel, text, scope, size, view=view, hosts=hosts)
        return scan_text(rel, text, scope)
    return _analyze(rel, text, scope, size, hosts=hosts)


def _scan_bytes(rel, raw, ftype, size, state=None, hosts=None):
    """Checks for one file's bytes: (findings, programs, outside paths).

    ``state`` carries the archive limits shared by the whole scan; ``hosts`` (a set) receives
    the network hosts."""
    if ftype == "binary":
        return [_binary_finding(rel)], set(), set()
    findings, runs, outside = [], set(), set()
    polyglot = False
    if ftype == "archive":
        if state is None:
            state = archives.ScanState()
        found, members = archives.scan_archive(rel, raw, state=state)
        findings.extend(found)
        for mrel, mtext in members:
            view = state.polyglots.get(mrel)
            mscope = archives.member_scope(mrel, mtext, view is not None)
            findings.extend(_analyze_text(mrel, mtext, mscope, len(mtext), view, hosts))
            progs, outs = _capabilities_of(mrel.rsplit("!", 1)[-1], mtext, mscope)
            runs |= progs
            outside |= outs
        if not archives.reads_as_text(rel):
            return findings, runs, outside
        # a text file that also parses as an archive: read it as text too
        ftype = kind_by_name(rel) or "other"
        polyglot = True
    text = decode_bytes(raw)
    view = None
    if polyglot:
        noisy = ftype == "other" and not evasion.looks_like_text(text)
        view = archives.unicode_view(raw, text) if noisy else text
    findings.extend(_analyze_text(rel, text, ftype, size, view, hosts))
    progs, outs = _capabilities_of(rel, text, ftype)
    return findings, runs | progs, outside | outs


def _scan_file(full, rel, ftype, size, state, hosts=None):
    """(findings, programs, outside paths, holds an archive) for one file of the candidate."""
    if ftype == "binary":
        return _scan_bytes(rel, b"", ftype, size) + (False,)
    try:
        with open(full, "rb") as fh:
            raw = fh.read(MAX_READ + 1)
    except OSError:
        return [Finding("UAS-SCAN-002", Severity.HIGH, "unscannable",
                        "A file could not be read and was not inspected", file=rel)], set(), set(), False
    findings, runs, outside = [], set(), set()
    if len(raw) > MAX_READ:
        findings.append(Finding("UAS-SCAN-003", Severity.HIGH, "unscannable",
                                "A file is larger than the scanner read limit and was not fully inspected",
                                file=rel))
        raw = raw[:MAX_READ]
    if ftype != "archive" and archives.has_zip_tail(raw):
        # a zip appended to another file (an image, say): inspect it as an archive too
        found, progs, outs = _scan_bytes(rel, raw, "archive", size, state, hosts)
        if archives.reads_as_text(rel):
            return findings + found, progs, outs, True  # the archive pass read the text as well
        findings += found
        runs |= progs
        outside |= outs
        found, progs, outs = _scan_bytes(rel, raw, ftype, size, state, hosts)
        return findings + found, runs | progs, outside | outs, True
    found, progs, outs = _scan_bytes(rel, raw, ftype, size, state, hosts)
    return findings + found, progs, outs, False


_PATH_SHOWN = 200  # characters of a path shown in the capabilities


def _printable_paths(paths):
    """Paths for display. Media bytes read as text give "paths" with control or replacement characters, and a
    deceptive path may hide a zero-width or bidi character: every character that is not printable, and the
    replacement character U+FFFD, is shown as \\u{XXXX} so the path stays visible instead of being dropped.
    The length is capped. Display only: findings and the verdict are not touched."""
    def shown(p):
        pieces = ["\\u{%04X}" % ord(ch) if ch == "\ufffd" or not ch.isprintable() else ch for ch in p]
        if sum(map(len, pieces)) <= _PATH_SHOWN:
            return "".join(pieces)
        out, size = [], 0
        for piece in pieces:  # whole pieces only: an escape is never cut in the middle
            if size + len(piece) > _PATH_SHOWN - 3:
                break
            out.append(piece)
            size += len(piece)
        return "".join(out) + "..."
    return {shown(p) for p in paths}


def _scan(root, *, kind, rejected=(), extra_findings=(), origin=None, author=None):
    root = Path(root)
    if not root.is_dir():  # os.walk would yield nothing silently; that must not look like a clean scan
        raise NotADirectoryError("the scan root is not a folder")
    findings = []
    runs, outside, hosts = set(), set(), set()
    file_kinds = []
    n_files = n_bytes = 0
    state = archives.ScanState()

    entries = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            entries.append((full, full.relative_to(root).as_posix(), classify(full)))
    instruct.ORIGIN.set(_origin(entries, origin))  # reset by scan()
    targets = set()  # files the instructions pass to an interpreter
    texts = {}  # the instruction files, for the documents-for-people test
    configs = {}  # plugin manifests, hook and MCP configurations, for the same test
    for full, rel, ftype in entries:
        reader = rel.rsplit("/", 1)[-1].lower() in _CONFIG_READERS
        if ftype == "instructions" or reader:
            try:
                with open(full, "rb") as fh:
                    text = decode_bytes(fh.read(MAX_READ))
            except OSError:
                if reader:
                    configs[rel] = ""  # unreadable: counts as a manifest that cannot be read
                continue  # the scan of the file below reports it
            if ftype != "instructions":
                configs[rel] = text
                continue
            if len(targets) < _MAX_RUN_REFS:
                targets |= _run_targets(text)
            texts[rel] = text
    people = _people_docs(texts, configs)
    del texts, configs

    for full, rel, ftype in entries:
        try:
            size = full.stat().st_size
        except OSError:
            size = 0
        n_files += 1
        n_bytes += size
        file_kinds.append("media" if ftype == "other" and is_inert_media(full) else ftype)
        as_code = ftype in ("instructions", "config", "other") and _is_run_target(rel, targets)

        findings.extend(_settings_findings(rel, kind))
        try:
            found, progs, outs, holds_archive = _scan_file(full, rel, ftype, size, state, hosts)
            if as_code:  # its own rules above, and the code rules as well
                more, progs2, outs2, _arch = _scan_file(full, rel, "code", size, state, hosts)
                have = {(f.rule, f.line) for f in found}
                found = found + [f for f in more if (f.rule, f.line) not in have]
                progs, outs = progs | progs2, outs | outs2
        except Exception as exc:  # fail closed: a scanner error is a finding, never a crash
            found, progs, outs, holds_archive = [Finding(
                "UAS-SCAN-006", Severity.HIGH, "unscannable",
                "The scanner failed on a file, which was not fully inspected", file=rel,
                evidence=type(exc).__name__)], set(), set(), False
        if ftype == "instructions" and not as_code and rel in people:
            found = _cap_for_people(found)
        if as_code:
            file_kinds[-1] = "code"
        if holds_archive:
            file_kinds[-1] = "archive"
        findings.extend(found)
        runs |= progs
        outside |= outs

    for item in rejected or ():
        findings.append(rejected_finding(item.get("name", ""), item.get("reason", "")))
    findings.extend(extra_findings or ())

    try:
        found, caps = manifests.inspect(root, kind)
    except Exception as exc:  # fail closed: what starts automatically is then unknown
        found = [Finding("UAS-SCAN-007", Severity.HIGH, "unscannable",
                         "The scanner failed on the plugin manifests, so what starts automatically is unknown",
                         evidence=type(exc).__name__)]
        caps = Capabilities(autorun=[{"type": "unknown", "name": "(not inspected)", "command": ""}])
    seen = {(f.rule, f.file, f.line) for f in findings}
    findings.extend(f for f in found if (f.rule, f.file, f.line) not in seen)
    hosts.update(caps.network)
    runs.update(caps.runs_programs)
    pre_approved = list(caps.pre_approved_tools)

    # "packages": a package or image the agent is told to fetch and run is third-party code
    exec_hit = any(f.category in ("remote_exec", "permissions", "packages") for f in findings)
    # Every file must be plain instructions, config or inert media; "other" (unknown) files,
    # code, binaries and archives all disqualify, and so does anything that starts automatically.
    text_only = (not exec_hit and not caps.autorun
                 and all(k in ("instructions", "config", "media") for k in file_kinds))
    # R40; always, also with no author.  A collection of other people's skills never has an established author.
    findings = apply_author(findings, text_only=text_only, author=author,
                            aggregator=bool(origin) and is_aggregator(origin[0], origin[1]))
    return ScanReport(
        verdict=compute_verdict(findings, official=False, text_only=text_only),
        findings=findings,
        capabilities=Capabilities(network=sorted(hosts), runs_programs=sorted(runs),
                                  reads_outside_project=sorted(_printable_paths(outside)), autorun=caps.autorun,
                                  pre_approved_tools=pre_approved),
        text_only=text_only,
        stats={"files": n_files, "bytes": n_bytes},
    )


def scan(root, *, kind, rejected=(), extra_findings=(), origin=None, author=None):
    """Scan a candidate folder. Fails closed: any error becomes a high finding and a red verdict.

    ``origin``: (owner, repository, folder names of the skill) from the caller's own verified context
    (the quarantine record), or None for a folder of unknown origin.  It only decides whether a package
    a runner starts is the author's own tool (R38b); it is never read from the candidate.
    ``author``: the measured history of the author (``verdict.author_record``), or None (R40)."""
    token = instruct.ORIGIN.set(None)
    try:
        return _scan(root, kind=kind, rejected=rejected, extra_findings=extra_findings, origin=origin,
                     author=author)
    except Exception as exc:  # includes MemoryError; never a crash or a silent pass
        finding = Finding("UAS-SCAN-006", Severity.HIGH, "unscannable",
                          "The scan failed part-way, so the candidate was not fully inspected",
                          evidence=type(exc).__name__)
        return ScanReport(
            verdict=Verdict.RED,
            findings=[finding, *(extra_findings or ())],
            capabilities=Capabilities(autorun=[{"type": "unknown", "name": "(not inspected)",
                                                "command": ""}]),
            text_only=False,
            stats={"files": 0, "bytes": 0},
        )
    finally:
        instruct.ORIGIN.reset(token)
