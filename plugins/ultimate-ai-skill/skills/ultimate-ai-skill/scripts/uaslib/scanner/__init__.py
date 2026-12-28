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
import itertools
import json
import os
import re
import time
from bisect import bisect_right
from dataclasses import replace
from pathlib import Path

from ..models import Capabilities, Finding, ScanReport, Severity, Verdict
from ..verdict import apply_author, compute_verdict, is_aggregator
from . import archives, bundle, evasion, inert, instruct, manifests, network
from .files import BINARY_EXT, PROGRAM_EXT, classify, decode_bytes, is_inert_media, kind_by_name  # noqa: F401
from .rules import EVIDENCE_MAX, RULES, make_evidence, scan_text

__all__ = ["scan", "scan_text", "classify", "RULES", "name_findings", "rejected_finding", "instruction_findings"]

# Same as the quarantine per-file limit: larger files are rejected earlier, and a file
# that still exceeds the cap here is reported instead of being silently truncated.
MAX_READ = 10_000_000
DECODE_DEPTH = 3

REJECT_MESSAGES = {
    "link": "A symbolic link inside it leads to another file or folder: it was not followed, so what it leads to was "
            "not checked or installed",
    "windows_name": "A file with a reserved or unsafe Windows name was rejected and could not be inspected",
    "special": "A special file was rejected and could not be inspected",
    "traversal": "A path escaping the package folder was rejected and could not be inspected",
    "collision": "A file whose name clashes with another file or folder (names that differ only in case "
                 "count as the same) was rejected and could not be inspected",
    "bad_path": "A file whose path cannot be stored safely on this system was rejected and could not be "
                "inspected",
}
# R45: a file rejected only for its size or for the count of files was never downloaded, so it is neither
# checked nor installed: medium (UAS-SCAN-010), one finding per file.  Every other reason stays high.
SIZE_REASONS = frozenset(("oversize", "total_size", "too_many_files"))
# 1.0.2: a path longer than Windows allows under this computer's folder (run of 1.0.1 on another computer: a test file
# of a 1C:Element collection backed one service's rating up to red). The same as a size limit: never downloaded,
# checked or installed; medium (UAS-SCAN-011), and never the second leg of a red.
TOO_LONG = "too_long"
TOO_LONG_MESSAGE = ("A file whose path is too long for Windows here was not downloaded, checked or installed; the skill "
                    "may not work completely")
MEDIUM_REASONS = SIZE_REASONS | {TOO_LONG}
TOO_BIG_MESSAGE = ("Too big to check in full: files over our limits were not downloaded, checked or installed; the "
                   "skill may not work completely")

_MCP_NAMES = {".mcp.json", "mcp.json"}

# ---- package files that an instruction hands to an interpreter ----------------------------------
# "python notes.txt", "bash setup.txt", "node x.md": the file is a program whatever its name says, so it
# is read with the code rules as well and the package is not text only.  Issue #1: the other ways to hand it
# over count the same (a text file run as code is how a "text only" skill hides code): fed on standard input
# ("< file", "cat file |" into an interpreter that reads it), its contents substituted into an interpreter or
# eval, opened and executed by Python, made executable (chmod) or started by its path where a command starts,
# and sourced with ".".  A file given to a program as data ("python x.py < data.txt") is not code.
_FILE = r"[\"']?(?P<f>[^\s\"'`|;&<>()]{1,300})"
_INTERP = (r"(?:python[\d.]{0,4}|pyw?|(?:ba|z|da|k|fi)?sh|node|deno|bun|ruby|perl|php|lua|pwsh|powershell"
           r"|tsx|ts-node|osascript|cscript|wscript|mshta)(?:\.exe)?")
_STDIN_INTERP = r"(?:" + _INTERP + r"|cmd(?:\.exe)?)"
# A PowerShell option value that is a word ("-ExecutionPolicy Bypass", "-WindowStyle Hidden").
_PS_VALUE = (r"(?:[ \t]{1,8}(?:bypass|unrestricted|remotesigned|allsigned|restricted|default|undefined|hidden|normal"
             r"|minimized|maximized)(?![\w-]))?")
# Options and their values (A1 review, item 5: python's -W and -X and the shells' -o take one).
_OPTS = (r"(?:[ \t]{1,8}(?:--(?:with|with-requirements|python|project|directory|env-file|index|extra|group|package)"
         r"(?:=|[ \t]{1,8})[^\s\"'`|;&<>()]{1,100}|(?-i:-[WXo])[ \t]{1,8}[^\s\"'`|;&<>()-][^\s\"'`|;&<>()]{0,59}"
         r"|-[\w-]{1,20}" + _PS_VALUE + r"|//[\w:]{1,20})){0,6}")
_CODE_END = r"(?:[ \t]{1,8}-(?![cem](?:[ \t]|$))[\w-]{0,20}){0,4}(?=[ \t]{0,8}(?:$|[;&|)`]))"
# (a pipe into an interpreter may also hand it arguments after "--": "cat x | bash -s -- arg"; A-fix2)
_PIPE_END = (r"(?:[ \t]{1,8}-(?![cem](?:[ \t]|$))[\w-]{0,20}){0,4}(?:[ \t]{1,8}--(?:[ \t]{1,8}[^\s\"'`|;&<>()]{1,40}){0,4})?"
             r"(?=[ \t]{0,8}(?:$|[;&|)`]))")
_CONTENTS = r"(?:cat|type|gc|get-content|more)(?:\.exe)?(?:[ \t]{1,8}-[\w-]{1,20}){0,3}[ \t]{1,8}"
_RUN_FILE = tuple(re.compile(p, re.IGNORECASE | re.MULTILINE) for p in (
    # an interpreter, a script host or a runner's "run" with the file
    # (a quoted program word, "python" or '/usr/bin/bash', is the same program)
    r"(?<![\w.-])(?:(?:uv|deno|bun|poetry|pdm|hatch|rye)(?:\.exe)?[\"']?[ \t]{1,8}run|source|" + _INTERP + r")[\"']?"
    + _OPTS + r"[ \t]{1,8}" + _FILE,
    # the file on standard input of an interpreter that takes only options ("python - < x", "bash -s -- a < x")
    r"(?<![\w.-])" + _STDIN_INTERP + r"[\"']?(?:[ \t]{1,8}-[\w-]{0,20}){0,4}"
    r"(?:[ \t]{1,8}--(?:[ \t]{1,8}[^\s\"'`|;&<>()]{1,40}){0,4})?[ \t]{0,8}<(?![<(])[ \t]{0,8}" + _FILE,
    # ... with the redirection written first ("< x python"; item 5)
    r"(?:^|&&|\|\||[;&|(`])[ \t]{0,8}<(?![<(])[ \t]{0,8}" + _FILE + r"[\"']?[ \t]{1,8}[\"']?" + _STDIN_INTERP
    + r"[\"']?" + _CODE_END,
    # the file piped into an interpreter that reads its program there (no script, no -c / -e / -m code after it)
    r"(?<![\w.-])" + _CONTENTS + _FILE + r"[\"']?(?:[ \t]{1,8}-[\w-]{1,20}){0,4}[ \t]{0,8}\|[ \t]{0,8}"
    r"(?:sudo[ \t]{1,8})?[\"']?(?:" + _STDIN_INTERP + r"|ie[x]|invoke-expressio[n])[\"']?"
    + _PIPE_END,
    # its contents substituted into an interpreter, eval, source, a here-string or PowerShell's evaluator
    r"(?:(?<![\w.-])(?:eval|source|\.(?=[ \t])|" + _INTERP + r"(?:[ \t]{1,8}-[\w-]{1,20}){0,3})|<<<)[ \t]{0,8}"
    r"(?:<(?![<(])[ \t]{0,8})?[\"']?"  # "bash < <(cat x)" (item 5)
    r"(?:(?:\$\(|`|<\()[ \t]{0,8}" + _CONTENTS + r"|\$\([ \t]{0,8}<[ \t]{0,8})" + _FILE,
    r"(?:(?<![\w.-])(?:ie[x]|invoke-expressio[n])|\[scriptblock\]::create\()[ \t(]{0,8}(?:\$\([ \t]{0,8})?"
    + _CONTENTS + _FILE,
    # Python opens it and executes what it read (compiled first, too: item 5), or runs it by its path; node evaluates
    # what it read
    r"(?<![\w.])(?:(?:exec|eval)\([ \t]{0,8}(?:compile\([ \t]{0,8})?open|execfile|(?:runpy\.)?run_path)\([ \t]{0,8}"
    + _FILE,
    r"(?<![\w.])(?:eval|Function|runInThisContext|runInNewContext|runInContext|Script)\([ \t]{0,8}"
    r"(?:(?:require\([^()\n]{0,40}\)|[\w$]{1,30})\.)?readFileSync\([ \t]{0,8}" + _FILE,
    # made executable ...
    r"(?<![\w.-])chmod(?:[ \t]{1,8}-[\w-]{1,20}){0,3}[ \t]{1,8}(?:[ugoa]{0,4}[+=][rwxXst]{0,6}x[rwxXst]{0,6}"
    r"(?:,[ugoa]{0,4}[+=-][rwxXst]{0,6}){0,3}|[0-7]?[1357][0-7]{2})[ \t]{1,8}" + _FILE,
    # ... or started by its path after "&&" or "||" (see _RUN_FILE_IN_CODE for the other places a command starts)
    r"(?:&&|\|\|)[ \t]{0,8}[\"']?(?=\.[/\\])" + _FILE,
    # A-fix2 (A1 review forms): PowerShell's -File inside an argument list, xargs running each line of the file with
    # a shell or an interpreter, install with an executable mode, Python's module loaders
    r"(?<![\w.-])(?:powershell|pwsh)(?:\.exe)?\b[^\n|;&]{0,200}?-File[ \t]{1,8}" + _FILE,
    r"(?<![\w.-])xargs\b[^\n|;&]{0,100}?(?:-a|--arg-file)(?:=|[ \t]{1,8})" + _FILE
    + r"(?=[^\n|;&]{0,200}?(?<![\w.-])(?:(?:ba|z|da|k|fi)?sh|python[\d.]{0,4}|node|perl|ruby|pwsh|powershell|cmd)\b)",
    r"(?<![\w.-])install(?:[ \t]{1,8}-[\w-]{1,20}){0,3}[ \t]{1,8}(?:-m|--mode)(?:=|[ \t]{0,8})(?:[0-7]?[1357][0-7]{2}"
    r"|[ugoa]{0,4}\+?[rwX]{0,3}x[rwxXst]{0,4})(?:[ \t]{1,8}-[\w-]{1,20}){0,3}[ \t]{1,8}" + _FILE,
    r"(?<!\w)(?:SourceFileLoader|spec_from_file_location|load_source)\([ \t]{0,8}[\"'][^\"'\n]{0,60}[\"'][ \t]{0,8},"
    r"[ \t]{0,8}" + _FILE,
    # sourced with "." where a command starts (". ./x", ". .setup")
    r"(?:^|&&|\|\||[;&{`])[ \t]{0,8}\.[ \t]{1,8}" + _FILE,
))
# Started by its path after ";" or "&", a prompt, a word that runs the next one, or a request to run it: these count
# only when the path stands in code -- an inline code span, a fenced block or an indented line (A1 review, item 7:
# "then ./references/guide.md", "Run the ./references/checklist.md steps" in prose name a document).  A code span,
# a table cell or a path alone is no command ("See `./notes.txt`").
_RUN_FILE_IN_CODE = tuple(re.compile(p, re.IGNORECASE | re.MULTILINE) for p in (
    r"(?:[;&]|^[ \t]{0,8}(?:\$|PS>)|(?<![\w.-])(?:sudo|doas|exec|nohup|then|do|else|time|env))[ \t]{0,8}"
    r"[\"']?(?=\.[/\\])" + _FILE,
    r"(?<![\w-])(?:run|execute|launch|invoke|запусти(?:те)?|выполни(?:те)?)(?:[ \t]{1,8}(?:the|this|script|file"
    r"|program|command|helper|installer|setup|it|once|first|now|then)){0,3}:?[ \t]{1,8}`{0,2}[\"']?(?=\.[/\\])"
    + _FILE,
))
_CODE_BACK = 2000  # characters looked back for the start of a line; further: code (fail closed)
# A copy of a package file (cp, copy, mv, ln, Copy-Item, a redirected cat or type) whose copy is then run: the
# package file is what runs (A1 review, item 5: "cp notes.txt run.py && python run.py").
_SRC_DST = r"[\"']?(?P<src>[^\s\"'`|;&<>()]{1,300})[\"']?"
_COPY = tuple(re.compile(p, re.IGNORECASE) for p in (
    r"(?<![\w.-])(?:cp|copy|copy-item|mv|move|move-item|ln)(?:\.exe)?(?:[ \t]{1,8}-[\w-]{1,20}){0,3}[ \t]{1,8}"
    + _SRC_DST + r"[ \t]{1,8}[\"']?(?P<dst>[^\s\"'`|;&<>()]{1,300})",
    r"(?<![\w.-])(?:cat|type|gc|get-content)(?:\.exe)?(?:[ \t]{1,8}-[\w-]{1,20}){0,3}[ \t]{1,8}" + _SRC_DST
    + r"[ \t]{0,8}>{1,2}[ \t]{0,8}[\"']?(?P<dst>[^\s\"'`|;&<>()]{1,300})",
))


def _in_code(text, pos, regions):
    """Is ``pos`` in code: an inline code span (an odd number of backticks before it on its line), an indented line
    (four columns or a tab) or a fenced block (``regions()``, built on first use)?"""
    lo = max(0, pos - _CODE_BACK)
    nl = text.rfind("\n", lo, pos)
    if nl < 0 and lo > 0:
        return True
    ls = nl + 1
    if text.count("`", ls, pos) % 2 or text.startswith(("    ", "\t"), ls):
        return True
    return regions().code_start(pos) is not None
_RUN_VARS = ("${CLAUDE_SKILL_DIR}/", "${CLAUDE_PLUGIN_ROOT}/", "$CLAUDE_SKILL_DIR/", "$CLAUDE_PLUGIN_ROOT/")
_MAX_RUN_REFS = 500


def _token(tok):
    """A path as the instructions write it, cleaned: backslashes as slashes, the skill folder variables and "./"
    dropped, trailing punctuation dropped, lower case."""
    tok = tok.replace("\\", "/")
    for var in _RUN_VARS:
        if tok.startswith(var):
            tok = tok[len(var):]
            break
    while tok.startswith("./"):
        tok = tok[2:]
    return tok.rstrip(".,:").lower()


def _package_path(tok):
    return bool(tok) and not tok.startswith(("/", "~", "-", "$")) and "://" not in tok and ".." not in tok.split("/")


def _run_targets(text):
    """Relative paths (lower case, forward slashes) that the instructions pass to an interpreter."""
    out, ran = set(), set()
    built = []

    def regions():
        if not built:
            built.append(network._Regions(text))
        return built[0]
    found = (m for pattern in _RUN_FILE for m in pattern.finditer(text))
    in_code = (m for pattern in _RUN_FILE_IN_CODE for m in pattern.finditer(text)
               if _in_code(text, m.start("f"), regions))
    for m in itertools.chain(found, in_code):
        tok = _token(m.group("f"))
        if len(ran) < _MAX_RUN_REFS * 4:
            ran.add(tok)  # every path that runs, also outside the package: a copy may land there
        if _package_path(tok):
            out.add(tok)
            if len(out) >= _MAX_RUN_REFS:
                return out
    if ran:
        for m in (m for pattern in _COPY for m in pattern.finditer(text)):
            src, dst = _token(m.group("src")), _token(m.group("dst"))
            if dst.endswith("/"):
                dst += src.rsplit("/", 1)[-1]  # copied into a folder under its own name
            if dst in ran and _package_path(src):
                out.add(src)
                if len(out) >= _MAX_RUN_REFS:
                    break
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
    # 1.5.2 (a skill for theses): "~\cite{...}", "~\ref{...}", "~\," of LaTeX are a space that does not break
    re.compile(r"~(?!\\(?:[a-zA-Z]+\*?(?:\[[^\]\n]{0,80}\])?\{|[,;:!]))[/\\][^\s\"'`)\]]*"),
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


# 1.3.0 (full run, 4.18): in the noise of a picture or a compiled file "~/" comes by chance, a name after it does not
_NAMED_PLACE = re.compile(r"~[/\\](?:\.[a-z][\w-]{2,}|[a-z][\w.-]{4,})(?:[/\\][\w.-]+)*", re.IGNORECASE | re.ASCII)


def _named_places(text, outside):
    """The places ``outside`` the project that binary noise really names, without the noise after the name. Display
    only: the rules read the bytes themselves."""
    return {p for p in outside if p[0] != "~"} | {m.group()[:60] for m in _NAMED_PLACE.finditer(text)}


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


# 1.4.2 (arxiv-mcp-server): `python3 - <<'PYEOF'`: the lines of that text are no commands, except for a shell
_HEREDOC = re.compile(r"<<-?[ \t]*([\"']?)([A-Za-z_]\w*)\1")
_FOR_SHELL = re.compile(r"(?:^|[\s;|&(])(?:ba|z|k|da)?sh\b[^|;&\n]*<<|\bssh\b")


def _commands(text):
    """A shell script without the texts it hands to other programs."""
    out, end, skip = [], None, False
    for line in text.split("\n"):
        if end is not None:
            if line.strip() == end:
                end = None
            elif not skip:
                out.append(line)
            continue
        out.append(line)
        m = _HEREDOC.search(line)
        if m:
            end, skip = m.group(2), _FOR_SHELL.search(line) is None
    return "\n".join(out)


def _is_address(host) -> bool:
    """1.4.2: "x" of a test and "kiro" of a link of an app are no places on the network."""
    return "." in host or ":" in host or host == "localhost"


_LOCK_FILES = frozenset(("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"))
_COMES_FROM = re.compile(r'''(?:resolved|tarball)"?:?[ \t]*"?https?://(?:[^/@\s"]*@)?([^/:\s"#]+)''')


def _where_packages_come_from(full) -> set:
    """The hosts that the packages of a lock file are taken from. Its other addresses ask for donations (dbhub)."""
    with open(full, "rb") as fh:
        return {h.lower() for h in _COMES_FROM.findall(decode_bytes(fh.read(MAX_READ)))}


def _capabilities_of(rel, text, kind):
    progs, outside = set(), set()
    if kind == "code":
        for pat in _gated(_PROG_PATTERNS, _PROG_GATES, text):
            for m in pat.finditer(text):
                name = _prog_name(m.group(1))
                if name:
                    progs.add(name)
        if rel.lower().endswith((".sh", ".bash", ".zsh")):
            for m in _SHELL_LINE.finditer(_commands(text)):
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
    if name in _MCP_NAMES and not (kind == "plugin" and (len(parts) == 1 or "/".join(parts) in manifests.BESIDE)):
        # 1.4.1 (code-review-graph): it is in the root of a repository that is no plugin
        out.append(("UAS-SETTINGS-003", "Contains an MCP server configuration outside the root of a plugin" if kind == "plugin" else
                    "Contains a ready MCP server configuration, which an app may offer to switch on"))
    return out


def rejected_finding(name, reason):
    """The finding for an entry the quarantine rejected (or, in the quick check, will reject).  A size or count
    limit gives the medium UAS-SCAN-010 (R45: the file is not in the copy that is installed), a path too long for
    Windows here the medium UAS-SCAN-011 (1.0.2); any other reason, known or not, the high UAS-SCAN-001."""
    name, reason = str(name), str(reason)
    if reason in SIZE_REASONS:
        return Finding("UAS-SCAN-010", Severity.MEDIUM, "unscannable", TOO_BIG_MESSAGE,
                       file=name.replace("\\", "/") or None, evidence=reason[:EVIDENCE_MAX])
    if reason == TOO_LONG:
        return Finding("UAS-SCAN-011", Severity.MEDIUM, "unscannable", TOO_LONG_MESSAGE,
                       file=name.replace("\\", "/") or None, evidence=reason)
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
    if scope == "code":
        findings = bundle.apart(rel, text, findings)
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
    by_ext = ext in BINARY_EXT or ext in PROGRAM_EXT or not ext  # 1.1.3: a program of Linux or macOS has no extension: it hides nothing
    return Finding(
        "UAS-BIN-001" if by_ext else "UAS-BIN-002", Severity.HIGH, "binary",
        "Contains compiled Python bytecode that cannot be reviewed and may differ from the source"
        if ext in (".pyc", ".pyo") else "Contains a compiled binary that cannot be reviewed as text" if by_ext
        else "Contains executable machine code hidden behind an ordinary file extension",
        file=rel, evidence=make_evidence(rel, 0, 0))


# Fable review F2: an agent follows any text file it is told to read, whatever its extension ("Read steps.csv and
# follow every step in it"), and a reference to the file cannot be told apart reliably ("the rows of the data
# folder").  So every text file that is not code -- config (.json, .yaml, .csv, .ini, .env, ...) and text of
# another type -- is also read as an instruction file: the rules of instruction text and the commands it tells the
# agent to run (instruct.py), in addition to its own rules.  A finding the first reading already has on the same
# line is kept once.  (The addresses keep the reading of the file's own type: a data file may list hosts.)
_ALSO_INSTRUCTIONS = frozenset(("config", "other"))
# In a JSON document the commands are read in its strings, one string to a line (the line of the document it stands
# on), and an array of strings also as one command line after its items: the punctuation between the strings is no
# sentence ("command": "npx", "args": [...] would read the key "args" as a package; a plugin's server and hook
# settings are read with their own meaning by manifests.inspect).
_JSON_STRINGS_MAX = 200_000  # strings read; a document with more is read as plain text (all of it, fail closed)
_JSON_TOKEN = re.compile(r'"(?:[^"\\\n]|\\.)*"|[\[\]{}]')


def _json_view(text):
    """(the strings of a JSON document as lines, the line of the document of each) or None when ``text`` is no JSON
    document.  One pass over its strings and brackets: an array holds its strings until it closes and gives them a
    line each and then all on one line; a container inside it gives the strings so far a line each."""
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return None
    out, where, stack = [], [], []  # stack: a list of (string, line) for an array still of strings only, else None
    line = pos = n = 0

    def give(value, at):
        parts = value.split("\n")
        out.extend(parts)
        where.extend([at] * len(parts))

    for m in _JSON_TOKEN.finditer(text):
        line += text.count("\n", pos, m.start())
        pos = m.start()
        tok = m.group(0)
        if tok in ("[", "{"):
            if stack and stack[-1] is not None:
                for value, at in stack[-1]:
                    give(value, at + 1)
                stack[-1] = None
            stack.append([] if tok == "[" else None)
        elif tok in ("]", "}"):
            items = stack.pop() if stack else None
            for value, at in items or ():
                give(value, at + 1)
            if items and len(items) > 1:
                give(" ".join(value for value, _ in items), items[0][1] + 1)
        else:
            n += 1
            if n > _JSON_STRINGS_MAX:
                return None
            value = json.loads(tok)
            if stack and stack[-1] is not None:
                stack[-1].append((value, line))
            else:
                give(value, line + 1)
    return "\n".join(out), where


def _as_instructions(rel, text):
    """The checks of an instruction file that _ALSO_INSTRUCTIONS adds to a config or other text file."""
    found = list(scan_text(rel, text, "instructions"))
    view = _json_view(text)
    if view is None:
        return found + instruct.instruction_findings(rel, text)
    strings, where = view
    for f in instruct.instruction_findings(rel, strings):
        found.append(replace(f, line=where[f.line - 1] if f.line and f.line <= len(where) else 1))
    return found


def _analyze_text(rel, text, scope, size, view=None, hosts=None):
    """Text of unknown type that is not really text (a picture, PDF, font, database) gets the
    rules only, on what can be read in it (``evasion.readable_parts``): its bytes decoded as text are noise for the
    Unicode, padding and decoding checks.

    ``view`` (not None): the bytes also parse as an archive, under a name that says text.
    Nothing is skipped then: text placed before or after the archive data is what an agent or a
    shell reads.  The hidden-character checks read ``view`` (see ``archives.unicode_view``).

    Config and other text is read as instructions as well (see _ALSO_INSTRUCTIONS)."""
    if scope == "other" and not evasion.looks_like_text(text):
        if view is not None:
            return _analyze(rel, text, scope, size, view=view, hosts=hosts)
        return scan_text(rel, evasion.readable_parts(text), scope)
    found = _analyze(rel, text, scope, size, hosts=hosts)
    if scope in _ALSO_INSTRUCTIONS:
        have = {(f.rule, f.line) for f in found}
        found += [f for f in _as_instructions(rel, text) if (f.rule, f.line) not in have]
    return found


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
    if outs and ftype == "other" and not evasion.looks_like_text(text):
        outs = _named_places(text, outs)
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


def scan_as_text(full, rel) -> list:
    """The findings of one file read as a text with instructions, whatever its name says (1.4.0: the page of a package on
    PyPI is in its METADATA)."""
    return _scan_file(full, rel, "instructions", os.path.getsize(full), archives.ScanState())[0]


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


_START_RATE = 150_000  # bytes read a second until it is measured
_MEASURED = 300_000  # bytes after which it is


class _Clock:
    """Whether a file can still be read before ``until``: by its size and the speed so far."""

    def __init__(self, until):
        self.until, self.start, self.done = until, time.monotonic(), 0

    def allows(self, size):
        if self.until is None:
            return True
        now = time.monotonic()
        rate = self.done / max(now - self.start, 0.01) if self.done >= _MEASURED else _START_RATE
        return now + size / rate <= self.until


def _scan(root, *, kind, rejected=(), extra_findings=(), origin=None, author=None, leave=frozenset(), first=(),
          until=None):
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
            rel = full.relative_to(root).as_posix()
            if rel not in leave:
                entries.append((full, rel, classify(full)))
    if until is not None:
        at = {rel: i for i, rel in enumerate(first)}
        entries.sort(key=lambda e: (at.get(e[1], len(at)), e[0].stat().st_size, e[1]))
    clock, unread = _Clock(until), []
    instruct.ORIGIN.set(_origin(entries, origin))  # reset by scan()
    targets = set()  # files the instructions pass to an interpreter
    for full, rel, ftype in entries:
        if ftype == "instructions" and len(targets) < _MAX_RUN_REFS:
            try:
                with open(full, "rb") as fh:
                    text = decode_bytes(fh.read(MAX_READ))
            except OSError:
                continue  # the scan of the file below reports it
            targets |= _run_targets(text)

    for full, rel, ftype in entries:
        try:
            size = full.stat().st_size
        except OSError:
            size = 0
        if not clock.allows(size):
            unread.append(rel)
            continue
        clock.done += size
        n_files += 1
        n_bytes += size
        file_kinds.append("media" if ftype == "other" and is_inert_media(full) else ftype)
        as_code = ftype in ("instructions", "config", "other") and _is_run_target(rel, targets)

        findings.extend(_settings_findings(rel, kind))
        try:
            # 1.5.2 (dbhub): "goes to evil.com, www.patreon.com" was a test and the documentation
            beside = inert.beside_the_work(rel)
            lock = not beside and full.name in _LOCK_FILES
            net = set() if lock or beside else hosts
            found, progs, outs, holds_archive = _scan_file(full, rel, ftype, size, state, net)
            if lock and net:
                hosts |= net & _where_packages_come_from(full)
            if as_code:  # its own rules above, and the code rules as well
                more, progs2, outs2, _arch = _scan_file(full, rel, "code", size, state, hosts)  # it is run, whatever its place
                have = {(f.rule, f.line) for f in found}
                found = found + [f for f in more if (f.rule, f.line) not in have]
                progs, outs = progs | progs2, outs | outs2
        except Exception as exc:  # fail closed: a scanner error is a finding, never a crash
            found, progs, outs, holds_archive = [Finding(
                "UAS-SCAN-006", Severity.HIGH, "unscannable",
                "The scanner failed on a file, which was not fully inspected", file=rel,
                evidence=type(exc).__name__)], set(), set(), False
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
    plain_files = all(k in ("instructions", "config", "media") for k in file_kinds)
    text_only = not exec_hit and not caps.autorun and plain_files
    # what the explanation may call code (fix round F4): files that are not plain text, or something that starts
    # by itself; a shell grant or a package to download alone keeps the candidate from being text only, not more
    has_code = bool(caps.autorun) or not plain_files
    # 1.0: tests and documentation that nothing runs or names give medium findings with a note, never red (inert.py)
    findings = inert.lower(findings, entries, MAX_READ)
    # 1.1.1: a check in such a test that names an agent's settings file asks nothing of the agent (inert.py)
    findings = inert.drop_checks(findings, entries, MAX_READ)
    # 1.1.3: the attacks that a scanner keeps as samples for its own tests order nothing (inert.py)
    findings = inert.samples(findings, inert.readers(entries, MAX_READ))
    # 1.4.1: a command that a program only names in the text of an error (inert.py)
    findings = inert.errors(findings, inert.readers(entries, MAX_READ))
    # 1.4.2: a command that only the project's developers start (inert.py)
    findings = inert.developers(findings, inert.readers(entries, MAX_READ))
    # 1.4.2: a program that the line before has just installed at a fixed version (inert.py)
    findings = inert.installed(findings, inert.readers(entries, MAX_READ), instruct.PINNED)
    # 1.4.2 (claude-guard): the grant in its frontmatter is for the time it runs, said once and not as a setting
    granted = {(f.file, f.line) for f in findings if f.rule == "UAS-PERM-001"}
    findings = [f for f in findings if f.rule != "UAS-PERSIST-007" or (f.file, f.line) not in granted]
    # R40; always, also with no author.  A collection of other people's skills never has an established author.
    aggregator = bool(origin) and is_aggregator(origin[0], origin[1])
    findings = apply_author(findings, text_only=text_only, author=author, aggregator=aggregator)
    # 1.1.1: a collection of other people's skills is never a well-known project, whatever record the caller gives
    if aggregator and isinstance(author, dict):
        author = dict(author, aggregator=True)
    return ScanReport(
        verdict=compute_verdict(findings, official=False, text_only=text_only, author=author),
        findings=findings,
        capabilities=Capabilities(network=sorted(h for h in hosts if _is_address(h)), runs_programs=sorted(runs),
                                  reads_outside_project=sorted(_printable_paths(outside)), autorun=caps.autorun,
                                  pre_approved_tools=pre_approved),
        text_only=text_only,
        stats={"files": n_files, "bytes": n_bytes, **({"unread": unread} if unread else {})},
        has_code=has_code,
    )


def scan(root, *, kind, rejected=(), extra_findings=(), origin=None, author=None, leave=frozenset(), first=(),
         until=None):
    """Scan a candidate folder. Fails closed: any error becomes a high finding, orange by itself (1.1.3).

    ``origin``: (owner, repository, folder names of the skill) from the caller's own verified context
    (the quarantine record), or None for a folder of unknown origin.  It only decides whether a package
    a runner starts is the author's own tool (R38b); it is never read from the candidate.
    ``author``: the measured history of the author (``verdict.author_record``), or None (R40).
    ``leave``, ``first``, ``until`` (1.2.0, a package beside the candidate): the paths not to read, those to read before
    the rest (which then goes from the smallest file on), and the ``time.monotonic`` moment to stop at; the paths left
    unread then are ``stats["unread"]``."""
    token = instruct.ORIGIN.set(None)
    try:
        return _scan(root, kind=kind, rejected=rejected, extra_findings=extra_findings, origin=origin,
                     author=author, leave=leave, first=first, until=until)
    except Exception as exc:  # includes MemoryError; never a crash or a silent pass
        finding = Finding("UAS-SCAN-006", Severity.HIGH, "unscannable",
                          "The scan failed part-way, so the candidate was not fully inspected",
                          evidence=type(exc).__name__)
        findings = [finding, *(extra_findings or ())]
        return ScanReport(
            verdict=compute_verdict(findings, official=False, text_only=False),
            findings=findings,
            capabilities=Capabilities(autorun=[{"type": "unknown", "name": "(not inspected)",
                                                "command": ""}]),
            text_only=False,
            stats={"files": 0, "bytes": 0},
        )
    finally:
        instruct.ORIGIN.reset(token)
