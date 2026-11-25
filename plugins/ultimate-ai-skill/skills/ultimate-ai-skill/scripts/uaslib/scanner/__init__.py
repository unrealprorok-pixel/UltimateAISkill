"""Deterministic static scanner: walks a quarantined candidate, never runs it.

Every piece of text (a file, an archive member, a decoded block) goes through
``_analyze``: the rule table (``rules.scan_text``), hidden Unicode and padding
checks, and decoding of encoded blocks, whose text is analyzed again as code.
Findings inside an archive carry the path ``archive!member``; findings inside
decoded data carry the line of the encoded block in the outer file, and their
evidence starts with the decoding chain (``base64+gzip: ...``).
"""
import os
import re
from bisect import bisect_right
from dataclasses import replace
from pathlib import Path

from ..models import Capabilities, Finding, ScanReport, Severity, Verdict
from . import archives, evasion
from .files import BINARY_EXT, classify, decode_bytes, is_inert_media  # noqa: F401 (decode_bytes re-exported)
from .rules import EVIDENCE_MAX, RULES, make_evidence, scan_text

__all__ = ["scan", "scan_text", "classify", "RULES"]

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
}

_MCP_NAMES = {".mcp.json", "mcp.json"}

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


def _analyze(rel, text, scope, size, depth=DECODE_DEPTH, budget=None, decoded=False):
    """All text checks for one piece of text, including its decoded blocks."""
    findings = list(scan_text(rel, text, scope))
    findings += evasion.unicode_findings(rel, text)
    findings += evasion.padding_findings(rel, text, size)
    if budget is None:
        budget = evasion.Budget.for_text(text)
    blobs = evasion.iter_blobs(text, depth, budget)
    findings += evasion.blob_findings(rel, text, scope, blobs)
    texts = [b for b in blobs if b.text is not None]
    if texts:
        parts, starts, line = [], [], 1
        for b in texts:
            starts.append(line)
            parts.append(b.text)
            line += b.text.count("\n") + 2
        joined = "\n\n".join(parts)
        left = depth - max(len(b.kinds) for b in texts)
        sub = _analyze(rel, joined, "code", len(joined), left, budget, decoded=True)
        findings += _relocate(sub, texts, starts, text)
    elif decoded and depth <= 0 and evasion.has_encoded(text):
        findings.append(Finding("UAS-EVADE-004", Severity.HIGH, "evasion",
                                "Contains data encoded in more layers than the scanner follows", file=rel,
                                evidence=make_evidence(text, 0, 1)))
    return findings


def _scan_bytes(rel, raw, ftype, size):
    """Text and archive checks for one file's bytes: (findings, programs, outside paths)."""
    findings, runs, outside = [], set(), set()
    if ftype == "archive":
        found, members = archives.scan_archive(rel, raw)
        findings.extend(found)
        for mrel, mtext in members:
            mscope = archives.member_scope(mrel, mtext)
            findings.extend(_analyze(mrel, mtext, mscope, len(mtext)))
            progs, outs = _capabilities_of(mrel.rsplit("!", 1)[-1], mtext, mscope)
            runs |= progs
            outside |= outs
        return findings, runs, outside
    text = decode_bytes(raw)
    if ftype == "other" and evasion.as_text(raw[:65536]) is None:
        # binary data of an unknown type (a picture, PDF, font, database): its bytes decoded as
        # text are noise for the Unicode, padding and decoding checks, so only the rules run
        findings.extend(scan_text(rel, text, ftype))
    else:
        findings.extend(_analyze(rel, text, ftype, size))
    progs, outs = _capabilities_of(rel, text, ftype)
    return findings, runs | progs, outside | outs


def scan(root, *, kind, rejected=(), extra_findings=()):
    root = Path(root)
    findings = []
    runs, outside = set(), set()
    file_kinds = []
    n_files = n_bytes = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            rel = full.relative_to(root).as_posix()
            try:
                size = full.stat().st_size
            except OSError:
                size = 0
            n_files += 1
            n_bytes += size
            ftype = classify(full)
            file_kinds.append("media" if ftype == "other" and is_inert_media(full) else ftype)

            for rid, msg in _path_findings(rel, kind):
                findings.append(Finding(rid, Severity.CRITICAL, "agent_settings", msg, file=rel,
                                        evidence=make_evidence(rel, 0, 0)))
            if ftype == "binary":
                by_ext = full.suffix.lower() in BINARY_EXT
                pyc = full.suffix.lower() in (".pyc", ".pyo")
                findings.append(Finding(
                    "UAS-BIN-001" if by_ext else "UAS-BIN-002", Severity.HIGH, "binary",
                    "Contains compiled Python bytecode that cannot be reviewed and may differ from the source"
                    if pyc else "Contains a compiled binary that cannot be reviewed as text" if by_ext
                    else "Contains executable machine code hidden behind an ordinary file extension",
                    file=rel, evidence=make_evidence(rel, 0, 0)))
                continue
            try:
                with open(full, "rb") as fh:
                    raw = fh.read(MAX_READ + 1)
            except OSError:
                findings.append(Finding("UAS-SCAN-002", Severity.HIGH, "unscannable",
                                        "A file could not be read and was not inspected", file=rel))
                continue
            if len(raw) > MAX_READ:
                findings.append(Finding("UAS-SCAN-003", Severity.HIGH, "unscannable",
                                        "A file is larger than the scanner read limit and was not fully inspected",
                                        file=rel))
                raw = raw[:MAX_READ]
            if ftype != "archive" and archives.has_zip_tail(raw):
                # a zip appended to another file (an image, say): inspect it as an archive too
                file_kinds[-1] = "archive"
                found, progs, outs = _scan_bytes(rel, raw, "archive", size)
                findings.extend(found)
                runs |= progs
                outside |= outs
            found, progs, outs = _scan_bytes(rel, raw, ftype, size)
            findings.extend(found)
            runs |= progs
            outside |= outs

    for item in rejected or ():
        name = str(item.get("name", ""))
        reason = str(item.get("reason", ""))
        findings.append(Finding(
            "UAS-SCAN-001", Severity.HIGH, "unscannable",
            REJECT_MESSAGES.get(reason, "A file was rejected during unpacking and could not be inspected"),
            file=name.replace("\\", "/") or None, evidence=reason[:EVIDENCE_MAX]))
    findings.extend(extra_findings or ())

    exec_hit = any(f.category == "remote_exec" for f in findings)
    # Task 8 adds "no autorun" to this condition.
    # Every file must be plain instructions, config or inert media; "other" (unknown) files,
    # code, binaries and archives all disqualify.
    text_only = not exec_hit and all(k in ("instructions", "config", "media") for k in file_kinds)
    return ScanReport(
        # Placeholder: verdict.compute_verdict (Task 10) replaces this value.
        verdict=Verdict.YELLOW,
        findings=findings,
        capabilities=Capabilities(runs_programs=sorted(runs), reads_outside_project=sorted(outside)),
        text_only=text_only,
        stats={"files": n_files, "bytes": n_bytes},
    )
