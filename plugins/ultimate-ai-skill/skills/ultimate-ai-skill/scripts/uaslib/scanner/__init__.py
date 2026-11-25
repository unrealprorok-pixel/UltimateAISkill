"""Deterministic static scanner: walks a quarantined candidate, never runs it."""
import codecs
import os
import re
from pathlib import Path

from ..models import Capabilities, Finding, ScanReport, Severity, Verdict
from .files import BINARY_EXT, classify, is_inert_media
from .rules import EVIDENCE_MAX, RULES, make_evidence, scan_text

__all__ = ["scan", "scan_text", "classify", "RULES"]

# Same as the quarantine per-file limit: larger files are rejected earlier, and a file
# that still exceeds the cap here is reported instead of being silently truncated.
MAX_READ = 10_000_000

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
_SHELL_LINE = re.compile(r"^\s*(?:sudo\s+)?([A-Za-z0-9_][\w.+-]*(?:/[\w.+-]+)*)(?=\s|$)")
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


_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be"),
)


def decode_bytes(raw):
    """Decode by BOM first; BOM-less UTF-16 (many NULs beside ASCII) is detected; else UTF-8."""
    for bom, enc in _BOMS:
        if raw.startswith(bom):
            body = raw[len(bom):]
            if enc == "utf-8-sig":
                return body.decode("utf-8", errors="replace")
            return body.decode(enc, errors="replace")
    head = raw[:4096]
    if len(head) >= 4 and head.count(0) > len(head) * 0.3:
        even, odd = head[0::2].count(0), head[1::2].count(0)
        if max(even, odd) > len(head) * 0.3 and min(even, odd) < len(head) * 0.05:
            return raw.decode("utf-16-le" if odd > even else "utf-16-be", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _prog_name(raw):
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]
    if name.lower().endswith(".exe"):
        name = name[:-4]
    return name


def _capabilities_of(rel, text, kind):
    progs, outside = set(), set()
    if kind == "code":
        for pat in _PROG_PATTERNS:
            for m in pat.finditer(text):
                name = _prog_name(m.group(1))
                if name:
                    progs.add(name)
        if rel.lower().endswith((".sh", ".bash", ".zsh")):
            for line in text.splitlines():
                if line.lstrip().startswith("#"):
                    continue
                m = _SHELL_LINE.match(line)
                if m and m.group(1) not in _SHELL_SKIP and "=" not in m.group(1):
                    progs.add(_prog_name(m.group(1)))
    if kind in ("code", "config", "other"):
        for pat in _OUTSIDE_PATTERNS:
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
                findings.append(Finding(
                    "UAS-BIN-001" if by_ext else "UAS-BIN-002", Severity.HIGH, "binary",
                    "Contains a compiled binary that cannot be reviewed as text" if by_ext
                    else "Contains executable machine code hidden behind an ordinary file extension",
                    file=rel, evidence=make_evidence(rel, 0, 0)))
                continue
            if ftype == "archive":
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
            text = decode_bytes(raw)
            findings.extend(scan_text(rel, text, ftype))
            progs, outs = _capabilities_of(rel, text, ftype)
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

