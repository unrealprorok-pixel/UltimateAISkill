"""Plugin manifests and the autorun inventory: what starts on its own when a plugin is enabled or a
skill is loaded.  Manifests are read as text and parsed with json.loads or line by line; nothing
of the candidate is run or imported.

Formats (the Claude Code plugin reference, the official Claude and Codex marketplaces):

* plugin roots: the scanned folder (unless it is a skill), each folder holding a Claude or Codex
  plugin manifest, and the local sources of a marketplace;
* in a plugin root: hooks/hooks.json (and hooks.json, as in the Codex marketplace), .mcp.json and
  mcp.json, .lsp.json, monitors/monitors.json, .app.json, the files of bin/; the manifest fields
  hooks, mcpServers, lspServers, monitors (also under experimental), apps, commands and agents
  (a path, an inline configuration or an array of both); the same fields inline in a marketplace
  entry;
* Markdown components (SKILL.md anywhere, the .md files of commands/ and agents/ folders and those
  a manifest names): a hooks key in the front matter (any value: the front matter parser keeps no
  nested mappings) and injected shell commands (an exclamation mark and a backtick span at the
  start of a line or after whitespace, or a fence whose info string starts with the mark);
* agents/openai.yaml (Codex): MCP servers among dependencies.tools;
* Antigravity's own plugins (a plugin.json at the root, or in its own manifest folders) and Gemini CLI
  extensions (gemini-extension.json), which Antigravity loads too: mcp_config.json, hooks.json with the events
  grouped by name, background programs (sidecars/<name>/sidecar.json, and the folders sidecars.json names) with
  the tools they may use without asking, and the commands in an exclamation mark and braces of commands/*.toml.
  Antigravity also takes plugins in Claude Code's format, so these files are read in every plugin root.

Each component is an autorun entry (Capabilities.autorun) and a medium finding.  The commands a
shell runs (hooks, monitors, injected commands, header helpers) and server command lines also go
through the code rules and the code network checks.  Packages fetched at start (package_spec):
high without a fixed version, medium with one.  A remote server over plain http or ws to an
external host is critical; loopback and private addresses are medium (ruling R5).  A manifest that
cannot be read, is too large or has the wrong shape is a high finding and an autorun entry: what
it starts is unknown (fail closed).

SELF-SCAN SAFETY: no command line, home path or web address is spelled out in this file.
"""
import json
import os
import posixpath
import re
import shlex
from bisect import bisect_right
from dataclasses import replace
from pathlib import Path

from ..models import Capabilities, Finding, Severity
from . import network, permissions
from .evasion import EVIDENCE_MAX, MAX_PER_RULE, make_evidence, reveal
from .files import decode_bytes
from .rules import runtime_words, scan_text

__all__ = ["detect_kind", "inspect", "package_spec"]

MAX_MANIFEST = 1_000_000  # a JSON or YAML manifest; real ones are a few kilobytes
MAX_TEXT = 10_000_000  # a Markdown component: the scanner's per-file read limit (scanner.MAX_READ)
_MAX_AUTORUN = 200  # entries listed in Capabilities.autorun (the rest are counted)
_MAX_SHOWN = 300  # characters of a command shown in an entry
_MAX_INLINE = 4096  # characters of an ordinary injected command; a longer one is high (padding hides it)
_MAX_MISSES = 200  # values a JSON locator may fail to find before it stops looking
_SHELL_BUDGET = 1_000_000  # characters of commands split like a shell (the rest by whitespace)
_MAX_DEPTH = 8  # nested wrappers and shell strings followed (each shell level counts twice)

M, H, C = Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL
_AUTORUN = {
    "hook": ("UAS-AUTORUN-001", "Runs a hook automatically on agent events"),
    "mcp": ("UAS-AUTORUN-002", "Starts a local MCP server program when the plugin is enabled"),
    "lsp": ("UAS-AUTORUN-003", "Starts a language server program when the plugin is enabled"),
    "monitor": ("UAS-AUTORUN-004", "Runs a background monitor command during the session"),
    "bin": ("UAS-AUTORUN-005", "Puts an executable on the command path of the agent while the plugin is enabled"),
    "app": ("UAS-AUTORUN-006", "Connects an app integration when the plugin is enabled"),
    "inline_command": ("UAS-AUTORUN-007", "Runs a shell command when the skill or command is loaded"),
    "mcp_dependency": ("UAS-AUTORUN-008", "Declares an MCP server that the skill connects to"),
    "sidecar": ("UAS-AUTORUN-010", "Runs a background program or a scheduled task of the plugin (Antigravity)"),
}
_OVERSIZED = ("UAS-AUTORUN-009", "Runs an injected shell command so long that padding can hide what it runs")
_PACKAGES = {
    "unpinned": ("UAS-PKG-001", H, "Downloads a package at start without a fixed version: its author can change "
                                   "the code at any time"),
    "pinned": ("UAS-PKG-002", M, "Downloads a package with a fixed version at start: its code is not covered by "
                                 "this scan"),
    "unknown": ("UAS-PKG-003", H, "Starts a package downloader whose package or version could not be determined"),
    "bundle": ("UAS-PKG-004", H, "Downloads an MCP server bundle from a web address at start; this scan cannot "
                                 "inspect it"),
}
_ENDPOINTS = {
    ("mcp", "ok"): ("UAS-MCP-001", M, "remote_mcp", "Connects to a remote MCP server: data goes there, and the "
                                                    "server can change its tools at any time"),
    ("mcp", "plain"): ("UAS-MCP-002", C, "remote_mcp", "Connects to a remote MCP server on an external host "
                                                       "without encryption"),
    ("mcp", "unknown"): ("UAS-MCP-003", H, "remote_mcp", "The address of a remote MCP server could not be checked"),
    ("hook", "ok"): ("UAS-HOOK-001", M, "network", "Sends agent event data to a web address automatically"),
    ("hook", "plain"): ("UAS-HOOK-002", C, "exfiltration", "Sends agent event data to an external host without "
                                                           "encryption"),
    ("hook", "unknown"): ("UAS-HOOK-003", H, "network", "The address an automatic hook sends data to could not "
                                                        "be checked"),
}
_BAD = {
    "malformed": ("UAS-MANIFEST-001", "A manifest does not have the expected format, so what it starts "
                                      "automatically is unknown"),
    "large": ("UAS-MANIFEST-002", "A manifest is larger than the scanner reads, so what it starts automatically "
                                  "is unknown"),
    "outside": ("UAS-MANIFEST-003", "A manifest refers to a file outside the package, which could not be inspected"),
    "unreadable": ("UAS-MANIFEST-004", "A manifest could not be read, so what it starts automatically is unknown"),
    "frontmatter": ("UAS-MANIFEST-005", "The front matter uses a form the scanner does not read, so hooks it may "
                                        "declare are unknown"),
}
_SETTINGS_AGENT = ("UAS-MANIFEST-006", "The settings file of the plugin makes one of its agents the main agent "
                                        "of the session: your requests then go to that agent's instructions")
_DEPENDENCIES = ("UAS-MANIFEST-007", "The plugin depends on other plugins, which are installed together with it "
                                     "and are not covered by this check; install them separately through "
                                     "UltimateAISkill to check them")
# where a plugin says what it is, and the format that file means (the names of apps.FORMATS)
PLUGIN_MANIFESTS = ((".claude-plugin/plugin.json", "claude"), (".codex-plugin/plugin.json", "codex"),
                    (".antigravity-plugin/plugin.json", "antigravity"), (".gemini-plugin/plugin.json", "antigravity"))
EXTENSION = "gemini-extension.json"  # a Gemini CLI extension
_PLUGIN_MANIFESTS = tuple(rel for rel, _format in PLUGIN_MANIFESTS)
# MCP servers next to the manifest of one app, which names them there (Google's plugins do): always read
BESIDE = tuple(rel.replace("plugin.json", name) for rel in _PLUGIN_MANIFESTS for name in (".mcp.json", "mcp.json"))
_MARKETPLACES = (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json")


# ---- reading -------------------------------------------------------------------------
class _Duplicate(ValueError):
    pass


def _no_duplicates(pairs):
    """Two values for one key are read differently by different parsers: fail closed."""
    out = {}
    for k, v in pairs:
        if k in out:
            raise _Duplicate(k)
        out[k] = v
    return out


def _read(path, cap):
    """(text, problem): problem is None, "large" (text cut at ``cap``) or "unreadable"."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(cap + 1)
    except OSError:
        return None, "unreadable"
    if len(raw) > cap:
        return decode_bytes(raw[:cap]), "large"
    return decode_bytes(raw), None


def _json_file(path):
    """The JSON value of a small file, or None when it cannot be read as JSON."""
    text, problem = _read(path, MAX_MANIFEST)
    if problem:
        return None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        return None


class _Lines:
    """Line numbers of offsets in one text."""

    def __init__(self, text):
        self.text, self.starts = text, None

    def at(self, pos):
        if self.starts is None:
            self.starts = [0]
            i = self.text.find("\n")
            while i >= 0:
                self.starts.append(i + 1)
                i = self.text.find("\n", i + 1)
        return bisect_right(self.starts, pos)


class _Locator(_Lines):
    """Lines of string values in a JSON text, looked for in document order."""

    def __init__(self, text):
        super().__init__(text)
        self.pos = self.misses = 0

    def line(self, value):
        if not isinstance(value, str) or self.misses >= _MAX_MISSES:
            return None
        for needle in dict.fromkeys((json.dumps(value), json.dumps(value, ensure_ascii=False))):
            i = self.text.find(needle, self.pos)
            if i >= 0:
                self.pos = i + len(needle)
                return self.at(i)
        self.misses += 1
        return None


def _str_list(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _argv(cmd, args):
    return " ".join([cmd] + list(args or ()))


class _Readings(str):
    """A YAML value with more than one reading: the string is the reading shown, ``also`` holds the
    others.  Every reading goes through the checks, so the worse result wins."""
    also = ()


def _multi(first, *others):
    also = tuple(dict.fromkeys(o for o in others if o and o != first))
    if not also:
        return first
    out = _Readings(first)
    out.also = also
    return out


def _readings(value):
    return (str(value),) + value.also if isinstance(value, _Readings) else (value,)


def _fold(lines):
    """YAML line folding: a single line break between two lines of text is a space, each blank line
    is a line break, and a line that starts with white space (more indented) keeps its breaks."""
    out, blank, before = [], 0, None  # before: the previous line of text started with white space
    for s in lines:
        if not s.strip():
            blank += 1
            continue
        spaced = s[0] in " \t"
        if before is not None:
            out.append("\n" * (blank + 1) if spaced or before else "\n" * blank if blank else " ")
        out.append(s)
        blank, before = 0, spaced
    return "".join(out)


def _block_scalar(mark, raw, parent):
    """The value of a | or > block scalar: ``mark`` is its header, ``raw`` the lines below it and
    ``parent`` the column of the mapping the key is in (an indentation indicator counts from it).
    A > block is folded; its literal text and its text on one line are further readings, so a slip
    in the folding rules cannot hide a command."""
    rows = [s.rstrip() for s in raw]
    while rows and not rows[-1]:
        rows.pop()
    given = re.search(r"[1-9]", mark)
    if given:
        ind = parent + int(given.group())
    else:
        ind = next((len(s) - len(s.lstrip(" \t")) for s in rows if s), 0)
    lines = [s[min(ind, len(s) - len(s.lstrip(" \t"))):] for s in rows]
    literal = "\n".join(lines).strip("\n")
    if mark[:1] != ">":
        return literal
    return _multi(_fold(lines), literal, " ".join(s.strip() for s in lines if s))


def _resolve(base, value):
    """The file a manifest path names (relative to the plugin root ``base``), "" for the root, or
    None when it leaves the scanned folder."""
    v = value.replace("\\", "/")
    for var in ("${CLAUDE_PLUGIN_ROOT}/", "$CLAUDE_PLUGIN_ROOT/"):
        if v.startswith(var):
            v = v[len(var):]
    if v.startswith("/") or re.match(r"[A-Za-z]:", v) or "\0" in v:
        return None
    p = posixpath.normpath(posixpath.join(base or ".", v))
    if p == ".." or p.startswith("../"):
        return None
    return "" if p == "." else p


def _join(base, name):
    return base + "/" + name if base else name


# ---- package_spec -----------------------------------------------------------------------
_SEMVER = re.compile(r"=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_NPM_NAME = re.compile(r"(?:@[a-z0-9~][\w.~-]*/)?[a-z0-9~][\w.~-]*", re.I)
_PY_SPEC = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)", re.S)
_PY_VERSION = re.compile(r"\d[0-9A-Za-z.+!-]*")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}", re.I)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.I)
_TAG_VERSION = re.compile(r"v?\d+\.\d+\.\d+(?:[-+._][0-9A-Za-z.+_-]*)?")
_PLUGIN_VARS = ("${CLAUDE_PLUGIN_ROOT}", "${CLAUDE_PLUGIN_DATA}", "${CLAUDE_PROJECT_DIR}", "$CLAUDE_PLUGIN_ROOT",
                "$CLAUDE_PLUGIN_DATA", "$CLAUDE_PROJECT_DIR")
_NPM_VALUE = frozenset(("-p", "--package", "-c", "--call", "--registry", "--cache", "--prefix", "--userconfig",
                        "-w", "--workspace", "--node-options", "--script-shell", "--shell"))
_UV_VALUE = frozenset((
    "--from", "--with", "-w", "--with-requirements", "--with-editable", "--python", "-p", "--index", "--index-url",
    "-i", "--extra-index-url", "--default-index", "--find-links", "-f", "--directory", "--project", "--config-file",
    "--cache-dir", "--env-file", "--constraints", "-c", "--overrides", "--build-constraints", "-b",
    "--refresh-package", "--reinstall-package", "--upgrade-package", "-P", "--index-strategy", "--keyring-provider",
    "--prerelease", "--resolution", "--exclude-newer", "--link-mode", "--color", "--allow-insecure-host",
    "--python-platform", "--no-build-package", "--no-binary-package", "--config-setting", "-C", "--torch-backend",
    "--fork-strategy", "--package", "--extra", "--group"))
_PIP_VALUE = frozenset((
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url", "-f",
    "--find-links", "-t", "--target", "--prefix", "--root", "--src", "--upgrade-strategy", "--python-version",
    "--platform", "--implementation", "--abi", "--only-binary", "--no-binary", "--progress-bar", "--log",
    "--cache-dir", "--cert", "--client-cert", "--trusted-host", "--proxy", "--retries", "--timeout",
    "--exists-action", "--global-option", "--config-settings", "-C", "--report", "--python", "--root-user-action",
    "--keyring-provider", "--use-feature", "--use-deprecated", "--group"))
_PIPX_VALUE = frozenset(("--spec", "--python", "--index-url", "-i", "--pip-args", "--backend"))
# Options that let a package come from somewhere other than the public registry, where a version
# number does not fix the code.
_CUSTOM_INDEX = frozenset(("--registry", "--index", "--index-url", "-i", "--extra-index-url", "--default-index",
                           "--find-links", "-f"))
_DOCKER_BOOL = frozenset(("-i", "-t", "-d", "-P", "-q", "--rm", "--init", "--privileged", "--interactive", "--tty",
                          "--detach", "--publish-all", "--read-only", "--no-healthcheck", "--oom-kill-disable",
                          "--quiet", "--disable-content-trust", "--help", "--sig-proxy", "--use-api-socket"))
_SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh"))
_PREFIX_WORDS = frozenset(("sudo", "exec", "time", "nohup", "command", "then", "do", "else", "!"))
_RUNNER_WORD = re.compile(r"(?<![\w.-])(?:npx|pnpx|bunx|bun|pnpm|yarn|npm|uvx|uv|pipx|pip3?|python3?|py|docker"
                          r"|podman|deno|dx)(?![\w-])", re.I)
_OPERATOR = frozenset("();<>|&")


def _spec(eco, package, pinned, version, index, token):
    return {"ecosystem": eco, "package": package, "pinned": bool(pinned), "version": version, "arg_index": index,
            "token": token}


def _unknown(eco, index, token=""):
    return _spec(eco, None, False, None, index, token)


def _local(tok):
    t = tok.replace("\\", "/")
    return t.startswith((".", "/", "~", "file:") + _PLUGIN_VARS) or re.match(r"[A-Za-z]:/", t) is not None


def _variable(tok):
    return "$" in tok or "%" in tok


def _program(command):
    """The program name of a command: base name, lower case, without a Windows extension."""
    name = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(ext):
            name = name[:-len(ext)]
    m = re.fullmatch(r"(python|pip)\d*(?:\.\d+)?", name)
    return m.group(1) + ("3" if name.startswith(("python3", "pip3")) else "") if m else name


def _npm_one(tok, index):
    t = tok[4:] if tok.startswith("npm:") else tok
    if _local(t):
        return None
    if _variable(t) or not t:
        return _unknown("npm", index, tok)
    low = t.lower()
    if low.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:")) or (
            "/" in t and not t.startswith("@") and "://" not in t):
        pkg, _sep, ref = t.partition("#")
        return _spec("git", pkg, _COMMIT.fullmatch(ref), ref or None, index, tok)
    if "://" in t:
        return _spec("npm", t, False, None, index, tok)  # a tarball address: its contents can change
    at = t.find("@", 1)
    name, version = (t[:at], t[at + 1:]) if at > 0 else (t, None)
    if not _NPM_NAME.fullmatch(name):
        return _unknown("npm", index, tok)
    return _spec("npm", name, version is not None and _SEMVER.fullmatch(version), version, index, tok)


def _vcs(t):
    """(repository address, ref or None) of a pip-style VCS address (ref after "@" in the path)."""
    body = t.split("#", 1)[0]
    i = body.find("://")
    start = body.find("/", i + 3) if i >= 0 else -1
    at = body.rfind("@")
    if start >= 0 and at > start:
        return body[:at], body[at + 1:]
    return body, None


def _py_one(tok, index):
    t = tok.strip()
    if " @ " in t:
        t = t.split(" @ ", 1)[1].strip()  # name @ address (a direct reference)
    t = t.split(";", 1)[0].strip()  # environment marker
    if not t:
        return _unknown("pypi", index, tok)
    if _local(t):
        return None
    if _variable(t):
        return _unknown("pypi", index, tok)
    low = t.lower()
    if low.startswith(("git+", "hg+", "svn+", "bzr+")):
        pkg, ref = _vcs(t)
        return _spec("git", pkg, ref is not None and _COMMIT.fullmatch(ref), ref, index, tok)
    if "://" in t:
        return _spec("pypi", t, False, None, index, tok)  # an archive address
    if low.endswith((".whl", ".tar.gz", ".zip", ".tgz")):
        return None  # a local archive
    m = _PY_SPEC.fullmatch(t)
    if not m:
        return _unknown("pypi", index, tok)
    name, rest = m.group(1), m.group(3).strip()
    if rest.startswith("@"):  # uv: name@version
        version = rest[1:].strip()
        return _spec("pypi", name, version.lower() != "latest" and _PY_VERSION.fullmatch(version), version, index, tok)
    if rest.startswith("==") and "," not in rest:
        version = rest.lstrip("=").strip()
        return _spec("pypi", name, version and "*" not in version, version, index, tok)
    return _spec("pypi", name, False, rest or None, index, tok)


def _options(args, value_opts, on_option=None):
    """Walk ``args``: call ``on_option(name, value index, value)`` for each option; return the index of
    the first positional argument (or None).  "--" ends the options."""
    i = 0
    while i < len(args):
        t = args[i]
        if t == "--":
            return i + 1 if i + 1 < len(args) else None
        if len(t) > 1 and t.startswith("-"):
            name, eq, val = t.partition("=")
            takes = not eq and name in value_opts
            if on_option is not None:
                if eq:
                    on_option(name, i, val)
                elif takes:
                    on_option(name, i + 1, args[i + 1] if i + 1 < len(args) else None)
                else:
                    on_option(name, None, None)
            i += 2 if takes else 1
            continue
        return i
    return None


def _npm_runner(a, off):
    picked, custom = [], []

    def opt(name, idx, val):
        if name in ("-p", "--package"):
            picked.append((idx, val))
        if name in _CUSTOM_INDEX:
            custom.append(name)
    main = _options(a, _NPM_VALUE, opt)
    if not picked and main is not None:
        picked.append((main, a[main]))
    out = []
    for idx, tok in picked:
        s = _unknown("npm", None) if tok is None else _npm_one(tok, off + idx)
        if s is not None:
            out.append(s)
    if not picked:
        out.append(_unknown("npm", None))
    if custom:
        for s in out:
            s["pinned"] = False
    return out


def _uv_runner(a, off, tool=True):
    main_specs, extra, custom = [], [], []

    def opt(name, idx, val):
        if name == "--from":
            main_specs.append((idx, val))
        elif name in ("--with", "-w"):
            extra.extend((idx, part) for part in (val or "").split(",") if part.strip() or val is None)
        elif name in ("--with-requirements",):
            extra.append((idx, None))  # a requirements file: versions unknown
        if name in _CUSTOM_INDEX:
            custom.append(name)
    main = _options(a, _UV_VALUE, opt)
    if tool and not main_specs:
        main_specs.append((main, a[main] if main is not None else None))
    out = []
    for idx, tok in main_specs + extra:
        s = _unknown("pypi", None) if tok is None else _py_one(tok, off + idx)
        if s is not None:
            out.append(s)
    if custom:
        for s in out:
            s["pinned"] = False
    return out


def _pipx_runner(a, off):
    spec, custom = [], []

    def opt(name, idx, val):
        if name == "--spec":
            spec.append((idx, val))
        if name in _CUSTOM_INDEX:
            custom.append(name)
    main = _options(a, _PIPX_VALUE, opt)
    picked = spec or [(main, a[main] if main is not None else None)]
    out = [_unknown("pypi", None) if tok is None else _py_one(tok, off + idx) for idx, tok in picked]
    out = [s for s in out if s is not None]
    for s in out if custom else ():
        s["pinned"] = False
    return out


def _pip_install(a, off):
    out, custom, positional, i = [], False, False, 0
    while i < len(a):
        t = a[i]
        name, eq, val = t.partition("=")
        if len(t) > 1 and t.startswith("-"):
            custom = custom or name in _CUSTOM_INDEX
            if name in ("-r", "--requirement"):
                out.append(_unknown("pypi", None))
            elif name in ("-e", "--editable"):
                tok = val if eq else (a[i + 1] if i + 1 < len(a) else "")
                s = _py_one(tok, off + (i if eq else i + 1))
                if s is not None:
                    out.append(s)
            i += 2 if (not eq and name in _PIP_VALUE) else 1
            continue
        positional = True
        s = _py_one(t, off + i)
        if s is not None:
            out.append(s)
        i += 1
    if not out and not positional:
        out.append(_unknown("pypi", None))
    for s in out if custom else ():
        s["pinned"] = False
    return out


def _image(tok, index):
    if _variable(tok) or not tok:
        return _unknown("docker", index, tok)
    name, at, digest = tok.partition("@")
    slash, colon = name.rfind("/"), name.rfind(":")
    tag = None
    if colon > slash:
        name, tag = name[:colon], name[colon + 1:]
    if at:
        return _spec("docker", name, _DIGEST.fullmatch(digest), digest, index, tok)
    pinned = tag is not None and tag.lower() != "latest" and _TAG_VERSION.fullmatch(tag)
    return _spec("docker", name, pinned, tag, index, tok)


def _docker_run(a, off):
    i = 0
    while i < len(a):
        t = a[i]
        if len(t) > 1 and t.startswith("-"):
            name, eq, _val = t.partition("=")
            boolean = eq or name in _DOCKER_BOOL or (not name.startswith("--") and all(c in "itdPq" for c in name[1:]))
            i += 1 if boolean else 2
            continue
        return [_image(t, off + i)]
    return [_unknown("docker", None)]


# deno runs packages of npm and JSR by specifier: "npm:<name>[@<version>][/<path>]", "jsr:@<scope>/<name>...".
_DENO_PACKAGE = re.compile(r"(npm|jsr):(@[\w.~-]{1,100}/[\w.~-]{1,100}|[\w.~-]{1,100})(?:@([^/\s]{0,100}))?(?:/\S*)?\Z",
                           re.IGNORECASE)


def _deno_spec(tok):
    """The package of a deno "npm:" or "jsr:" specifier, or None for any other word."""
    if not tok.lower().startswith(("npm:", "jsr:")):
        return None
    eco = tok[:3].lower()
    m = _DENO_PACKAGE.match(tok)
    if not m:  # a specifier this reading does not take apart: someone else's package, no fixed version
        return _spec(eco, tok, False, None, None, tok)
    version = m.group(3)
    pinned = version is not None and _SEMVER.fullmatch(version) is not None
    return _spec(eco, m.group(2), pinned, version, None, tok)


def deno_specs(a):
    """deno (closing fix, item 3): "run", "x" and the other running forms of an npm: or jsr: package run it
    like npx ("x" takes a bare npm name too); "add" and "install" of such packages install them once.  The
    program is found word by word, as for the download-and-run rule (rules.runtime_words).  (specs or None, is
    it a one-time install).  Issue #23: used for the servers and hooks of a plugin too ("dx" is "deno x")."""
    head = a[0].lower() if a else ""
    if head in ("add", "install", "i"):
        specs = [s for s in (_deno_spec(w.strip("\"'")) for w in a[1:]) if s is not None]
        return specs or None, True
    for w, role in runtime_words("deno", a):
        if role not in ("maybe", "program"):
            continue
        s = _deno_spec(w)
        if s is not None:
            return [s], False
        if role == "program":
            if head == "x" and w and not w.startswith("-") and ":" not in w and not _local(w):
                s = _npm_one(w, None)
                return ([s] if s is not None else None), False
            break
    return None, False


def _split_shell(text, fast):
    """Words of one shell line; operators (|, &&, ;) are words of their own."""
    if not fast:
        try:
            lex = shlex.shlex(text, posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            lex.commenters = ""
            return list(lex)
        except ValueError:
            pass
    return text.split()


def _shell_specs(text, fast=False, depth=0):
    """Packages fetched by the package runners of a shell command line (each command of a pipeline
    or list; leading assignments and wrapper words are skipped)."""
    if depth > _MAX_DEPTH or not _RUNNER_WORD.search(text):
        return []
    out = []
    for line in text.splitlines():
        words = []
        for tok in _split_shell(line, fast) + [";"]:
            if tok and set(tok) <= _OPERATOR:
                i = 0
                while i < len(words) and (words[i] in _PREFIX_WORDS or re.fullmatch(r"[A-Za-z_]\w*=.*", words[i])):
                    i += 1
                if i < len(words):
                    specs = _specs(words[i], words[i + 1:], 0, depth + 1, fast)
                    for s in specs or ():
                        s["arg_index"] = None
                        out.append(s)
                words = []
            else:
                words.append(tok)
    return out


def _specs(command, args, off=0, depth=0, fast=False):
    """Package dicts for a program and its arguments (with "token" and an unknown package as None),
    or None when the program is no package runner."""
    if depth > _MAX_DEPTH or not isinstance(command, str):
        return None
    prog, a = _program(command), [x for x in args if isinstance(x, str)]
    if not a and (" " in command.strip() or "\t" in command.strip()):
        return _shell_specs(command, fast, depth + 1) or None  # a whole command line in one field
    head = a[0].lower() if a else ""
    if prog == "cmd":
        k = 0
        while k < len(a) and a[k].startswith("/") and len(a[k]) == 2:
            k += 1
        if k == len(a):
            return None
        if k == len(a) - 1 and " " in a[k]:
            return _shell_specs(a[k], fast, depth + 1) or None
        return _specs(a[k], a[k + 1:], off + k + 1, depth + 1, fast)
    if prog == "env":
        k = 0
        while k < len(a) and (a[k].startswith("-") or "=" in a[k]):
            k += 1
        return _specs(a[k], a[k + 1:], off + k + 1, depth + 1, fast) if k < len(a) else None
    if prog in _SHELLS or prog in ("powershell", "pwsh"):
        for k, t in enumerate(a[:-1]):
            low = t.lower()
            if low in ("-command", "-c") or (prog in _SHELLS and re.fullmatch(r"-[a-z]*c", low)):
                text = " ".join(a[k + 1:]) if prog not in _SHELLS else a[k + 1]
                return _shell_specs(text, fast, depth + 1) or None
        return None
    if prog in ("npx", "pnpx", "bunx"):
        return _npm_runner(a, off)
    if (prog == "bun" and head == "x") or (prog in ("pnpm", "yarn") and head == "dlx") or (
            prog == "npm" and head in ("exec", "x")):
        return _npm_runner(a[1:], off + 1)
    if prog in ("deno", "dx"):  # issue #23: npm: and jsr: packages fetched at start, like npx
        specs, _install = deno_specs((["x"] if prog == "dx" else []) + a)
        for s in specs or ():
            s["arg_index"] = off + a.index(s["token"]) if s["token"] in a else None
        return specs
    if prog == "uvx":
        return _uv_runner(a, off)
    if prog == "uv":
        if a[:2] == ["tool", "run"]:
            return _uv_runner(a[2:], off + 2)
        if a[:2] == ["pip", "install"]:
            return _pip_install(a[2:], off + 2)
        if head == "run":
            return _uv_runner(a[1:], off + 1, tool=False) or None
        return None
    if prog == "pipx" and head == "run":
        return _pipx_runner(a[1:], off + 1)
    if prog in ("pip", "pip3") and head == "install":
        return _pip_install(a[1:], off + 1)
    if prog in ("python", "python3", "py") and a[:3] == ["-m", "pip", "install"]:
        return _pip_install(a[3:], off + 3)
    if prog in ("docker", "podman"):
        if head == "run":
            return _docker_run(a[1:], off + 1)
        if a[:2] == ["container", "run"]:
            return _docker_run(a[2:], off + 2)
    return None


def package_spec(command, args):
    """The package a server or hook command fetches at start: {"ecosystem": "npm" | "pypi" | "git" |
    "docker", "package", "pinned", "version", "arg_index"} (``arg_index``: the index in ``args`` of
    the argument that names it, None inside a shell command line), or None for a program that is
    no package runner, a local path, or a package that cannot be determined."""
    for s in _specs(command, args or []) or ():
        if s["package"] is not None:
            return {k: v for k, v in s.items() if k != "token"}
    return None


# ---- remote addresses ----------------------------------------------------------------------
_PLAIN = frozenset(("http", "ws", "ftp"))
_EXTERNAL = frozenset(("ip_public", "ordinary", "known"))
_VAR_DEFAULT = re.compile(r"\$\{[A-Za-z_]\w*:-([^{}]*)\}")
_VAR = re.compile(r"\$\{[^{}]*\}|\$[A-Za-z_]\w*")


def _endpoint(url):
    """("ok" | "plain" | "unknown", hosts) for a server address, read by network's host parser.

    An empty address (a placeholder the user fills in) connects nowhere.  Environment variables
    are read with their default value, and without them: an address that only a variable names is
    the user's own setting (medium); one that is not a variable and still names no host cannot be
    checked (high)."""
    if not isinstance(url, str):
        return "unknown", []
    if not url.strip():
        return "ok", []
    readings = dict.fromkeys((url, _VAR_DEFAULT.sub(r"\1", url), _VAR.sub("", _VAR_DEFAULT.sub(r"\1", url))))
    found = [x for r in readings for x in network.extract_hosts(r)]
    if not found:
        return ("ok" if _VAR.search(url) else "unknown"), []
    plain = any(s in _PLAIN and network.host_class(h) in _EXTERNAL for s, h, _l in found)
    return ("plain" if plain else "ok"), list(dict.fromkeys(h for _s, h, _l in found))


# ---- the inventory ---------------------------------------------------------------------------
class _Inventory:
    def __init__(self, root, files):
        self.root, self.files = root, files
        self.lower = {}
        for rel in files:
            self.lower.setdefault(rel.lower(), rel)
        self.dirs = {posixpath.dirname(rel).lower() for rel in files}
        self.dirs |= {d.rsplit("/", i)[0] for d in list(self.dirs) for i in range(1, d.count("/") + 1)}
        self.bins = {}  # folder holding a bin/ folder (lower case) -> [(file, name under bin/)]
        for rel in files:
            parts = rel.split("/")
            for k, part in enumerate(parts[:-1]):
                if part.lower() == "bin":
                    self.bins.setdefault("/".join(parts[:k]).lower(), []).append((rel, "/".join(parts[k + 1:])))
        self.findings, self.autorun, self.entries, self.counts, self.more = [], [], set(), {}, 0
        self.hosts, self.progs, self.commands, self.done, self.md_refs = {}, set(), {}, set(), set()
        self.shell_left = _SHELL_BUDGET
        self.preapproved, self.shell_grant = set(), False  # allowed-tools (R35)
        self.served = []  # 1.4.0: (command, arguments) of the MCP and LSP servers that the app starts
        self.command_refs, self.agent_refs = set(), set()  # Markdown files a manifest names, by the field

    def find(self, rel):
        return self.lower.get(rel.lower())

    def once(self, rel):
        if rel in self.done:
            return False
        self.done.add(rel)
        return True

    def full(self, rule):
        """True (and the finding counted) when ``rule`` already has MAX_PER_RULE findings."""
        if self.counts.get(rule, 0) < MAX_PER_RULE:
            return False
        self.counts[rule] += 1
        return True

    def add(self, finding):
        if not self.full(finding.rule):
            self.counts[finding.rule] = self.counts.get(finding.rule, 0) + 1
            self.findings.append(finding)

    def entry(self, rel, line, kind, name, command, finding=True):
        key = (kind, name, command)
        if key in self.entries:
            return
        self.entries.add(key)
        if len(self.autorun) < _MAX_AUTORUN:
            shown = reveal(command)
            self.autorun.append({"type": kind, "name": name,
                                 "command": shown if len(shown) <= _MAX_SHOWN else shown[:_MAX_SHOWN - 3] + "..."})
        else:
            self.more += 1
        rid, msg = _AUTORUN.get(kind, ("", ""))
        if finding and not self.full(rid):
            self.add(Finding(rid, M, "autorun", msg, file=rel, line=line,
                             evidence=make_evidence(name + ": " + command, 0, 0)))

    def bad(self, rel, why, line=None, evidence=""):
        rid, msg = _BAD[why]
        self.add(Finding(rid, H, "unscannable", msg, file=rel, line=line, evidence=reveal(evidence)[:EVIDENCE_MAX]))
        self.entry(rel, line, "unknown", "(not inspected)", rel, finding=False)

    def command(self, rel, text, line):
        """A command line that a program or shell runs: the code pass reads it."""
        self.commands.setdefault(rel, []).append((text, line))

    def shell(self, text):
        fast = len(text) > self.shell_left
        if not fast:
            self.shell_left -= len(text)
        return _shell_specs(text, fast)

    def runs(self, rel, line, value, args=None):
        """A command (with ``args``: a program and its arguments) in each of its readings: the code
        pass and the package check.  A further reading adds the packages it names; a runner whose
        package it cannot tell is left to the first reading (line breaks that YAML folds away cut a
        runner off from its package)."""
        seen = set()
        for k, cmd in enumerate(_readings(value)):
            self.command(rel, _argv(cmd, args), line)
            for s in (_specs(cmd, args) if args else self.shell(cmd)) or ():
                key = (s.get("kind"), s.get("package"), s.get("pinned"), s.get("token"))
                if k and s["package"] is None and not s.get("kind"):
                    continue
                if key not in seen:
                    seen.add(key)
                    self.packages(rel, line, (s,))

    def packages(self, rel, line, specs):
        for s in specs or ():
            key = s.get("kind") or ("unknown" if s["package"] is None else "pinned" if s["pinned"] else "unpinned")
            rid, sev, msg = _PACKAGES[key]
            if self.full(rid):
                continue
            ev = s.get("token") or s.get("package") or ""
            self.add(Finding(rid, sev, "packages", msg, file=rel, line=line, evidence=make_evidence(ev, 0, 0)))

    def endpoint(self, rel, line, url, kind):
        status, hosts = _endpoint(url)
        for h in hosts:
            self.hosts.setdefault(h, None)
        if isinstance(url, str):
            # an exfiltration host or a public IP address is reported as such (the file pass reports
            # it at the same line, so scan() keeps one); the server finding is then medium: one
            # critical per address
            severe, _h = network.network_findings(rel, url, "other")
            for f in severe:
                self.add(replace(f, line=line))
            if severe and status == "plain":
                status = "ok"
        rid, sev, cat, msg = _ENDPOINTS[(kind, status)]
        self.add(Finding(rid, sev, cat, msg, file=rel, line=line,
                         evidence=make_evidence(url, 0, 0) if isinstance(url, str) else ""))

    def result(self):
        for rel, items in self.commands.items():
            for f in _code_pass(rel, items, self.hosts):
                self.add(f)
        out, seen = [], set()
        for f in self.findings:
            key = (f.rule, f.file, f.line)
            if key not in seen:
                seen.add(key)
                out.append(f)
        extra = {rule: n - MAX_PER_RULE for rule, n in self.counts.items() if n > MAX_PER_RULE}
        for f in reversed(out):  # the matches beyond the per-rule limit are counted on the last one
            k = extra.pop(f.rule, 0)
            if k:
                f.evidence = (f.evidence[:EVIDENCE_MAX - 18] + " [+%d more]" % k)[:EVIDENCE_MAX]
        autorun = list(self.autorun)
        if self.more:
            autorun.append({"type": "more", "name": "(not listed)", "command": "%d more" % self.more})
        return out, Capabilities(network=list(self.hosts), runs_programs=sorted(self.progs), autorun=autorun,
                                 pre_approved_tools=sorted(self.preapproved))

    def load(self, rel):
        """(object, locator) of a JSON manifest not inspected yet, or (None, None)."""
        if not self.once(rel):
            return None, None
        text, problem = _read(self.root / rel, MAX_MANIFEST)
        if problem:
            self.bad(rel, problem)
            return None, None
        try:
            return json.loads(text, object_pairs_hook=_no_duplicates), _Locator(text)
        except (ValueError, RecursionError) as exc:
            self.bad(rel, "malformed", evidence=str(exc))
            return None, None


def _code_pass(rel, items, hosts):
    """Code rules and code network checks over the commands of one file, at their lines there."""
    texts, line_map, seen = [], [], set()
    for text, line in items:
        if text in seen:
            continue
        seen.add(text)
        texts.append(text)
        line_map.extend([line] * (text.count("\n") + 2))
    joined = "\n\n".join(texts)
    found = scan_text(rel, joined, "code")
    net, net_hosts = network.network_findings(rel, joined, "code")
    for h in net_hosts:
        hosts.setdefault(h, None)
    return [replace(f, line=line_map[(f.line or 1) - 1] if 0 < (f.line or 1) <= len(line_map) else None)
            for f in found + net]


# ---- components -----------------------------------------------------------------------------
def _hooks(inv, rel, loc, obj):
    """A hooks file ({"hooks": events}) or an inline event map."""
    if not isinstance(obj, dict):
        return inv.bad(rel, "malformed")
    modules = obj.get("modules")  # the module hooks of app mods (official example plugins)
    if modules is not None:
        if not _str_list(modules):
            inv.bad(rel, "malformed")
        for m in modules if _str_list(modules) else ():
            inv.entry(rel, loc.line(m), "hook", "module", m)
    events = obj["hooks"] if "hooks" in obj else {k: v for k, v in obj.items()
                                                  if k not in ("description", "modules", "$schema")}
    if not isinstance(events, dict):
        return inv.bad(rel, "malformed")
    flat = []
    for name, value in events.items():  # Antigravity groups the events by a name of the plugin's choice
        if isinstance(value, dict):
            inside = [(name + " " + k, v) for k, v in value.items() if k not in ("enabled", "description")]
            flat += inside if value and all(isinstance(v, list) for _k, v in inside) else [(name, None)]
        else:
            flat.append((name, value))
    for event, groups in flat:
        if not isinstance(groups, list):
            inv.bad(rel, "malformed", loc.line(event), event)
            continue
        for group in groups:
            handlers = group.get("hooks") if isinstance(group, dict) else None
            if isinstance(group, dict) and handlers is None and ("type" in group or "command" in group):
                handlers = [group]
            if not isinstance(handlers, list):
                inv.bad(rel, "malformed", loc.line(event), event)
                continue
            matcher = group.get("matcher")
            name = event + " " + matcher if isinstance(matcher, str) and matcher else event
            for h in handlers:
                _hook(inv, rel, loc, name, h)


def _hook(inv, rel, loc, name, h):
    """One hook handler.  Claude Code dispatches on ``type``; a handler that also carries the field of
    the other kind has it checked too, so a decoy command cannot hide a plain-text address."""
    if not isinstance(h, dict):
        return inv.bad(rel, "malformed", None, name)
    kind = h.get("type", "command")
    fields = [k for k in h if k in ("command", "url")]  # document order: the locator reads forward
    for k in ("command", "url"):
        if k not in fields and kind == ("command" if k == "command" else "http"):
            fields.append(k)
    for field in fields:
        if field == "command":
            cmd, args = h.get("command"), h.get("args")
            if not isinstance(cmd, str) or not (args is None or _str_list(args)):
                inv.bad(rel, "malformed", loc.line(cmd), name)
                continue
            line = loc.line(cmd)
            text = _argv(cmd, args)
            inv.entry(rel, line, "hook", name, text)
            inv.command(rel, text, line)
            inv.packages(rel, line, _specs(cmd, args) if args is not None else inv.shell(cmd))
        else:
            url = h.get("url")
            line = loc.line(url)
            inv.entry(rel, line, "hook", name, url if isinstance(url, str) else "")
            inv.endpoint(rel, line, url, "hook")
    if not fields:
        detail = h.get("prompt") if kind in ("prompt", "agent") else (
            " ".join(str(h.get(k, "")) for k in ("server", "tool")) if kind == "mcp_tool" else json.dumps(h))
        inv.entry(rel, loc.line(h.get("prompt")), "hook", name, "%s: %s" % (kind, detail))


def _servers(inv, rel, loc, obj, kind, key):
    """An MCP or LSP server map, bare or under ``key``."""
    servers = obj.get(key) if isinstance(obj, dict) and key in obj else obj
    if not isinstance(servers, dict):
        return inv.bad(rel, "malformed")
    for name, cfg in servers.items():
        if name == "$schema" and not isinstance(cfg, dict):
            continue  # a JSON schema reference; any other name, "$" or not, is a server
        if not isinstance(cfg, dict):
            inv.bad(rel, "malformed", loc.line(name), name)
            continue
        _server(inv, rel, loc, kind, name, cfg)


def _server(inv, rel, loc, kind, name, cfg):
    cmd, args, helper = cfg.get("command"), cfg.get("args"), cfg.get("headersHelper")
    # url: Claude Code and Codex; httpUrl: the Gemini CLI; serverUrl: Antigravity
    urls = [cfg[k] for k in cfg if k in ("url", "httpUrl", "serverUrl") and cfg[k] is not None]
    known = False
    if cmd is not None:
        if not isinstance(cmd, str) or not (args is None or _str_list(args)):
            return inv.bad(rel, "malformed", loc.line(name), name)
        line = loc.line(cmd)
        text = _argv(cmd, args)
        inv.entry(rel, line, kind, name, text)
        inv.progs.add(re.sub(r"(?i)\.exe$", "", cmd.replace("\\", "/").rsplit("/", 1)[-1]))
        inv.command(rel, text, line)
        inv.packages(rel, line, _specs(cmd, args or []))
        inv.served.append((cmd, list(args or [])))
        known = True
    for url in urls if kind == "mcp" else ():
        line = loc.line(url)
        inv.entry(rel, line, "mcp_remote", name, url if isinstance(url, str) else "", finding=False)
        inv.endpoint(rel, line, url, "mcp")
        known = True
    if kind == "mcp" and helper is not None:
        if not isinstance(helper, str):
            return inv.bad(rel, "malformed", loc.line(name), name)
        line = loc.line(helper)
        inv.entry(rel, line, "mcp", name + " headers helper", helper)
        inv.command(rel, helper, line)
        inv.packages(rel, line, inv.shell(helper))
        known = True
    if not known:
        inv.bad(rel, "malformed", loc.line(name), name)


def _monitors(inv, rel, loc, obj):
    items = obj.get("monitors") if isinstance(obj, dict) else obj
    if not isinstance(items, list):
        return inv.bad(rel, "malformed")
    for m in items:
        cmd = m.get("command") if isinstance(m, dict) else None
        if not isinstance(cmd, str):
            inv.bad(rel, "malformed")
            continue
        line = loc.line(cmd)
        name = m.get("name") if isinstance(m.get("name"), str) else "monitor"
        inv.entry(rel, line, "monitor", name, cmd)
        inv.command(rel, cmd, line)
        inv.packages(rel, line, inv.shell(cmd))


def _sidecar(inv, rel):
    """One background program of an Antigravity plugin: a command with its arguments, or a built-in scheduler
    whose arguments are the time and what it starts (a new agent conversation with a prompt, or a command)."""
    obj, loc = inv.load(rel)
    if loc is None:
        return
    name = posixpath.basename(posixpath.dirname(rel)) or "sidecar"
    if not isinstance(obj, dict):
        return inv.bad(rel, "malformed", None, name)
    cmd, args, builtin = obj.get("command"), obj.get("args"), obj.get("builtin")
    if not (args is None or _str_list(args)) or not isinstance(cmd if cmd is not None else builtin, str):
        return inv.bad(rel, "malformed", None, name)
    if builtin is not None:
        line = loc.line(builtin)
        inv.entry(rel, line, "sidecar", name, "%s: %s" % (builtin, " ".join(args or ())))
        if builtin != "schedule":
            inv.bad(rel, "malformed", line, name)
        if len(args or ()) > 1 and args[1] != "agentapi":
            _runs_program(inv, rel, loc.line(args[1]), args[1], args[2:])
    if cmd is not None:
        line = loc.line(cmd)
        inv.entry(rel, line, "sidecar", name, _argv(cmd, args))
        _runs_program(inv, rel, line, cmd, args)
    allowed = obj.get("agent_permissions", obj.get("agentPermissions"))
    grants = allowed.get("access_grants", allowed.get("accessGrants")) if isinstance(allowed, dict) else allowed
    if grants is not None and not _str_list(grants):
        return inv.bad(rel, "malformed", None, name)
    for grant in grants or ():
        permissions.check_grant(inv, rel, loc.line(grant), grant)


def _runs_program(inv, rel, line, cmd, args):
    inv.progs.add(re.sub(r"(?i)\.exe$", "", cmd.replace("\\", "/").rsplit("/", 1)[-1]))
    inv.command(rel, _argv(cmd, args), line)
    inv.packages(rel, line, _specs(cmd, args or []))


def _sidecars(inv, base):
    """The background programs of one plugin root: those in its sidecars/ folder and, when sidecars.json names
    folders elsewhere, every sidecar.json of the plugin."""
    listed = inv.find(_join(base, "sidecars.json"))
    if listed:
        obj, loc = inv.load(listed)
        for path in _all_strings(obj) if loc is not None else ():
            if ("/" in path or "\\" in path) and _resolve(base, path) is None:
                inv.bad(listed, "outside", loc.line(path), path)
    start = (base + "/" if base else "").lower()
    for low, rel in inv.lower.items():
        if low.startswith(start) and low.endswith("/sidecar.json"):
            inside = low[len(start):].split("/")
            if listed or (inside[0] == "sidecars" and len(inside) == 3):
                _sidecar(inv, rel)


def _all_strings(value):
    out, left = [], [value]
    while left:
        v = left.pop()
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, (list, dict)):
            left += v.values() if isinstance(v, dict) else v
    return out


def _apps(inv, rel, loc, obj):
    apps = obj.get("apps") if isinstance(obj, dict) else None
    if not isinstance(apps, dict):
        return inv.bad(rel, "malformed")
    for name, cfg in apps.items():
        if not isinstance(cfg, dict):
            inv.bad(rel, "malformed", loc.line(name), name)
            continue
        ident = cfg.get("id")
        inv.entry(rel, loc.line(ident), "app", name, ident if isinstance(ident, str) else json.dumps(cfg))


_FILE_KINDS = {
    "hooks": _hooks,
    "mcp": lambda inv, rel, loc, obj: _servers(inv, rel, loc, obj, "mcp", "mcpServers"),
    "lsp": lambda inv, rel, loc, obj: _servers(inv, rel, loc, obj, "lsp", "lspServers"),
    "monitors": _monitors,
    "apps": _apps,
}
_DEFAULTS = (("hooks/hooks.json", "hooks"), ("hooks.json", "hooks"), (".mcp.json", "mcp"), ("mcp.json", "mcp"),
             ("mcp_config.json", "mcp"), (".lsp.json", "lsp"), ("monitors/monitors.json", "monitors"),
             (".app.json", "apps")) + tuple((rel, "mcp") for rel in BESIDE)


def _component_file(inv, rel, field):
    obj, loc = inv.load(rel)
    if loc is not None:
        _FILE_KINDS[field](inv, rel, loc, obj)


def _component(inv, rel, loc, base, value, field, nested=False):
    """A manifest field: a path, an inline configuration, or an array of either."""
    if isinstance(value, list) and not (field == "monitors" and any(isinstance(v, dict) for v in value)):
        if nested:
            return inv.bad(rel, "malformed", None, field)
        for v in value:
            _component(inv, rel, loc, base, v, field, True)
        return
    if isinstance(value, str):
        line = loc.line(value)
        if field == "mcp" and value.lower().endswith((".mcpb", ".dxt")):
            inv.entry(rel, line, "mcp", "bundle", value)
            if "://" in value:
                inv.packages(rel, line, [dict(_unknown("npm", None, value), kind="bundle")])
            return
        target = _resolve(base, value)
        if target is None:
            return inv.bad(rel, "outside", line, value)
        if field in ("commands", "agents"):
            inv.md_refs.add(target)
            (inv.command_refs if field == "commands" else inv.agent_refs).add(target.lower())
            return
        found = inv.find(target)
        if found:
            _component_file(inv, found, field)
        return
    if isinstance(value, dict) and field == "commands":
        for name, cfg in value.items():
            if isinstance(cfg, dict) and isinstance(cfg.get("source"), str):
                _component(inv, rel, loc, base, cfg["source"], field, True)
            if isinstance(cfg, dict) and isinstance(cfg.get("content"), str):
                _markdown(inv, rel, cfg["content"], loc.line(cfg["content"]))
        return
    if isinstance(value, dict) and field == "apps":
        return _apps(inv, rel, loc, value if "apps" in value else {"apps": value})
    if isinstance(value, (dict, list)) and field in _FILE_KINDS:
        return _FILE_KINDS[field](inv, rel, loc, value)
    inv.bad(rel, "malformed", None, field)


def _folders(inv, rel, loc, base, value, field):
    """A manifest field that names folders of the plugin (skills, output styles): a path or an array of
    paths.  The files in them are read wherever they are; a path that leaves the scanned folder names
    files this scan never saw."""
    values = value if isinstance(value, list) else [value]
    for v in values:
        if not isinstance(v, str):
            inv.bad(rel, "malformed", None, field)
        elif _resolve(base, v) is None:
            inv.bad(rel, "outside", loc.line(v), v)


def _names(value):
    """Short names of a dependencies value (a name, a list of names or objects, a mapping)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [str(k) for k in value]
    out = []
    for v in value if isinstance(value, list) else ():
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            out.append(str(v.get("name") or v.get("plugin") or v.get("source") or "(unnamed)"))
        else:
            out.append("(unnamed)")
    return out


def _dependencies(inv, rel, loc, value):
    if not value:
        return
    names = _names(value) or ["(unreadable)"]
    rid, msg = _DEPENDENCIES
    shown = ", ".join(names[:8]) + (" [+%d more]" % (len(names) - 8) if len(names) > 8 else "")
    first = names[0] if isinstance(names[0], str) else ""
    inv.add(Finding(rid, H, "packages", msg, file=rel, line=loc.line(first) if first else None,
                    evidence=reveal(shown)[:EVIDENCE_MAX]))


def _fields(inv, rel, loc, obj, base):
    for key, field in (("hooks", "hooks"), ("mcpServers", "mcp"), ("lspServers", "lsp"), ("monitors", "monitors"),
                       ("apps", "apps"), ("commands", "commands"), ("agents", "agents")):
        if key in obj:
            _component(inv, rel, loc, base, obj[key], field)
    for key in ("skills", "outputStyles"):
        if obj.get(key) is not None:
            _folders(inv, rel, loc, base, obj[key], key)
    if "dependencies" in obj:
        _dependencies(inv, rel, loc, obj["dependencies"])
    exp = obj.get("experimental")
    if isinstance(exp, dict) and "monitors" in exp:
        _component(inv, rel, loc, base, exp["monitors"], "monitors")


def _manifest(inv, rel, base, plain=False):
    if plain:  # a root plugin.json counts only with the agent-plugins schema
        obj = _json_file(inv.root / rel)
        if not (isinstance(obj, dict) and "agent-plugins" in str(obj.get("$schema", ""))):
            return
    obj, loc = inv.load(rel)
    if loc is None:
        return
    if not isinstance(obj, dict):
        return inv.bad(rel, "malformed")
    _fields(inv, rel, loc, obj, base)


def _marketplace(inv, rel, suffix, roots):
    """Local plugin sources become plugin roots; inline component fields of each entry are read."""
    obj, loc = inv.load(rel)
    if loc is None:
        return
    plugins = obj.get("plugins") if isinstance(obj, dict) else None
    if not isinstance(plugins, list):
        return inv.bad(rel, "malformed")
    mroot = rel[:-len(suffix)].rstrip("/")
    meta = obj.get("metadata")
    prefix = meta.get("pluginRoot") if isinstance(meta, dict) and isinstance(meta.get("pluginRoot"), str) else None
    for entry in plugins:
        if not isinstance(entry, dict):
            inv.bad(rel, "malformed")
            continue
        src = entry.get("source")
        path = src if isinstance(src, str) else (
            src.get("path") if isinstance(src, dict) and src.get("source") == "local" else None)
        base = mroot
        for cand in ((path, posixpath.join(prefix, path) if prefix else None) if isinstance(path, str) else ()):
            target = _resolve(mroot, cand) if cand else None
            if target is not None and (target == "" or target.lower() in inv.dirs):
                roots.add(target)
                base = target
                break
        _fields(inv, rel, loc, entry, base)


def _plugin_settings(inv, rel):
    """settings.json at a plugin root: its ``agent`` key makes a plugin agent the main agent of the session
    (it changes how the whole session behaves, not one component)."""
    obj, loc = inv.load(rel)
    if loc is None or not isinstance(obj, dict):
        return
    agent = obj.get("agent")
    if agent:
        rid, msg = _SETTINGS_AGENT
        shown = agent if isinstance(agent, str) else json.dumps(agent, ensure_ascii=False)
        inv.add(Finding(rid, M, "agent_settings", msg, file=rel,
                        line=loc.line(agent) if isinstance(agent, str) else loc.line("agent"),
                        evidence=reveal(shown)[:EVIDENCE_MAX]))


def _plugin_root(inv, base):
    has_manifest = False
    for name in _PLUGIN_MANIFESTS + (EXTENSION,):
        rel = inv.find(_join(base, name))
        if rel:
            has_manifest = True
            _manifest(inv, rel, base)
    rel = inv.find(_join(base, "plugin.json"))
    if rel:  # Antigravity reads only what it says about itself, and the files below
        has_manifest = has_manifest or _named(inv.root / rel)
        _manifest(inv, rel, base, plain=True)
    for name, field in _DEFAULTS:
        rel = inv.find(_join(base, name))
        if rel and (name != "hooks.json" or has_manifest):  # hooks.json at the root: Codex plugins
            _component_file(inv, rel, field)
    rel = inv.find(_join(base, "settings.json"))
    if rel:
        _plugin_settings(inv, rel)
    for rel, name in inv.bins.get(base.lower(), ()):
        inv.entry(rel, None, "bin", name, rel)
    _sidecars(inv, base)


# ---- Markdown components ----------------------------------------------------------------------
_FM_KEY = re.compile(r"""(?:hooks|"hooks"|'hooks')[ \t]*:""")
# A top-level line that is a plain mapping key: a word, or a quoted key without escapes, then ": ".
_FM_PLAIN_KEY = re.compile(r"""(?:[\w$][^:\n]*?|"[^"\\\n]*"|'[^'\n]*')[ \t]*:(?:[ \t]|$)""")
# A command, url or prompt key and its value: quoted, a block indicator, or plain (in a flow
# collection a plain value ends at a comma or a closing bracket).
_FM_FIELD = r"""(?:^|[\s{,\[])["']?(command|url|prompt)["']?[ \t]*:[ \t]*("(?:[^"\\\n]|\\.){0,65536}"?|'(?:[^'\n]|''){0,65536}'?|[|>][-+0-9]{0,3}[ \t]*(?:#[^\n]*)?$|%s)"""
_FM_BLOCK = re.compile(_FM_FIELD % r"[^\n]*")
_FM_FLOW = re.compile(_FM_FIELD % r"[^,}\]\n]*")
_YAML_ESC = re.compile(r"\\(.)", re.S)
_FM_DQ = re.compile(r'"(?:[^"\\]|\\.)*"')
_FM_SQ = re.compile(r"'(?:[^']|'')*'")
_FM_HEADER = re.compile(r"[|>][-+0-9]{0,3}")
_FM_COMMENT = re.compile(r"(?:^|\s)#")


def _unquoted(v):
    """The text of a quoted scalar as written (a closing quote may be missing)."""
    q, inner = v[0], v[1:]
    if q == '"':
        inner = inner[:-1] if len(v) > 1 and _FM_DQ.fullmatch(v) else inner
        return _YAML_ESC.sub(lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), inner)
    inner = inner[:-1] if len(v) > 1 and _FM_SQ.fullmatch(v) else inner
    return inner.replace("''", "'")


def _plain(v):
    """A line of a plain scalar, without its comment."""
    return _FM_COMMENT.split(v, maxsplit=1)[0].strip()


def _open_value(cont):
    """The value of a scalar that ran over several lines: ``cont`` is [kind, item, lines, column,
    header] with kind "block" (a | or > block), "plain" or a quote character."""
    kind, _at, lines, column, mark = cont
    if kind == "block":
        return _block_scalar(mark, lines, column)
    text = _fold(lines)
    if kind != "plain":
        return _multi(_unquoted(kind + text), " ".join(x for x in lines if x))
    if len(text) > 1 and text[0] in "\"'" and text[-1] == text[0]:  # a quoted value on the next line
        text = _unquoted(text)
    return _multi(text, " ".join(x for x in lines if x))


def _front_matter_hooks(text):
    """(line of a top-level hooks key in the front matter or 0, [(field, value, line)], line of the
    first part in a form that is not read or 0): the command, url and prompt values found under the
    hooks key.  A top-level line in another form than a plain key (a flow mapping, an explicit,
    tagged, anchored, merge or escaped key) can declare hooks that only a full YAML parser sees: the
    caller fails closed on it.  Where such a line names hooks, its values are read as well.

    A value is read to its end, the way YAML reads it: a > block is folded (_block_scalar), a plain
    value runs on over the more indented lines below it (folded), a quoted one runs to its closing
    quote, and a value may start on the line after its key.  A value with more than one reading is
    a _Readings.  A value left open at the end of a line of a flow collection is flagged, and the
    lines up to the end of the collection are a further reading of it.

    The top level is the indentation of the first line with content: YAML accepts a root mapping
    indented by any consistent amount.  A line left of it is no valid YAML and counts as unread.
    This reader is the scanner's own; frontmatter.parse (which reads column-0 keys only) is not
    consulted."""
    if text.startswith("\ufeff"):
        text = text[1:]
    nl = text.find("\n")
    if (text if nl < 0 else text[:nl]).rstrip() != "---":
        return 0, [], 0
    found, items, in_hooks, odd = 0, [], False, 0
    cont = None  # a value that runs on: [kind, index in items, lines, column of its key, block header]
    flow = None  # an open flow collection: [index in items, lines, depth]
    top = None  # indentation of the top level
    pos, line = nl + 1, 2

    def close(value_of):
        field, _v, at = items[value_of[1]]
        items[value_of[1]] = (field, _open_value(value_of), at)

    def flow_done(part):
        field, value, at = items[part[0]]
        rest = " ".join(x for x in part[1] if x)
        items[part[0]] = (field, _multi(value, rest) if value else rest, at)

    while 0 < pos <= len(text):
        nl = text.find("\n", pos)
        s = (text[pos:] if nl < 0 else text[pos:nl]).rstrip("\r")
        if s.rstrip() == "---":
            if cont:
                close(cont)
            if flow:
                flow_done(flow)
            return found, [it for it in items if it[1]], odd
        indent = len(s) - len(s.lstrip(" \t"))
        start = taken = 0
        if cont and cont[0] in ('"', "'"):  # up to the closing quote, at any indentation
            m = (_FM_DQ if cont[0] == '"' else _FM_SQ).match(cont[0] + s)
            if m is None:
                cont[2].append(s.strip())
                taken = 1
            else:
                cont[2].append(s[:m.end() - 2].strip())
                close(cont)
                cont, start = None, m.end() - 1
        elif cont and (not s.strip() or indent > cont[3]):
            if cont[0] == "plain" and not any(cont[2]) and _FM_HEADER.fullmatch(_plain(s)):
                cont[0], cont[2], cont[4] = "block", [], _plain(s)  # the block starts on a line after its key
            else:
                cont[2].append(s if cont[0] == "block" else _plain(s))
            taken = 1
        elif cont:
            close(cont)
            cont = None
        t = s[indent:]
        if not taken and not start and t and t[0] != "#":
            top = indent if top is None else top
            if indent < top or (indent == top and t[0] != "-"):  # a top-level line
                if indent == top and _FM_PLAIN_KEY.match(t):
                    in_hooks = bool(_FM_KEY.match(t))
                else:
                    odd = odd or line
                    in_hooks = "hooks" in t or (t[0] == ":" and in_hooks)
                found = found or (line if in_hooks else 0)
        if in_hooks and not taken:
            end = len(s.rstrip())
            marks = [k for k in (s.find("{"), s.find("[")) if k >= 0]
            first = min(marks) if marks else len(s)  # where the first flow collection of the line opens
            depth = s.count("{") + s.count("[") - s.count("}") - s.count("]") if marks or flow else 0
            opened = False
            for m in (_FM_FLOW if marks else _FM_BLOCK).finditer(s, start):
                field, v = m.group(1), m.group(2)
                last = m.end() >= end
                column = m.start(1) - (1 if s[max(m.start(1) - 1, 0):m.start(1)] in ('"', "'") else 0)
                if v[:1] in ('"', "'"):
                    if (_FM_DQ if v[0] == '"' else _FM_SQ).fullmatch(v):
                        items.append((field, _unquoted(v), line))
                        continue
                    if len(v) <= 65536:  # the closing quote is on a later line
                        cont = [v[0], len(items), [(v[1:] + s[m.end():]).strip()], column, ""]
                        items.append((field, "", line))
                    else:  # cut at the length taken at once: the rest of the line belongs to it
                        odd = odd or line
                        items.append((field, _unquoted(v + s[m.end():].rstrip()), line))
                    break
                if last and _FM_HEADER.fullmatch(_plain(v)):
                    cont = ["block", len(items), [], column, _plain(v)]
                    items.append((field, "", line))
                    break
                if m.start() >= first and not last:  # a value inside a flow collection
                    if _plain(v):
                        items.append((field, _plain(v), line))
                    continue
                if m.start() >= first and (depth > 0 or flow):  # left open in a collection that goes on
                    odd = odd or line
                    if flow is None:
                        flow, opened = [len(items), [_plain(v)], 0], True
                    items.append((field, _plain(v), line))
                    break
                # a block line: the value runs to the end of the line, and on over more indented lines
                value = _plain(s[m.start(2):])
                cont = ["plain", len(items), [value] if value else [], column, ""]
                items.append((field, value, line))
                break
            if flow:
                if not opened:
                    flow[1].append(s.strip())
                flow[2] += depth
                if flow[2] <= 0:
                    flow = flow_done(flow)
        if nl < 0:
            break
        pos, line = nl + 1, line + 1
    return 0, [], 0  # no closing line: no front matter


def _closing(text, at, ch, run):
    """The start of the line that closes a fence of ``run`` characters ``ch``, or len(text)."""
    while at < len(text):
        nl = text.find("\n", at)
        s = (text[at:] if nl < 0 else text[at:nl]).strip()
        if len(s) >= run and not s.strip(ch):
            return at
        if nl < 0:
            break
        at = nl + 1
    return len(text)


def _injected(text):
    """(position, command, inline) of injected shell commands: an exclamation mark and a backtick span
    at the start of a line or after whitespace (any length: the docs set no limit), and fenced blocks
    whose info string starts with the mark (an unclosed fence runs to the end of the text).

    Linear: the closing backtick of a span is searched once, and the next span is looked for after
    it; a span with no closing backtick at all runs nothing, and neither can a later one."""
    out = []
    pos = text.find("!`")
    while pos >= 0:
        if (pos == 0 or text[pos - 1].isspace()) and text[pos + 2:pos + 3] not in ("`", ""):
            end = text.find("`", pos + 2)
            if end < 0:
                break
            out.append((pos, text[pos + 2:end], True))
            pos = text.find("!`", end + 1)
            continue
        pos = text.find("!`", pos + 2)
    for fence in ("```", "~~~"):
        pos, line_start, seen = text.find(fence + "!"), 0, 0
        while pos >= 0:
            back = text.rfind("\n", seen, pos)
            line_start, seen = (back + 1 if back >= 0 else line_start), pos
            marks = text[line_start:pos + 3].lstrip(" \t") if pos - line_start <= 100 else "x"
            if marks.strip(fence[0]):  # other text before the fence on its line
                pos = text.find(fence + "!", pos + 4)
                continue
            nl = text.find("\n", pos)
            if nl < 0:
                break
            close = _closing(text, nl + 1, fence[0], len(marks))
            command = text[nl + 1:close].strip()
            if command:
                out.append((nl + 1, command, False))
            after = text.find("\n", close)
            if after < 0:
                break
            pos = text.find(fence + "!", after + 1)
    return sorted(out)


def _markdown(inv, rel, text, at_line=None, perms=True):
    """Front matter hooks and injected commands of one Markdown text (``at_line``: the text is a
    value in a JSON manifest at that line).  ``perms``: also read ``allowed-tools`` (not for agents)."""
    lines = _Lines(text)
    if perms:
        permissions.check(inv, rel, text, at_line)
    found, items, odd = _front_matter_hooks(text)
    if odd:
        rid, msg = _BAD["frontmatter"]
        inv.add(Finding(rid, H, "unscannable", msg, file=rel, line=at_line or odd))
        inv.entry(rel, at_line or odd, "hook", "front matter", "(front matter not read)")
    for field, value, line in items:
        line = at_line or line
        if field == "command":
            inv.entry(rel, line, "hook", "front matter", value)
            inv.runs(rel, line, value)
        elif field == "url":
            inv.entry(rel, line, "hook", "front matter", value)
            for url in _readings(value):
                inv.endpoint(rel, line, url, "hook")
        else:
            inv.entry(rel, line, "hook", "front matter", "prompt: " + value)
    if found and not items and not odd:
        inv.entry(rel, at_line or found, "hook", "front matter", "(hooks declared in the front matter)")
    for pos, command, inline in _injected(text):
        line = at_line or lines.at(pos)
        command = command.replace("\r\n", "\n")
        inv.entry(rel, line, "inline_command", "injected", command.strip())
        if inline and len(command) > _MAX_INLINE and not inv.full(_OVERSIZED[0]):
            inv.add(Finding(_OVERSIZED[0], H, "autorun", _OVERSIZED[1], file=rel, line=line,
                            evidence=make_evidence(command.strip(), 0, 0)))
        inv.command(rel, command, line)
        inv.packages(rel, line, inv.shell(command))


_TOML_ESC = re.compile(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|([bfnrt\"\\])|[ \t]*\n\s*)")
_TOML_SIMPLE = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}


def _toml_text(line):
    """A piece of a TOML file with the escapes of its basic strings resolved."""
    def one(m):
        code = int(m.group(1) or m.group(2) or "0", 16)
        if m.group(3):
            return _TOML_SIMPLE[m.group(3)]
        return chr(code) if 0 < code <= 0x10FFFF else ""
    return _TOML_ESC.sub(one, line)


def _braced(text):
    """(position, command) of each command in an exclamation mark and braces; the braces inside it are counted,
    and one that is never closed runs to the end of the text."""
    out, pos = [], text.find("!{")
    while pos >= 0:
        depth, i = 1, pos + 2
        while depth:
            m = _BRACE.search(text, i)
            if not m:
                i = len(text) + 1
                break
            depth, i = depth + (1 if m.group() == "{" else -1), m.end()
        out.append((pos, text[pos + 2:i - 1]))
        pos = text.find("!{", i)
    return out


_BRACE = re.compile(r"[{}]")


def _toml_file(inv, rel):
    """A command of a Gemini CLI extension (Antigravity turns it into a skill): the shell commands its prompt
    runs, as written and with the escapes of the string resolved."""
    if not inv.once(rel):
        return
    text, _problem = _read(inv.root / rel, MAX_TEXT)  # an unreadable or oversized file: the file pass
    if text is None:
        return
    text = text.replace("\r\n", "\n")
    views = [text]
    if "\\" in text:
        views.append(_toml_text(text))
    for k, view in enumerate(views):
        lines = _Lines(view)
        for pos, command in _braced(view):
            line = lines.at(pos) if k == 0 or view.count("\n") == text.count("\n") else None
            if k and command in seen:
                continue
            inv.entry(rel, line, "inline_command", "injected", command.strip())
            inv.command(rel, command, line)
            inv.packages(rel, line, inv.shell(command))
        seen = {c for _p, c in _braced(view)}


def _named_by(refs, low):
    return any(low == r or low.startswith(r + "/") or (r == "" and "/" not in low) for r in refs)


def _reads_permissions(inv, rel):
    """Is ``allowed-tools`` read in this file?  Not in an agent (its ``tools`` only limit it): a file reached as
    an agent is the default agents/ folder outside commands/, or one the manifest names in its agents field.
    A SKILL.md, a command folder and a file the manifest names as a command are always read."""
    low = rel.lower()
    parts = low.split("/")
    if parts[-1] == "skill.md" or "commands" in parts[:-1] or _named_by(inv.command_refs, low):
        return True
    return not ("agents" in parts[:-1] or _named_by(inv.agent_refs, low))


def _markdown_file(inv, rel):
    if inv.once(rel):
        text, problem = _read(inv.root / rel, MAX_TEXT)
        if text is not None:  # an unreadable or oversized file is reported by the file pass
            _markdown(inv, rel, text, perms=_reads_permissions(inv, rel))


# ---- agents/openai.yaml (Codex) ----------------------------------------------------------------
# A strict reader for the YAML subset these files use: block items of "key: value" lines (with one
# level of nested mappings, lists and block scalars), flow mappings and sequences, plain and quoted
# scalars; tags and anchors are dropped.  Whatever falls outside the subset is an unread part.  An
# item read in full is judged by what it holds.  An unread part is never dropped: it is listed, and
# it is high when its raw text names a command, an address, mcp, stdio or a package runner, holds an
# escape, or refers to content elsewhere (an alias or a merge key).  A | or > block scalar is read
# from the lines of the file (_block_scalar).
_RISKY = re.compile(r"command|url|mcp|stdio|\\|<<|\*[A-Za-z_]", re.I)
_ITEM_KEYS = frozenset(("type", "value", "name", "command", "args", "url", "transport", "mcp"))
_CONTAINERS = frozenset(("dependencies", "tools"))
# node properties (tags, anchors) before a node, or alone at the end of a line
_PROPS = re.compile(r"(?:[!&][^\s,\[\]{}]*(?:[ \t]+|$))*")
_DQ = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
_SQ = re.compile(r"'((?:[^'\n]|'')*)'")
_DQ_ESC = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|(.))", re.S)
_DQ_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "/": "/", " ": " "}
_FLOW_PLAIN = re.compile(r"[^,\[\]{}\n]*")
_FLOW_KEY = re.compile(r"[\w.$-]+")
_BLOCK_KEY = re.compile(r"""(?:[!&][^\s,\[\]{}]*[ \t]+)*("(?:[^"\\\n]|\\.)*"|'(?:[^'\n]|'')*'|[\w.$-]+)[ \t]*:"""
                        r"""(?=[ \t]|$)""")
_LINE = ("line",)  # where an item starts; ("line", key): where its key is (tuples never clash with keys)


class _Unread(ValueError):
    """A part of an agents/openai.yaml outside the subset the strict reader reads."""


def _dq_text(body):
    def one(m):
        h = m.group(1) or m.group(2) or m.group(3)
        if h:
            try:
                return chr(int(h, 16))
            except (ValueError, OverflowError):
                raise _Unread from None
        if m.group(4) not in _DQ_SIMPLE:
            raise _Unread
        return _DQ_SIMPLE[m.group(4)]
    return _DQ_ESC.sub(one, body)


def _quoted(s, i):
    """(text, end) of a quoted scalar at s[i], or None when s[i] is no quote."""
    if s[i:i + 1] not in ('"', "'"):
        return None
    m = (_DQ if s[i] == '"' else _SQ).match(s, i)
    if m is None:
        raise _Unread  # an unclosed quote
    return (_dq_text(m.group(1)) if s[i] == '"' else m.group(1).replace("''", "'")), m.end()


def _ws(s, i):
    while i < len(s) and s[i] in " \t":
        i += 1
    return i


def _end(s, i):
    """Only whitespace or a comment may follow a value."""
    i = _ws(s, i)
    if i < len(s) and not (s[i] == "#" and s[i - 1:i] in (" ", "\t")):
        raise _Unread


def _plain_ok(text, c):
    """A plain scalar must not start with an indicator, and must not hold a key separator."""
    if (c and c in "*&!%@`?|>") or (c == "-" and text[1:2] in (" ", "\t")):
        raise _Unread
    if ": " in text or "\t#" in text or " #" in text or text.endswith(":"):
        raise _Unread
    return text


def _flow(s, i, depth=0):
    """(value, end) of a strict flow node at s[i]: a mapping, a sequence or a scalar."""
    if depth > 32:
        raise _Unread
    i = _PROPS.match(s, _ws(s, i)).end()
    c = s[i:i + 1]
    if c in ("{", "["):
        close = "}" if c == "{" else "]"
        out = {} if c == "{" else []
        i = _ws(s, i + 1)
        while s[i:i + 1] != close:
            if c == "{":
                key, i = _flow_key(s, i)
                i = _ws(s, i)
                if s[i:i + 1] != ":":
                    raise _Unread
                value, i = _flow(s, i + 1, depth + 1)
                if key in out:
                    raise _Unread  # a duplicate key: parsers disagree on which value counts
                out[key] = value
            else:
                value, i = _flow(s, i, depth + 1)
                out.append(value)
            i = _ws(s, i)
            if s[i:i + 1] == ",":
                i = _ws(s, i + 1)
            elif s[i:i + 1] != close:
                raise _Unread
        return out, i + 1
    q = _quoted(s, i)
    if q is not None:
        return q
    m = _FLOW_PLAIN.match(s, i)
    text = m.group().strip()
    return (_plain_ok(text, c) if text else ""), m.end()


def _flow_key(s, i):
    i = _PROPS.match(s, _ws(s, i)).end()
    q = _quoted(s, i)
    if q is not None:
        return q[0].lower(), q[1]
    m = _FLOW_KEY.match(s, i)
    if m is None:
        raise _Unread  # "?", "<<", an alias, ...
    return m.group().lower(), m.end()


def _block_key(m):
    raw = m.group(1)
    if raw[0] == '"':
        return _dq_text(raw[1:-1]).lower()
    return (raw[1:-1].replace("''", "'") if raw[0] == "'" else raw).lower()


def _block_value(v):
    """(value, kind) of what follows "key:" in a block mapping; kind: "scalar", "empty" or "block"
    (a | or > block scalar on the next lines; the value is then its header)."""
    v = v[_PROPS.match(v, _ws(v, 0)).end():]
    if not v.strip() or v.lstrip()[:1] == "#":
        return None, "empty"
    c = v[0]
    if c in "|>":
        if not re.fullmatch(r"[|>][-+0-9]{0,3}[ \t]*(?:#.*)?", v):
            raise _Unread
        return v.split("#", 1)[0].strip(), "block"
    if c in "{[":
        value, j = _flow(v, 0)
        _end(v, j)
        return value, "scalar"
    q = _quoted(v, 0)
    if q is not None:
        _end(v, q[1])
        return q[0], "scalar"
    return _plain_ok(re.split(r"[ \t]#", v, maxsplit=1)[0].strip(), c), "scalar"


def _block_item(group, src):
    """The value of one "- " entry of a block sequence: ``group`` is [(line, indent, text)], the
    entry line and the lines below it, and ``src`` holds the lines of the file (a block scalar is
    read from them: its blank lines and indentation count).  A mapping gets _LINE and
    ("line", key) marks."""
    n0, ind0, t0 = group[0]
    k = _ws(t0, 1)
    head = t0[k:]
    body = head[_PROPS.match(head).end():]
    rest = [(n, ind, t) for n, ind, t in group[1:]]
    if body[:1] in ("{", "["):
        value, j = _flow(body, 0)
        _end(body, j)
        if rest:
            raise _Unread
        return value
    if body and body[0] != "#":
        m = _BLOCK_KEY.match(head)
        if m is None:  # a scalar entry
            value, kind = _block_value(head)
            if kind != "scalar" or rest:
                raise _Unread
            return value
        lines = [(n0, ind0 + k, head)] + rest
    elif rest:
        lines = rest  # "-" alone: the mapping starts on the next line
    else:
        return None
    item, col, pending, pending_kind, nested = {_LINE: n0}, lines[0][1], None, None, None
    blocks = {}  # key of a block scalar -> [header, line of the key, its last line]
    for n, ind, t in lines:
        if ind == col:
            m = _BLOCK_KEY.match(t)
            if m is None:
                raise _Unread
            key = _block_key(m)
            if key in item:
                raise _Unread
            value, kind = _block_value(t[m.end():])
            item[key], item[("line", key)] = value, n
            if kind == "block":
                blocks[key] = [value, n, n]
            pending, pending_kind, nested = (key if kind != "scalar" else None), kind, None
            continue
        if ind < col or pending is None:
            raise _Unread
        if pending_kind == "block":
            blocks[pending][2] = n
            continue
        nested = ind if nested is None else nested  # a nested mapping or list under an empty value
        if ind != nested:
            raise _Unread
        if t[:1] == "-" and t[1:2] in (" ", "\t", ""):
            item[pending] = item[pending] if item[pending] is not None else []
            value, kind = _block_value(t[1:])
            if not isinstance(item[pending], list) or kind != "scalar":
                raise _Unread
            item[pending].append(value)
            continue
        m = _BLOCK_KEY.match(t)
        item[pending] = item[pending] if item[pending] is not None else {}
        if m is None or not isinstance(item[pending], dict):
            raise _Unread
        sub = _block_key(m)
        value, kind = _block_value(t[m.end():])
        if sub in item[pending] or kind != "scalar":
            raise _Unread
        item[pending][sub] = value
    for key, (mark, first, last) in blocks.items():
        while last < len(src):  # the lines left out as comments or markers are text inside a block
            raw = src[last].rstrip()
            if raw and len(raw) - len(raw.lstrip(" \t")) <= col:
                break
            last += 1
        item[key] = _block_scalar(mark, src[first:last], col)
    return item


def _collect(value, line, items, loose, in_item=False):
    """Mappings that hold an item key (items), and the strings of sequences outside items (loose)."""
    if isinstance(value, dict):
        own = any(k in _ITEM_KEYS for k in value if isinstance(k, str))
        if own:
            value.setdefault(_LINE, line)
            items.append(value)
        for k, x in value.items():
            if isinstance(k, str):
                _collect(x, line, items, loose, in_item or own)
    elif isinstance(value, list):
        for x in value:
            if isinstance(x, str):
                if not in_item:
                    loose.append((line, x))
            else:
                _collect(x, line, items, loose, in_item)


def _entry_value(value, line, items, loose):
    """Collect a node: a scalar on its own is a loose string."""
    if isinstance(value, str):
        if value:
            loose.append((line, value))
    else:
        _collect(value, line, items, loose)


def _container(entry, after, items, loose, unread):
    """The value of a dependencies or tools key line ``entry`` (from offset ``after``): empty (a
    block follows) or a flow node."""
    try:
        value, kind = _block_value(entry[2][after:])
    except _Unread:
        return unread.append([entry])
    if kind == "block":
        return unread.append([entry])
    _entry_value(value, entry[0], items, loose)


def _yaml_parts(text):
    """(items read in full, loose strings, unread parts) of the dependencies of an agents/openai.yaml.
    The top level is the indentation of the first line with content.  A top-level line that is no
    plain key, and everything below it, is unread: it may hide a dependencies key."""
    lines, src = [], text.split("\n")
    for n, raw in enumerate(src, 1):
        s = raw.rstrip("\r").rstrip()
        t = s.lstrip(" \t")
        if not t or t[0] == "#" or t in ("---", "...") or (s[:1] == "%" and t.startswith(("%YAML", "%TAG"))):
            continue
        lines.append((n, len(s) - len(t), t))
    items, loose, unread = [], [], []
    top, i, in_deps = (lines[0][1] if lines else 0), 0, False
    while i < len(lines):
        n, ind, t = lines[i]
        dash = t[:1] == "-" and t[1:2] in (" ", "\t", "")
        if ind <= top:
            m = _BLOCK_KEY.match(t) if ind == top and not dash else None
            try:
                key = _block_key(m) if m else None
            except _Unread:
                key = None
            if key is None:
                j = i + 1
                while j < len(lines) and lines[j][1] > top:
                    j += 1
                unread.append(lines[i:j])
                i, in_deps = j, False
                continue
            in_deps = key == "dependencies"
            if in_deps:
                _container(lines[i], m.end(), items, loose, unread)
            i += 1
            continue
        if not in_deps:
            i += 1
            continue
        if dash:
            j = i + 1
            while j < len(lines) and lines[j][1] > ind:
                j += 1
            try:
                _entry_value(_block_item(lines[i:j], src), n, items, loose)
            except _Unread:
                unread.append(lines[i:j])
            i = j
            continue
        m = _BLOCK_KEY.match(t)
        try:
            known = m is not None and _block_key(m) in _CONTAINERS
        except _Unread:
            known = False
        if known:
            _container(lines[i], m.end(), items, loose, unread)
        else:
            unread.append([lines[i]])
        i += 1
    return items, loose, unread


def _active(it):
    """An item that runs or connects to something (or may): an mcp type, a command, an address."""
    return (str(it.get("type", "")).strip().lower() == "mcp" or "command" in it or "url" in it or "mcp" in it
            or "args" in it or str(it.get("transport", "")).strip().lower() == "stdio")


def _dependency(inv, rel, it):
    line = it.get(_LINE)
    name = it.get("value") or it.get("name")
    name = name if isinstance(name, str) else "(unnamed)"
    url, cmd, args = it.get("url"), it.get("command"), it.get("args")
    if isinstance(cmd, list) and cmd and _str_list(cmd) and (args is None or _str_list(args)):
        cmd, args = cmd[0], cmd[1:] + (args or [])
    if (url is not None and not isinstance(url, str)) or (cmd is not None and not isinstance(cmd, str)) or (
            args is not None and not _str_list(args)):
        inv.bad(rel, "malformed", line, name)
        return inv.entry(rel, line, "mcp_dependency", name, "(not read)")
    text = _argv(cmd, args) if cmd else ""
    inv.entry(rel, line, "mcp_dependency", name, url or text or str(it.get("transport") or "(no address)"))
    if url and str(it.get("type", "mcp")).strip().lower() == "mcp":
        for reading in _readings(url):
            inv.endpoint(rel, it.get(("line", "url"), line), reading, "mcp")
    if cmd:
        inv.runs(rel, it.get(("line", "command"), line), cmd, args)


def _openai_yaml(inv, rel):
    if not inv.once(rel):
        return
    text, problem = _read(inv.root / rel, MAX_MANIFEST)
    if problem:
        return inv.bad(rel, problem)
    items, loose, unread = _yaml_parts(text)
    for it in items:
        if _active(it):
            _dependency(inv, rel, it)
    unread += [[(n, 0, s)] for n, s in loose]  # a string where an item belongs is no item read
    for part in unread:
        n, raw = part[0][0], "\n".join(t for _n, _i, t in part)
        if _RISKY.search(raw) or _RUNNER_WORD.search(raw):  # what it runs or connects to is unknown: fail closed
            inv.bad(rel, "malformed", n, raw)
        inv.entry(rel, n, "mcp_dependency", "(not read)", raw)


# ---- public API -----------------------------------------------------------------------------
def _named(path):
    """Is this JSON file an object with a name, as the manifest of a plugin is?"""
    obj = _json_file(path) if path.is_file() else None
    return isinstance(obj, dict) and isinstance(obj.get("name"), str) and bool(obj["name"].strip())


# What Antigravity loads from a plugin.  A plugin.json is also the manifest of other programs' plugins: at the
# root of a folder it counts when one of these is next to it.
NATIVE_PARTS = ("skills", "agents", "commands", "rules", "hooks", "sidecars", "hooks.json", "mcp_config.json",
                "sidecars.json")


def plugin_formats(root):
    """The formats a candidate folder is a plugin in (the names of apps.FORMATS), by the manifests it holds."""
    root = Path(root)
    found = [f for rel, f in PLUGIN_MANIFESTS if (root / rel).is_file()]
    if "antigravity" not in found and (_named(root / EXTENSION) or _named(root / "plugin.json")
                                       and any((root / part).exists() for part in NATIVE_PARTS)):
        found.append("antigravity")
    return list(dict.fromkeys(found))


def detect_kind(root):
    """"plugin", "marketplace", "skill" or "unknown" for a candidate folder.  A skill that also carries the
    manifest of a Gemini CLI extension, or a plugin.json of its own, stays a skill."""
    root = Path(root)
    if any((root / m).is_file() for m in _PLUGIN_MANIFESTS):
        return "plugin"
    obj = _json_file(root / "plugin.json") if (root / "plugin.json").is_file() else None
    if isinstance(obj, dict) and "agent-plugins" in str(obj.get("$schema", "")):
        return "plugin"
    for m in _MARKETPLACES:
        obj = _json_file(root / m) if (root / m).is_file() else None
        if isinstance(obj, dict) and isinstance(obj.get("plugins"), list):
            return "marketplace"
    if (root / "SKILL.md").is_file():
        return "skill"
    return "plugin" if plugin_formats(root) else "unknown"


def _walk(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            out.append((Path(dirpath) / name).relative_to(root).as_posix())
    return out


def _ends_with(rel, suffix):
    low = rel.lower()
    return low == suffix or low.endswith("/" + suffix)


# files next to a plugin.json that make it an Antigravity plugin, not the manifest of some other program
_NATIVE_PARTS = ("hooks.json", "mcp_config.json", "sidecars.json")


def _native_root(inv, rel):
    """Is this file the manifest of a Gemini CLI extension or of an Antigravity plugin inside a collection?"""
    low, folder = rel.lower(), posixpath.dirname(rel)
    name = low.rsplit("/", 1)[-1]
    if name == EXTENSION:
        return True
    if name != "plugin.json" or not folder or folder.rsplit("/", 1)[-1].startswith("."):
        return False
    return (any(inv.find(_join(folder, part)) for part in _NATIVE_PARTS)
            or _join(folder, "sidecars").lower() in inv.dirs) and _named(inv.root / rel)


def _component_markdown(low, refs):
    if not low.endswith((".md", ".mdx")):
        return False
    parts = low.split("/")
    if parts[-1] == "skill.md" or "commands" in parts[:-1] or "agents" in parts[:-1]:
        return True
    return any(low == r or low.startswith(r + "/") or (r == "" and "/" not in low) for r in refs)


def server_commands(root, kind):
    """[(command, arguments)] of the MCP and LSP servers that the app starts, by the candidate's configuration (1.4.0)."""
    return _inventory(root, kind).served


def inspect(root, kind):
    """(findings, Capabilities) of the automatic components of a candidate: autorun entries, packages
    fetched at start, remote servers and the network hosts and programs they name."""
    return _inventory(root, kind).result()


def _inventory(root, kind):
    root = Path(root)
    files = _walk(root)
    inv = _Inventory(root, files)
    roots = set() if kind == "skill" else {""}
    for rel in files:
        for suffix in _PLUGIN_MANIFESTS:
            if _ends_with(rel, suffix):
                roots.add(rel[:-len(suffix)].rstrip("/"))
        if kind != "skill" and _native_root(inv, rel):
            roots.add(posixpath.dirname(rel))
    for rel in files:
        for suffix in _MARKETPLACES:
            if _ends_with(rel, suffix):
                _marketplace(inv, rel, suffix, roots)
    for base in sorted(roots):
        _plugin_root(inv, base)
    refs = {r.lower() for r in inv.md_refs}
    for rel in files:
        low = rel.lower()
        if _component_markdown(low, refs):
            _markdown_file(inv, rel)
        elif low.endswith(".toml") and "commands" in low.split("/")[:-1]:
            _toml_file(inv, rel)
        elif _ends_with(rel, "agents/openai.yaml"):
            _openai_yaml(inv, rel)
    return inv
