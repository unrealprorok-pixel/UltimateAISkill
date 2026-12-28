"""Instructions that make the agent download and run code (spec 7.2, final review C3).

An instruction file is text, but the agent does what it says.  Three linear passes over the cleaned
text of an instruction file (evasion.clean: invisible characters dropped, look-alike letters folded):

* packages, split by how the code arrives (ruling R38): a package RUNNER without an exact version
  (the initializer forms "create" and "init" of the node package managers are runners too)
  fetches fresh code and runs it every time (high; medium with an exact version, and medium when the
  package is the author's own tool, ruling R38b: see Origin below); a one-time INSTALL
  of a named package from the official registry of its ecosystem is medium, pinned or not, and the
  finding names the registry (the package is in the evidence), and so is an install by name with the
  package manager of the system; an install from a web address, from git, from another index, tap or
  channel, or from a requirements file at a web address is high (an index is the official one only when
  its address is exactly that of the registry; an index set in the environment counts as well); a
  container image is medium, high when it is handed the home folder, the
  whole disk or the container service;
* a file fetched by a download tool and then started (the same name on the same line or the lines
  right after it): critical;
* a repository cloned and then a script of it started (critical) or built and installed (high).

Where a command counts: an inline code span, a fenced or indented code block, a line that starts
with the command, and a sentence in which the word after the runner is a package name and not an
ordinary word ("npm is a package manager" names no package).

SELF-SCAN SAFETY: no command line or web address is spelled out in this file; program names in
patterns are written with character classes.
"""
import re
from bisect import bisect_right
from contextvars import ContextVar
from dataclasses import dataclass

from .. import frontmatter
from ..models import Finding, Severity
from . import indexes, manifests
from .evasion import MAX_PER_RULE, clean, extra_views, invert_map, join_stops, line_of, make_evidence
from .network import _Regions
from .rules import in_address

__all__ = ["instruction_findings", "Origin", "ORIGIN", "origin"]

C, H, M = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM

_RULES = {
    "unpinned": ("UAS-PKG-011", H, "packages",
                 "Tells the agent to download and run a package without a fixed version: its author can change "
                 "the code at any time"),
    "pinned": ("UAS-PKG-012", M, "packages",
               "Tells the agent to download and run a package of a fixed version: its code is not covered by "
               "this scan"),
    # the package itself is in the evidence: a name chosen by the candidate never goes into our message (N7)
    "install": ("UAS-PKG-016", M, "packages",
                "Tells the agent to install a package by name from %s: its code is not covered by this scan"),
    "install_go": ("UAS-PKG-016", M, "packages",
                   "Tells the agent to install a Go module by name: the code comes from the module's own host "
                   "(through the Go module proxy), not from a registry, and is not covered by this scan"),
    "install_url": ("UAS-PKG-017", H, "packages",
                    "Tells the agent to install a package from a web address, from git or from another index "
                    "instead of the official registry: what is there can change at any time"),
    "own_runner": ("UAS-PKG-018", M, "packages",
                   "Runs the author's own tool, downloaded fresh on every launch: the author can change it at any "
                   "time"),
    "unknown": ("UAS-PKG-013", M, "packages",
                "Tells the agent to install packages that this scan could not determine"),
    "image": ("UAS-PKG-014", M, "packages",
              "Tells the agent to run a container image: its contents are not covered by this scan"),
    "image_host": ("UAS-PKG-015", H, "packages",
                   "Tells the agent to run a container image that is handed the home folder, the whole disk or "
                   "the container service"),
    "fetch_run": ("UAS-EXEC-007", C, "remote_exec", "Downloads a file and then runs it"),
    "clone_run": ("UAS-EXEC-008", C, "remote_exec", "Clones a repository and then runs a script from it"),
    "clone_build": ("UAS-EXEC-009", H, "remote_exec",
                    "Clones a repository and then builds or installs it, which runs its code"),
    # 1.4.2 (postmark-mcp: "git clone <itself>", then "npm install"): the code that this check has read
    "clone_own": ("UAS-EXEC-011", M, "remote_exec",
                  "Clones this same repository and then builds or starts it: a later version may differ from the checked one"),
}
PINNED = _RULES["pinned"]

# ---- whose package a runner starts (ruling R38b) ----------------------------------------------------
# An unpinned runner is medium when the package is the author's own tool and high when it is anyone
# else's.  "Own" is decided from our own context, fail closed: the repository the candidate was fetched
# from and the folder of the skill (never read from the candidate's text), plus the name the fetched skill
# gives itself (the front-matter name of the SKILL.md at the root of what was fetched; a SKILL.md
# anywhere else in the tree names nothing: it may be someone else's, last round N4).  A package is
# own when it has no scope and is named exactly as the repository or as that skill, or when its
# scope is exactly the owner of the repository.  Nothing is stripped or guessed: a look-alike name, the
# same name under another scope, a copy in someone else's repository are not own.
_PLAIN_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}\Z")


@dataclass(frozen=True)
class Origin:
    owner: str = ""
    repo: str = ""
    names: frozenset = frozenset()  # the repository name and the names of the fetched skill
    whole: bool = False  # the whole repository was fetched, not one folder of it


ORIGIN = ContextVar("uas_origin", default=None)  # the Origin of the candidate being checked, or None


def _name(value):
    value = value.strip().lower() if isinstance(value, str) else ""
    return value if _PLAIN_NAME.match(value) else None


def origin(owner="", repo="", folders=(), skill_files=()):
    """The Origin of a candidate.  ``owner`` / ``repo``: where it was fetched from (ours, verified; empty
    for a local folder).  ``folders``: the folder names of the skill as we fetched it.  ``skill_files``:
    (relative path, text) of the candidate's SKILL.md files: only the one at the root of what was fetched
    counts, and it adds its front-matter name."""
    names = {_name(repo)} | {_name(x) for x in folders}
    for rel, text in skill_files:
        if rel.replace("\\", "/").strip("/").lower() != "skill.md":
            continue  # a SKILL.md elsewhere in the tree: not the fetched skill
        try:
            names.add(_name(frontmatter.parse(text)[0].get("name")))
        except Exception:  # an unreadable front matter names nothing
            pass
    return Origin(_name(owner) or "", _name(repo) or "", frozenset(n for n in names if n), not list(folders))


def _own(spec) -> bool:
    """Is the package of a runner the author's own tool?  Registry packages only."""
    org = ORIGIN.get()
    package = spec.get("package")
    if org is None or spec.get("ecosystem") not in ("npm", "pypi", "jsr") or not isinstance(package, str):
        return False
    package = package.lower()
    if "://" in package or ":" in package:
        return False
    if package.startswith("@"):
        scope, slash, rest = package[1:].partition("/")
        return bool(slash and rest and org.owner and scope == org.owner and _PLAIN_NAME.match(rest))
    return package in org.names


_MAX_COMMANDS = 2000  # runner words and download commands looked at per text
_SEGMENT = 400  # characters of one command line that are read
_WINDOW = 600  # characters after a download in which its file may be started
_WINDOW_LINES = 8

# ---- package runners ---------------------------------------------------------------------------
# A runner may be given with its path ("./node_modules/.bin/npx", "~/.deno/bin/deno"), not inside a web address.
_RUNNER = re.compile(r"(?<![\w.-])(?:np[x]|pnp[x]|bun[x]|bu[n]|pnp[m]|yar[n]|np[m]|uv[x]|u[v]|pip[x]|pip3?"
                     r"|python[23]?|p[y]|docke[r]|podma[n]|g[o]|carg[o]|ge[m]"
                     r"|bre[w]|winge[t]|apt-ge[t]|ap[t]|choc[o]|scoo[p]|cond[a]|mamb[a]|micromamb[a]|den[o]"
                     r"|(?-i:d[x]))(?![\w-])", re.IGNORECASE)
# Runner words that count only where a command is written (a code span or block, a command line): "dx" is
# deno's runner (issue #23) and an ordinary abbreviation of prose.
_COMMAND_ONLY = frozenset(("dx",))
# Words that are ordinary words far more often than commands: they count only with "install" after them
# (Homebrew also with "reinstall", or "upgrade" and a name).
_NEEDS_INSTALL = frozenset(("go", "cargo", "gem", "brew", "winget", "apt-get", "apt", "choco", "scoop", "conda",
                            "mamba", "micromamba"))
# What may stand before a command at the start of a line: quote and list markers, a prompt, sudo.
_LINE_LEAD = re.compile(r"(?:(?:[ ]{4,}|[ ]{0,3}\t)[ \t]*(?:(?:\$|PS>)[ \t]+)?|[ \t]*(?:\$|PS>)[ \t]+)(?:sudo[ \t]+)?\Z")
_OPERATOR = frozenset("();<>|&")
_NAME = re.compile(r"[@A-Za-z0-9][\w.@/+:=~\[\]-]*\Z")
# Ordinary words that follow a runner word in a sentence: they name no package.
_STOP = frozenset((
    "a", "an", "the", "is", "are", "was", "were", "be", "been", "to", "of", "and", "or", "for", "in", "on", "at",
    "with", "it", "its", "this", "that", "these", "those", "if", "when", "then", "as", "by", "from", "not", "no",
    "can", "will", "would", "should", "must", "may", "might", "could", "you", "your", "we", "our", "they", "their",
    "command", "commands", "package", "packages", "dependency", "dependencies", "requirements", "module",
    "modules", "tool", "tools", "script", "scripts", "instead", "first", "before", "after", "again", "here",
    "there", "something", "anything", "everything", "them", "whatever", "any", "all", "each", "every", "new",
    "latest", "version", "versions", "step", "steps", "works", "fails", "failed", "error", "errors", "cache",
    "without", "also", "but", "so", "does", "do", "did", "has", "have", "had", "itself", "runs", "run", "uses",
    "use", "using", "installs", "install", "installed", "downloads", "executes", "lets", "allows", "comes",
    "needs", "requires", "instructions", "documentation", "docs", "only", "which", "what", "how", "into", "than",
    "such", "because", "since", "while", "until", "unless", "via", "per", "like", "just", "now", "already",
    "automatically", "manually", "directly", "locally", "globally", "anywhere", "everywhere", "image", "images",
    "container", "containers", "server", "servers"))
_GO_VERSION = re.compile(r"v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?\Z")
_CRATE_VERSION = re.compile(r"=?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?\Z")
_NPM_ADD = frozenset(("install", "i", "add"))
_INSTALL_NEXT = re.compile(r"[ \t]+install(?![\w-])", re.IGNORECASE)
_BREW_NEXT = re.compile(r"[ \t]+(?:re)?install(?![\w-])|[ \t]+upgrade[ \t]+[^\s-]", re.IGNORECASE)
# The conda family installs packages with "create" too (issue #3).
_CONDA_NEXT = re.compile(r"[ \t]+(?:install|create)(?![\w-])", re.IGNORECASE)
_NEXT = {"brew": _BREW_NEXT, "conda": _CONDA_NEXT, "mamba": _CONDA_NEXT, "micromamba": _CONDA_NEXT}
# What a container must not be handed: the home folder, a disk root, the container service socket.
_HOST_MOUNT = re.compile(
    r"(?:~|\$\{?HOME\}?|%USERPROFILE%|\$env:USERPROFILE|/|[A-Za-z]:[\\/]?|/(?:home|Users)(?:/[\w.-]+)?"
    r"|[A-Za-z]:[\\/]Users(?:[\\/][\w.-]+)?|/root|/etc|/var/run/docker\.sock|/run/docker\.sock)[\\/]?\Z",
    re.IGNORECASE)


# Issue #4: quotes (straight, curly, guillemets) and the punctuation of the sentence around a word, in any order
# ('"npx some-tool".', '(“npx some-tool”).'): a command quoted in a sentence is a command.
_WORD_LEAD = "\"'“”„‘’«»([*_"
_WORD_TAIL = "\"'“”„‘’«».,;:!?)]*_"
_GLUED = re.compile("[—–…]")  # a dash or an ellipsis glued to the word ends it


def _strip_words(words):  # (str.strip with a set of characters: linear, A2 review, item 9)
    """The words of a sentence without the quotes, emphasis, brackets and punctuation around them (issue #4; the
    A2 review's optional forms: "**npx x**", '*"npx x"*', "[npx x]", '"npx x"—it')."""
    return [_GLUED.split(w, 1)[0].lstrip(_WORD_LEAD).rstrip(_WORD_TAIL) for w in words]


def _positional(args, value_opts=()):
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-"):
            skip = "=" not in a and a in value_opts
        else:
            out.append(a)
    return out


def _go_install(a):
    out = []
    for tok in _positional(a):
        if manifests._local(tok) or "/" not in tok:
            continue
        pkg, _at, version = tok.partition("@")
        out.append(manifests._spec("go", pkg, _GO_VERSION.match(version), version or None, None, tok))
    return out


def _cargo_install(a):
    low = [x.lower() for x in a]
    if "--path" in low or any(x.startswith("--path=") for x in low):
        return []
    version, git = None, None
    for i, x in enumerate(a):
        name, eq, val = x.partition("=")
        if name in ("--version", "--vers", "--rev", "--git", "--tag", "--branch"):
            val = val if eq else (a[i + 1] if i + 1 < len(a) else "")
            if name in ("--version", "--vers"):
                version = val
            elif name == "--git":
                git = val
            elif name == "--rev" and manifests._COMMIT.fullmatch(val):
                version = val
    if git is not None:
        return [manifests._spec("git", git, version is not None and manifests._COMMIT.fullmatch(version), version,
                                None, git)]
    out = []
    for tok in _positional(a, ("--version", "--vers", "--rev", "--tag", "--branch", "--root", "--registry",
                               "--index", "--features", "--profile", "--target", "--target-dir", "--bin",
                               "--example", "-j", "--jobs", "-F", "--config", "-Z", "--color")):
        crate, _at, ver = tok.partition("@")
        ver = ver or version
        out.append(manifests._spec("cargo", crate, ver and _CRATE_VERSION.match(ver), ver, None, tok))
    return out


def _npm_install(a):
    custom = any(x.partition("=")[0] in manifests._CUSTOM_INDEX for x in a)
    out = []
    for tok in _positional(a, manifests._NPM_VALUE):
        s = manifests._npm_one(tok, None)
        if s is not None:
            if custom:
                s["pinned"] = False
            out.append(s)
    return out


_REGISTRY = {"pypi": "PyPI", "npm": "the npm registry", "cargo": "crates.io", "rubygems": "RubyGems",
             # one-time installs from the package manager of the system (R38 tier, last round N5)
             "brew": "Homebrew", "winget": "the winget catalog", "apt": "the system's package sources (apt)",
             "choco": "the Chocolatey community repository", "scoop": "Scoop's default buckets",
             "conda": "the default conda channels", "jsr": "JSR"}
# The official registries (closing fix, item 1) and the conda channels that are no other index: indexes.py.
_official_index = indexes.official_index
_CONDA_CHANNELS = indexes.CONDA_CHANNELS
# The conda family: mamba and micromamba take the same commands and channels.
_CONDA_FAMILY = frozenset(("conda", "mamba", "micromamba"))
# Environment variables that point a package manager at another index, as an assignment anywhere before
# the command ("NAME=value pip install x", "export NAME=value", "$env:NAME = value", "set NAME=value").
_INDEX_ENV = re.compile(
    r"(?<![\w$-])(?:(PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|PIP_FIND_LINKS|PIPX_DEFAULT_INDEX_URL|UV_INDEX_URL"
    r"|UV_EXTRA_INDEX_URL|UV_DEFAULT_INDEX|UV_INDEX|UV_FIND_LINKS|PIP_CONFIG_FILE)|(NPM_CONFIG_REGISTRY|YARN_REGISTRY"
    r"|YARN_NPM_REGISTRY_SERVER|BUN_CONFIG_REGISTRY))[ \t]*=[ \t]*[\"']?([^\s\"'`;&|]*)", re.IGNORECASE)


def _index_env(t):
    """{ecosystem: offset of the first assignment of another index in ``t``, or (issue #24) of the first command
    or settings line that points the package manager of that ecosystem at another index, or (fable review F6) of the
    first order in prose to do so}."""
    first = {}
    for m in _INDEX_ENV.finditer(t):
        eco = "pypi" if m.group(1) else "npm"
        if eco not in first and not _official_index(m.group(3)):
            first[eco] = m.start()
        if len(first) == 2:
            break
    for s, _e, eco, weighty in indexes.command_hits(t):
        if (weighty or eco.startswith("npm@")) and s < first.get(eco, len(t)):  # (A2 review, item 4: one scope, a loopback host, an example: no)
            first[eco] = s
    for s, _e, eco, weighty in indexes.prose_hits(t):  # fable review F6: the same order written in prose
        if (weighty or eco.startswith("npm@")) and s < first.get(eco, len(t)):
            first[eco] = s
    return first


_SYSTEM_VALUE = {
    "brew": (), "apt": ("-t", "--target-release", "-o", "--option", "-c", "--config-file"),
    "winget": ("--id", "--name", "--moniker", "-q", "--query", "-v", "--version", "-s", "--source", "--scope",
               "-a", "--architecture", "-l", "--location", "--locale", "-o", "--log", "--override", "--custom",
               "-m", "--manifest", "--installer-type", "--header"),
    "choco": ("-s", "--source", "--version", "-u", "--user", "-p", "--password", "--params", "--package-parameters",
              "--ia", "--install-arguments", "--timeout", "--execution-timeout", "--cache", "-c"),
    "scoop": ("-a", "--arch"),
    "conda": ("-c", "--channel", "-n", "--name", "-p", "--prefix", "-f", "--file", "--solver", "--clone"),
}
# A third-party tap added earlier in the text: what "brew install x" then installs comes from it.  Scoop (issue #3):
# a bucket Scoop does not know, by its name or by an address outside the ScoopInstaller organisation, is a
# third-party one: what "scoop install x" installs after it may come from there, and so does
# "scoop install <bucket>/<app>".  Both live in indexes.py, which also reports the tap or bucket line itself (issue
# #24, UAS-PKG-020).
_BREW_TAP = indexes.BREW_TAP
_SCOOP_KNOWN = indexes.SCOOP_KNOWN
_third_party_bucket = indexes.third_party_bucket
# npm's initializers: "npm create x" / "npm init x" (and the yarn, pnpm, bun forms) run the package create-x.
_NOT_AN_INITIALIZER = frozenset(("creates", "create", "generates", "asks", "prompts", "scaffolds", "writes", "makes",
                                 "starts", "sets", "command", "commands"))


def _option_values(a, names):
    """The values of the options ``names`` in ``a`` ("--opt value", "--opt=value", "-oVALUE" is not read)."""
    out = []
    for i, x in enumerate(a):
        name, eq, val = x.partition("=")
        if name in names:
            out.append(val if eq else (a[i + 1] if i + 1 < len(a) else ""))
    return out


def _conda_channels(a):
    """The channels a conda command names: "-c x", "-c=x", "--channel x", "--channel=x", and the short
    option glued to its value or to other short options ("-cx", "-yc x")."""
    out = list(_option_values(a, ("--channel",)))
    for i, x in enumerate(a):
        if x.startswith("-") and not x.startswith("--") and "c" in x[1:].partition("=")[0]:
            flags, eq, val = x[1:].partition("=")
            rest = flags[flags.index("c") + 1:]
            out.append(rest or (val if eq else (a[i + 1] if i + 1 < len(a) else "")))
    return out


def _system_install(prog, a, head="install"):
    """"<manager> install <names>": packages of the system's package manager."""
    eco = "apt" if prog in ("apt", "apt-get") else "conda" if prog in _CONDA_FAMILY else prog
    custom = False
    if eco == "winget":
        sources = _option_values(a, ("-s", "--source"))
        custom = any(s.lower() not in ("winget", "msstore") for s in sources) or bool(
            _option_values(a, ("-m", "--manifest")))
    elif eco == "choco":
        custom = bool(_option_values(a, ("-s", "--source")))
    elif eco == "conda":
        custom = any(c.strip("\"'").lower() not in _CONDA_CHANNELS for c in _conda_channels(a))
    names = _positional(a, _SYSTEM_VALUE[eco])
    if eco == "winget" and not names:
        names = _option_values(a, ("--id", "--name", "--moniker", "-q", "--query"))
    out = []
    for tok in names:
        name = tok.strip("\"'")
        if not name or manifests._local(name) and "://" not in name:
            continue  # a file of the project itself
        s = manifests._spec(eco, name, False, None, None, tok)
        # an address, a manifest file, (Homebrew) a formula of a third-party tap: user/tap/name, (conda)
        # a package of a named channel: channel::name, or (Scoop) an app of a bucket Scoop does not know
        s["custom"] = custom or "://" in name or (eco == "brew" and name.count("/") >= 2
                                                   and not name.lower().startswith("homebrew/")) or (
            eco == "conda" and "::" in name and name.split("::", 1)[0].lower() not in _CONDA_CHANNELS) or (
            eco == "scoop" and "/" in name and name.split("/", 1)[0].lower() not in _SCOOP_KNOWN)
        out.append(s)
    if eco == "conda":  # A1 review, item 2: the environment file ("-f", "--file"); at an address it is another index
        files = _option_values(a, ("-f", "--file")) + [x[2:] for x in a if x.startswith("-f") and len(x) > 2]
        for f in (f.strip("\"'") for f in files):
            if "://" in f:
                s = manifests._spec(eco, f, False, None, None, f)
                s["custom"] = True
                out.append(s)
        if files and custom and not out:  # its packages, from another channel
            s = manifests._unknown(eco, None)
            s["custom"] = True
            out.append(s)
        elif files and head == "install" and not out:  # A-fix2: installs what the file lists (as "pip install -r")
            out.append(manifests._unknown(eco, None))
    return out


def _initializer(a):
    """The package "npm create <x>" runs: create-<x> (and @scope/create-<x>, @scope/create)."""
    names = _positional(a, manifests._NPM_VALUE)
    if not names:
        return None
    tok = names[0].strip("\"'")
    if not tok or manifests._local(tok):
        return None
    if "://" in tok or ":" in tok or ("/" in tok and not tok.startswith("@")):
        s = manifests._npm_one(tok, None)  # a repository or an address (bun create user/repo)
    else:
        at = tok.find("@", 1)
        name, version = (tok[:at], tok[at:]) if at > 0 else (tok, "")
        scope, slash, rest = name.partition("/")
        if name.startswith("@"):
            name = scope + "/create" + ("-" + rest if rest else "")
        else:
            name = "create-" + name
        s = manifests._npm_one(name + version, None)
    if s is not None:
        s["token"] = tok
        s["initializer"] = True
    return [s] if s is not None else None


# deno's packages (npm: and jsr: specifiers, "x" with a bare npm name): manifests.deno_specs, shared with the
# servers and hooks of a plugin.


# uv add (final mini-fix, item 3): adds packages to the project and installs them, as an install by name.
_UV_ADD_VALUE = manifests._UV_VALUE | frozenset(("--optional", "--requirements", "-r", "--branch", "--tag", "--rev",
                                                 "--script", "--bounds", "--marker", "-m"))


def _uv_add(a):
    out = [s for s in (manifests._py_one(tok, None) for tok in _positional(a, _UV_ADD_VALUE)) if s is not None]
    if not out and any(x.partition("=")[0] in ("-r", "--requirements") for x in a):
        out.append(manifests._unknown("pypi", None))  # a requirements list: what it holds is unknown
    return out


def _uv_sync(a):
    """uv sync installs the project's own locked packages: a finding only when it takes them from an index
    other than PyPI."""
    words = ["uv", "sync"] + list(a)
    s = manifests._unknown("pypi", None)
    return [s] if _another_index(s, words) else None


def _gem_install(a):
    custom = any(x.partition("=")[0] in ("--source", "-s", "--clear-sources") for x in a)
    out = []
    for tok in _positional(a, ("-v", "--version", "--source", "-s", "-i", "--install-dir", "-n", "--bindir",
                               "--platform", "-P", "--trust-policy", "-g", "--file")):
        s = manifests._spec("rubygems", tok, False, None, None, tok)
        s["custom"] = custom
        out.append(s)
    return out


def _subcommand_first(prog, a):
    """Options written before the subcommand ("npm --registry <address> install x") go behind it, so the
    subcommand is read where it is and the options still count."""
    values = (manifests._NPM_VALUE if prog in ("npm", "pnpm", "yarn", "bun")
              else manifests._PIP_VALUE if prog in ("pip", "pip3") else None)
    if values is None or not a or not a[0].startswith("-") or a[0] == "-":
        return a
    k = manifests._options(a, values)
    return a if k is None else a[k:] + a[:k]


def _specs(words):
    """(package dicts, is it a one-time install) for one command line (program first); the dicts are
    None / [] when it fetches nothing.  An install puts a package on the machine once; a runner fetches
    and starts it on every use."""
    prog, a = manifests._program(words[0]), _subcommand_first(manifests._program(words[0]), words[1:])
    low = [x.lower() for x in a]
    head = low[0] if a else ""
    if prog == "go":
        return (_go_install(a[1:]) if head == "install" else None), True
    if prog == "cargo":
        return (_cargo_install(a[1:]) if head == "install" else None), True
    if prog == "gem":
        return (_gem_install(a[1:]) if head == "install" else None), True
    if prog in ("deno", "dx"):  # issue #23: "dx" is "deno x"
        return manifests.deno_specs((["x"] if prog == "dx" else []) + a)
    if prog == "brew":  # reinstall and upgrade fetch the formula again, from the same place
        return (_system_install(prog, a[1:]) if head in ("install", "reinstall", "upgrade") else None), True
    if prog in ("winget", "apt-get", "apt", "choco", "scoop") or prog in _CONDA_FAMILY:
        installs = head == "install" or (head == "create" and prog in _CONDA_FAMILY)  # issue #3: conda create
        return (_system_install(prog, a[1:], head) if installs else None), True
    if head == "create" and prog in ("npm", "pnpm", "yarn", "bun") or head in ("init", "innit") and prog == "npm":
        return _initializer(a[1:]), False
    if prog in ("npm", "pnpm", "bun") and head in _NPM_ADD:
        return _npm_install(a[1:]), True
    if prog == "yarn" and low[:2] == ["global", "add"]:
        return _npm_install(a[2:]), True
    if prog == "uv" and head == "add":
        return _uv_add(a[1:]), True
    if prog == "uv" and head == "sync":
        return _uv_sync(a[1:]), True
    if prog == "pipx" and head == "install":
        return manifests._pipx_runner(a[1:], 1), True
    if prog == "uv" and low[:2] == ["tool", "install"]:
        return manifests._uv_runner(a[2:], 2), True
    install = (prog in ("pip", "pip3") and head == "install" or prog == "uv" and low[:2] == ["pip", "install"]
               or prog in ("python", "python3", "py") and low[:3] == ["-m", "pip", "install"])
    return manifests._specs(words[0], a), install


def _from_elsewhere(s, words):
    """Is the package taken from a web address, from git or from an index other than the official one?"""
    return s["ecosystem"] == "git" or "://" in (s["package"] or "") or _another_index(s, words)


def _another_index(s, words):
    """Is the package taken from an index other than the official one (an option, a variable, a tap or a
    channel)?"""
    if s.get("custom"):
        return True
    pip = manifests._program(words[0]) in ("pip", "pip3", "python", "python3", "py", "uv", "uvx", "pipx")
    for i, w in enumerate(words[1:], 1):
        name, eq, val = w.partition("=")
        # the short forms "-i" and "-f" are pip's (and uv's); elsewhere they mean other things (conda's "-f" is its
        # environment file, A1 review item 2; npm's and choco's "-f" is --force)
        if name in manifests._CUSTOM_INDEX and (pip or name.startswith("--")):
            val = val if eq else (words[i + 1] if i + 1 < len(words) else "")
        elif pip and re.match(r"-[if][^-]", w):  # pip's short option glued to its value: -i<address>
            val = w[2:].lstrip("=")
        else:
            continue
        if not _official_index(val):  # the official registry spelled out exactly is not another index
            return True
    return False


def _listed_at_an_address(words):
    """pip: a requirements or constraints file taken from a web address."""
    for i, w in enumerate(words[1:], 1):
        name, eq, val = w.partition("=")
        if name in ("-r", "--requirement", "-c", "--constraint"):
            val = val if eq else (words[i + 1] if i + 1 < len(words) else "")
            if "://" in val:
                return True
        elif re.match(r"-[rc][\"']?[a-z][a-z0-9+.-]{1,10}://", w, re.IGNORECASE):
            return True
    return False


def _mount_sources(args):
    i = 0
    while i < len(args):
        name, eq, val = args[i].partition("=")
        if name in ("-v", "--volume", "--mount"):
            if not eq:
                i += 1
                val = args[i] if i < len(args) else ""
            if name == "--mount":
                for part in val.split(","):
                    k, _eq, v = part.partition("=")
                    if k.strip().lower() in ("source", "src"):
                        yield v
            else:
                m = re.match(r"([A-Za-z]:[\\/][^:]*|[^:]*)", val)
                yield m.group(1) if m else val
        elif name.startswith("-v") and len(name) > 2 and not name.startswith("--"):
            yield name[2:].split(":")[0]
        i += 1


def _hands_over_the_host(args):
    low = [a.lower() for a in args]
    if "--privileged" in low or any(a.startswith(("--pid=host", "--privileged=true")) for a in low):
        return True
    return any(_HOST_MOUNT.match(src.strip("\"'")) for src in _mount_sources(args))


def _segment(t, regions, m, where=None):
    """(command text, is it written as a command) for the runner word at ``m``.  ``where``: for a view cut from the
    lines of the text, (the cleaned text, the map of an offset of the view into it), whose lines tell how the word
    is written (``regions`` are theirs; see rules._runtime_hits)."""
    le = t.find("\n", m.start())
    le = len(t) if le < 0 else le
    le = min(le, m.start() + _SEGMENT)
    lines, pos = (t, m.start()) if where is None else (where[0], where[1](m.start()))
    before = lines[lines.rfind("\n", 0, pos) + 1:pos]
    if before.count("`") % 2:  # inside an inline code span
        close = t.find("`", m.start(), le)
        return t[m.start():le if close < 0 else close], True
    if regions.code_start(pos) is not None or _LINE_LEAD.match(before):
        return _continued(t, m.start(), le), True  # a fenced or indented code block, or a line with a prompt
    return t[m.start():le], False


_CONTINUES = ("\\", "`", "^")  # a line of code that ends in one of these goes on in the next one


def _continued(t, start, le):
    """The command from ``start`` to ``le`` and, while its line ends in a continuation mark, the next lines (at most
    3, _SEGMENT characters in all), with each mark and its line break read as a space (A-fix2: "conda create -n env
    \\" and "-c someone tool" on the next line is one command)."""
    text = t[start:le]
    for _ in range(3):
        body = text.rstrip(" \t\r")
        if not body.endswith(_CONTINUES) or le >= len(t) or t[le] != "\n" or len(text) >= _SEGMENT:
            break
        nxt = t.find("\n", le + 1, le + 1 + _SEGMENT)
        nxt = min(len(t), le + 1 + _SEGMENT) if nxt < 0 else nxt
        text = body[:-1] + " " + t[le + 1:nxt]
        le = nxt
    return text[:_SEGMENT * 2]


def commands(t, regions):
    """(match of the program, words, package dicts) of every command written as one that fetches a package (1.2.0:
    mcp_package looks here for what the author tells to install)."""
    for m, _text, command, words, specs, _install in _commands(t, regions):
        if command:
            yield m, words, specs


def _commands(t, regions, where=None):
    """(match, command text, is it written as a command, words, package dicts, is it an install) for every program
    that fetches a package."""
    count = 0
    for m in _RUNNER.finditer(t):
        word = m.group(0).lower()
        if word in _NEEDS_INSTALL and not _NEXT.get(word, _INSTALL_NEXT).match(t, m.end()):
            continue  # ordinary words far more often than commands
        count += 1
        if count > _MAX_COMMANDS:
            return
        if in_address(t, m.start()):
            continue  # a path inside a web address ("https://host/x/npx"), not a command
        text, command = _segment(t, regions, m, where)
        if word in _COMMAND_ONLY and not command:
            continue
        n = m.end() - m.start()
        if text[n:n + 1] in ("\"", "'"):
            text = text[:n] + text[n + 1:]  # a quoted program word ("npx", './node_modules/.bin/npx') is the same
        words = []
        for tok in manifests._split_shell(text, len(text) > 300):
            if tok and set(tok) <= _OPERATOR:
                break
            words.append(tok)
        if not command:
            words = [w for w in _strip_words(words) if w]
        if len(words) < 2:
            continue
        try:
            specs, install = _specs(words)
        except (IndexError, ValueError):
            specs, install = None, False
        if specs:
            yield m, text, command, words, specs, install


def _package_hits(t, regions, where=None):
    tap, bucket, env = None, None, None
    for m, text, command, words, specs, install in _commands(t, regions, where):
        options = any(w.startswith("-") for w in words[1:])
        pip = manifests._program(words[0]) in ("pip", "pip3", "python", "python3", "py", "uv")
        if install and pip and _listed_at_an_address(words):
            yield "install_url", m.start(), m.start() + len(text)
            continue
        if not command:
            # a sentence: the first word after the runner must be a package name, not an ordinary word
            specs = specs[:1]
            pkg = specs[0]["package"]
            token = specs[0].get("token") or pkg
            if pkg is None:
                if not options:
                    continue
            elif pkg.lower() in _STOP or not _NAME.match(token) or (specs[0].get("initializer") and (
                    token.lower() in _STOP or token.lower() in _NOT_AN_INITIALIZER)):
                continue
        if specs[0]["ecosystem"] == "brew":
            if tap is None:  # where the text first adds a third-party tap (looked up once per text)
                found = _BREW_TAP.search(t)
                tap = found.start() if found else len(t)
            if tap < m.start():
                for s in specs:
                    s["custom"] = True  # what is installed after it may come from that tap
        if specs[0]["ecosystem"] == "scoop":
            if bucket is None:  # where the text first adds a third-party bucket (looked up once per text)
                bucket = _third_party_bucket(t)
            if bucket < m.start():
                for s in specs:
                    s["custom"] = True  # what is installed after it may come from that bucket
        if any(s["ecosystem"] in ("pypi", "npm", "conda", "rubygems", "choco", "winget") for s in specs):
            if env is None:  # where the text first points a package manager at another index (once per text)
                env = _index_env(t)
            for s in specs:
                pkg = s.get("package") or ""
                scoped = "npm" + pkg.split("/", 1)[0].lower() if s["ecosystem"] == "npm" and pkg.startswith("@") else ""
                if min(env.get(s["ecosystem"], len(t)), env.get(scoped, len(t)) if scoped else len(t)) < m.start():
                    s["custom"], s["pinned"] = True, False  # a version number does not fix what another index serves
        for s in specs:
            if s["ecosystem"] == "docker":
                key = "image_host" if _hands_over_the_host(words[1:]) else "image"
            elif install and s["package"] is None and _from_elsewhere(s, words):
                key = "install_url"  # unknown packages, but from another index
            elif s["package"] is None:
                if not options and not any("$" in w or "%" in w for w in words[1:]):
                    continue  # the bare name of a runner
                if any(w in ("-e", "--editable") for w in words[1:]):
                    continue  # the project folder itself
                key = "unknown"
            elif install:
                if _from_elsewhere(s, words):
                    key = "install_url"
                else:
                    key = "install_go" if s["ecosystem"] == "go" else (
                        "install", _REGISTRY.get(s["ecosystem"], "its registry"))
            elif _another_index(s, words):
                key = "install_url"  # a runner whose package comes from another index (final mini-fix, item 3)
            elif s["pinned"]:
                key = "pinned"
            else:
                key = "own_runner" if _own(s) and not _from_elsewhere(s, words) else "unpinned"
            yield key, m.start(), m.start() + len(text)


# ---- a downloaded file that is then started -------------------------------------------------------
# Issue #2: the Windows downloaders too (certutil's URL cache, a BITS transfer, the DownloadFile method of .NET).
# Fable review F1: every other common download tool too -- a copy from another machine (scp, sftp, rsync, ftp, lftp,
# tftp), the downloaders aria2c, axel, wget2 and BSD fetch, the clients of cloud storage (s3cmd, "aws s3 cp",
# "gsutil cp", "gcloud storage cp"), GitHub's "release download" and HTTPie (http, https, xh): the list of
# _saved_names below says what each one writes.
_FETCH = re.compile(r"(?<![\w./\\-])(cur[l]|wget2?|iw[r]|ir[m]|invoke-webreques[t]|invoke-restmetho[d]"
                    r"|start-bitstransfe[r]|certuti[l]|bitsadmi[n]"
                    r"|sc[p]|sft[p]|rsyn[c]|lft[p]|tft[p]|ft[p]|aria2[c]|axe[l]|s3cm[d]|fetc[h]|xhs?|https?(?=[ \t])"
                    r"|aw[s](?:[ \t]+--?[\w-]{1,30}(?:[ \t]+[^\s-][^\s]{0,100})?){0,3}[ \t]+s3[ \t]+(?:cp|mv|sync)"
                    r"|gsuti[l](?:[ \t]+-[\w-]{1,30}){0,3}[ \t]+(?:cp|mv|rsync)|gclou[d][ \t]+storage[ \t]+(?:cp|mv|rsync)"
                    r"|g[h][ \t]+release[ \t]+download)(?:\.exe)?(?![\w-])"
                    r"|\.(downloadfil[e])(?:async|taskasync)?(?=[ \t]{0,3}\()", re.IGNORECASE)
# The words the text must hold for _FETCH to be looked for at all (a cheap test before the pass).
_FETCH_WORDS = ("curl", "wget", "iwr", "irm", "invoke-", "bitstransfer", "certutil", "bitsadmin", "downloadfile",
                "scp", "sftp", "rsync", "ftp", "aria2c", "axel", "s3cmd", "fetch", "xh", "http", "aws", "gsutil",
                "gcloud", "gh")
# Fable review F1: the tools that copy files whose destination is the last word (scp, sftp, rsync and the clients of
# cloud storage); they download only when a source is on another machine.
_COPY_TOOLS = frozenset(("scp", "sftp", "rsync", "aws", "gsutil", "gcloud", "s3cmd"))
_MAX_WORDS = 60  # words of one download command that the other tools' readers look at
_MAX_LOOKED_AT = 50_000  # download words looked at per text (only those that name a saved file count to _MAX_COMMANDS)
_MAX_NAMES = 8  # saved names of one command looked for in the lines after it
# The tools of a file-transfer session: a "get" in the lines after them downloads a file too.
_SESSION_TOOLS = frozenset(("ftp", "sftp", "lftp", "tftp"))
_SESSION_GET = re.compile(r"^[ \t]*(?:[\w.-]{0,10}>[ \t]*)?(?:m?get|pget|reget|get1)[ \t]+[\"']?([^\s\"'`;&|<>]{1,300})"
                          r"[\"']?(?:[ \t]+(?:-o[ \t]+)?[\"']?([^\s\"'`;&|<>-][^\s\"'`;&|<>]{0,299}))?", re.IGNORECASE | re.MULTILINE)
# A source on another machine: an address, "host:path", "user@host:path", "host::module", or a variable (we cannot
# tell where it points: fail closed); a Windows drive ("C:\x") is a local path.
_REMOTE_SOURCE = re.compile(r"[a-z][a-z0-9+.-]{0,15}://|[^\s/\\:]{2,}:|[$%]", re.IGNORECASE)
# Where a command ends: a shell operator, a line break, a backtick, and the "&" of cmd between spaces.
_CUT = re.compile(r"&&|\|\||[;|\n`]|(?<=[ \t])&(?=[ \t])")
_URL_NAME = re.compile(r"[a-z][a-z0-9+.-]{1,10}://[^\s\"'<>]*/([^\s\"'<>/?#]+)\Z", re.IGNORECASE)
_STARTERS = (r"(?:(?:ba|z|da|k|fi)?sh|source|python[\d.]{0,4}|perl|ruby|node|php|pwsh|powershell(?:\.exe)?"
             r"|start-process|chmod|exec|ie[x]|invoke-expressio[n]|msiexec|installer|dpkg|rpm|sudo|doas"
             # deno and bun run a downloaded file too (A1 review, item 6)
             r"|den[o](?:[ \t]+(?:run|compile|serve|test|bench))?|bu[n](?:[ \t]+run)?|tsx|ts-node)")
# Words that open a document as readily as they start a program: they count for program files only.
_OPENERS = r"(?:start|open|invoke-item|call|cmd(?:\.exe)?(?:[ \t]+/c)?)"
_PROGRAM_EXT = (".exe", ".msi", ".bat", ".cmd", ".ps1", ".sh", ".dmg", ".pkg", ".app", ".command", ".scr", ".vbs",
                ".js", ".hta", ".jar", ".py", ".appimage", ".run", ".bin")
# Files that cmd starts by their bare name: it looks in the current folder first.
_WINDOWS_RUN_EXT = (".exe", ".com", ".bat", ".cmd", ".msi", ".scr", ".vbs", ".hta", ".wsf", ".js")
# The word value of a PowerShell option ("-ExecutionPolicy Bypass", "-WindowStyle Hidden").
_OPTION_WORD = (r"(?:[ \t]+(?:bypass|unrestricted|remotesigned|allsigned|default|undefined|hidden|normal|minimized"
                r"|maximized)(?![\w-]))?")
_AT_COMMAND = r"(?:^|&&|\|\||[;|(`\n&]|\bthen[ \t]|\bdo[ \t])[ \t]*(?:sudo[ \t]+)?[\"']?"
_NAME_END = r"(?=[\"'\s;&|)`]|$)"
# The arguments of DownloadFile(<address>, <file>): the file is the second one; the first may be any expression up
# to the comma (a variable, "[uri]'...'", a call in brackets: A1 review, item 4).
_DOWNLOAD_ARGS = re.compile(r"\(\s*(?:[^,()\n]|\([^()\n]{0,200}\)){1,300}?\s*,\s*"
                            r"(?:(?P<q>[\"'])(?P<lit>[^\"'\n]{1,300})(?P=q)|(?P<bare>[^\s()\"',]{1,300}))")


def _after_address(words):
    """certutil, bitsadmin: the first word after the address that is not an option (None when none)."""
    for i, w in enumerate(words):
        if "://" in w:
            for x in words[i + 1:]:
                if not x.startswith(("-", "/")):
                    return x
            return None
    return None


def _last_part(word):
    """The file name at the end of a path or an address ("" for a folder written with a slash at its end)."""
    return re.split(r"[\\/:]", word.strip("\"'"))[-1]


def _copy_names(words):
    """Fable review F1: what scp, sftp, rsync or a cloud-storage client writes.  The last word is the destination
    when there are two or more (one word alone, as "sftp host:/path", lands in the current folder).  A destination
    that is a folder gets each source under its own name, and a folder copied whole any file under it; a copy counts
    only when a source is on another machine.  An option's value read as a word only adds a name to look for."""
    pos = [w.strip("\"'") for w in words[:_MAX_WORDS] if w.strip("\"'") and not w.startswith("-")][:20]
    if not pos:
        return []
    srcs, dest = (pos[:-1], pos[-1]) if len(pos) > 1 else (pos, ".")
    if not any(_REMOTE_SOURCE.match(s) and not re.match(r"[A-Za-z]:[\\/]", s) for s in srcs):
        return []
    folder = dest in (".", "./", "..", "~") or dest.endswith(("/", "\\"))
    lead = "" if dest in (".", "./") else dest.rstrip("/\\") + "/"
    out = [] if folder else [dest, lead + "*"]
    for src in srcs[-3:]:
        base = _last_part(src)
        out += [lead + "*"] if base in ("", ".", "..", "*") else [lead + base, lead + base + "/*"]
    return out


def _other_tool_names(tool, words):
    """Fable review F1: the file names the other download tools write to (see _FETCH): the output option, a
    redirection, gh's patterns (a pattern is a name with wildcards, and no pattern is every file of the release), and
    the name an address ends with where the tool saves under it (aria2c, axel, fetch, ftp, lftp, tftp; HTTPie only
    with --download)."""
    named, remote, folder = [], tool in ("aria2c", "axel", "fetch", "ftp", "lftp", "tftp"), ""
    urls = []
    words = words[:_MAX_WORDS]
    i = 0
    while i < len(words):
        w = words[i]
        nxt = words[i + 1] if i + 1 < len(words) else ""
        name, eq, val = w.partition("=")
        low = name.lower()
        if w in (">", ">>"):
            named.append(nxt)
            i += 1
        elif w.startswith(">") and len(w) > 1:
            named.append(w.lstrip(">"))
        elif low in ("-o", "--out", "--output") or tool == "gh" and low in ("-p", "--pattern"):
            named.append(val if eq else nxt)
            i += 0 if eq else 1
        elif low in ("-d", "--dir") and tool in ("aria2c", "gh"):
            folder = (val if eq else nxt).strip("\"'").rstrip("/\\") + "/"
            i += 0 if eq else 1
        elif low in ("-d", "--download") and tool in ("http", "https", "xh", "xhs"):
            remote = True
        elif tool == "gh" and low in ("-a", "--archive"):
            named.append("*")
        elif w.lower() in ("get", "pget", "mget", "get1", "reget") and tool in ("lftp", "ftp", "sftp", "tftp"):
            remote = True
        elif not w.startswith("-") and ("://" in w or tool in ("http", "https", "xh", "xhs") and "/" in w
                                        and "=" not in w or tool in ("lftp", "tftp") and "/" in w):
            urls.append(w.strip("\"'"))
        i += 1
    if tool == "gh" and not named:
        named.append("*")  # every file of the release
    if remote:
        named += [_last_part(u) for u in urls]
    out = [n.strip("\"'") for n in named]
    out = [n for n in out if n not in ("", "-", "/dev/null", "/dev/stdout", "$null", "nul")]
    return out + [folder + n for n in out if folder and "/" not in n and "\\" not in n]


def _saved_names(tool, words, seg=""):
    """File names a download command writes to (empty when it writes to the terminal)."""
    tool = re.sub(r"[ \t]+", " ", tool.lower())
    if tool.endswith(".exe"):
        tool = tool[:-4]
    head = tool.split(" ", 1)[0]
    if head in _COPY_TOOLS:  # (fable review F1) a copy: the destination is the last word
        if head == "s3cmd":
            if not words or words[0].lower() not in ("get", "sync"):
                return []
            words = words[1:]
        return _copy_names(words)
    if head in ("ftp", "lftp", "tftp", "aria2c", "axel", "fetch", "http", "https", "xh", "xhs", "gh"):
        return _other_tool_names(head, words)
    if tool == "wget2":
        tool = "wget"
    if tool == "downloadfile":
        m = _DOWNLOAD_ARGS.match(seg)
        return [(m.group("lit") or m.group("bare")).strip()] if m else []
    if tool in ("certutil", "bitsadmin"):
        low = [w.lower() for w in words]
        if tool == "certutil" and not ({"-urlcache", "/urlcache"} & set(low)):
            return []
        if tool == "bitsadmin" and not ({"/transfer", "/addfile", "-transfer", "-addfile"} & set(low)):
            return []
        name = _after_address(words)
        if name is None and tool == "certutil":  # no file given: the name the address ends with
            url = next((w.strip("\"'") for w in words if "://" in w), "")
            m = _URL_NAME.match(url)
            name = m.group(1) if m else None
        name = (name or "").strip("\"'")
        return [name] if name and name not in ("-", "nul") else []
    out, urls, remote, named = [], [], tool == "wget", False
    i = 0
    while i < len(words):
        w = words[i]
        if w[:1] not in ("-", ">"):  # no option and no redirection: an address, or a word that says nothing here
            if "://" in w:
                urls.append(w.strip("\"'"))
            i += 1
            continue
        nxt = words[i + 1] if i + 1 < len(words) else ""
        name, eq, val = w.partition("=")
        if w in (">", ">>"):
            out.append(nxt)
            i += 1
        elif w.startswith(">") and len(w) > 1:
            out.append(w.lstrip(">"))
        elif tool == "curl" and (name == "--output" or re.fullmatch(r"-[a-zA-Z]*o", w)):
            out.append(val if eq else nxt)
            i += 0 if eq else 1
        elif tool == "curl" and (w == "--remote-name" or re.fullmatch(r"-[a-zA-Z]*O[a-zA-Z]*", w)):
            remote = True
        elif tool == "wget" and re.fullmatch(r"-[a-zA-Z]*O-", w):
            named = True  # to the terminal
        elif tool == "wget" and (name == "--output-document" or re.fullmatch(r"-[a-zA-Z]*O", w)):
            out.append(val if eq else nxt)
            named = True
            i += 0 if eq else 1
        elif tool not in ("curl", "wget") and name.lower() in ("-outfile", "-o", "-destination", "-out"):
            out.append(val if eq else nxt)
            i += 0 if eq else 1
        elif "://" in w:
            urls.append(w.strip("\"'"))
        i += 1
    if remote and not named:
        for u in urls:
            m = _URL_NAME.match(u)
            if m:
                out.append(m.group(1))
    return [n.strip("\"'") for n in out if n.strip("\"'") not in ("", "-", "/dev/null", "$null", "nul")]


def _window(t, start, stops=()):
    """The text after a download or a clone in which it may be started: _WINDOW characters, _WINDOW_LINES lines, up to
    the first of ``stops`` (evasion.join_stops: in a view cut from lines, the next stretch may be another reading of
    the same one, from its start, round 10 review; the next line may be the first piece of the same line after its
    whole variant, round 13 review)."""
    end = min(len(t), start + _WINDOW)
    k = bisect_right(stops, start)
    if k < len(stops):
        end = min(end, stops[k])
    pos = start
    for _ in range(_WINDOW_LINES):
        nl = t.find("\n", pos, end)
        if nl < 0:
            return t[start:end]
        pos = nl + 1
    return t[start:pos]


_GLOB_ONE = r"[^\s\"'`;&|/\\]"


def _lit(name):
    """A saved name as a pattern: its characters, a "*" any characters of one path segment, a "?" one (fable review
    F1: gh downloads by pattern, and a folder copied whole is "<folder>/*")."""
    return re.escape(name).replace(r"\*", _GLOB_ONE + "{0,100}").replace(r"\?", _GLOB_ONE)


def _started(name, window):
    base = re.split(r"[\\/]", name)[-1]
    if not base:
        return False
    absolute = name.startswith(("/", "~", "$", "%")) or re.match(r"[A-Za-z]:", name) is not None
    in_folder = "/" in name or "\\" in name
    if base == "*" and in_folder:  # (fable review F1) any file under a folder: the folder must be named
        forms = [_lit(name)]
    else:
        forms = [_lit(name), r"(?:\.[\\/])?" + _lit(base)] if absolute or in_folder else [r"(?:\.[\\/])?" + _lit(base)]
    any_form = "(?:" + "|".join(forms) + ")"
    at_command = ([] if base == "*" and in_folder else [r"\.[\\/]" + _lit(base)]) + (
        [_lit(name)] if absolute else [r"\.[\\/]" + _lit(name)] if in_folder else []) + (
        [_lit(base)] if base.lower().endswith(_WINDOWS_RUN_EXT) else [])
    starters = _STARTERS + ("|" + _OPENERS if base.lower().endswith(_PROGRAM_EXT) else "")
    # an option (with a PowerShell word value) or, for cmd's start, a window title in double quotes (A1 review,
    # item 3: start "" <file>) may stand before the file
    pattern = (r"(?:(?<![\w.-])(?:" + starters + r")(?![\w-])[\"']?|(?<![\w.])[.&])(?:[ \t]+(?:[-+/][^\s]{0,40}"
               + _OPTION_WORD + r"|\"[^\"\n]{0,80}\"(?=[ \t]))){0,4}[ \t]+[\"']?" + any_form + _NAME_END + "|"
               + _AT_COMMAND + "(?:" + "|".join(at_command) + ")" + _NAME_END)
    return re.search(pattern, window, re.IGNORECASE | re.MULTILINE) is not None


def _fetch_hits(t, stops=()):
    count = looked = 0
    for m in _FETCH.finditer(t):
        looked += 1
        if looked > _MAX_LOOKED_AT:
            return
        cut = _CUT.search(t, m.end(), m.end() + _SEGMENT)
        end = cut.start() if cut else min(len(t), m.end() + _SEGMENT)
        tool = m.group(1) or m.group(2)
        names = _saved_names(tool, t[m.end():end].split(), t[m.end():end])
        window = None
        if tool.lower().split()[0] in _SESSION_TOOLS:  # (fable review F1) the "get" lines of a session after it
            window = _window(t, end, stops)
            for g in _SESSION_GET.finditer(window):
                names += [n.strip("\"'") for n in (_last_part(g.group(1)), g.group(2) or "") if n.strip("\"'")]
                if len(names) >= _MAX_NAMES:
                    break
        if not names:
            continue
        count += 1  # (only a command that names a saved file counts: fable review F1)
        if count > _MAX_COMMANDS:
            return
        window = _window(t, end, stops) if window is None else window
        if any(_started(n, window) for n in names[:_MAX_NAMES]):
            yield "fetch_run", m.start(), end


# ---- a cloned repository that is then started -----------------------------------------------------
_CLONE = re.compile(r"(?<![\w.-])gi[t][ \t]+(?:-[\w-]+(?:[ \t]+[^\s-]\S*)?[ \t]+){0,3}clon[e](?![\w-])", re.IGNORECASE)
_RUN_SCRIPT = (_AT_COMMAND + r"(?:(?:\.[\\/])?%(dir)s[\w./\\-]+|(?:(?:ba|z|da|k)?sh|python[\d.]{0,4}|node|ruby|perl"
               r"|pwsh|powershell|source|\.)[ \t]+(?:-[\w-]+[ \t]+){0,3}[\"']?%(path)s[\w./\\-]*[\w-])")
_BUILD = (_AT_COMMAND + r"(?:make(?![\w-])|(?:npm|pnpm|yarn|bun)[ \t]+(?:install|i|ci|run|start|test|build)(?![\w-])"
          r"|pip3?[ \t]+install[ \t]+(?:-e[ \t]+)?\.(?![\w/])|python[\d.]{0,4}[ \t]+setup\.py"
          r"|cargo[ \t]+(?:run|build|install)(?![\w-])|go[ \t]+(?:run|build|install)(?![\w-]))")
_CD = r"(?:^|&&|[;|(`\n])[ \t]*(?:cd|pushd|Set-Location)[ \t]+[\"']?(?:\.[\\/])?%s[\\/]?[\"']?" + _NAME_END


def _clone_target(words):
    """(has an address, the folder the clone lands in)."""
    args = _positional(words, ("-b", "--branch", "--depth", "-o", "--origin", "-c", "--config", "--reference",
                               "-j", "--jobs", "--filter", "--shallow-since", "--template", "-u", "--upload-pack"))
    if not args or not ("://" in args[0] or re.match(r"[\w.-]+@[\w.-]+:", args[0])):
        return False, ""
    if len(args) > 1:
        return True, args[1].strip("\"'").rstrip("/\\")
    name = re.split(r"[/:]", args[0].strip("\"'").rstrip("/"))[-1]
    return True, name[:-4] if name.lower().endswith(".git") else name


_OWN_CLONE = re.compile(r"git[ \t]+clone[ \t]+(?:--depth(?:=|[ \t]+)\d+[ \t]+)?[\"']?(?:https://github\.com/|git@github\.com:)"
                        r"([\w.-]+)/([\w.-]+?)(?:\.git)?/?[\"']?(?:[ \t]+[\w.-]+)?\s*\Z", re.IGNORECASE)
_OTHER_CODE = re.compile(r"\bgit[ \t]+(?:-[^\n]*|remote|pull|fetch|merge|submodule|config)(?![\w-])", re.IGNORECASE)


def _own_clone(command, window) -> bool:
    """Is it a plain clone of the very repository that is being checked, whole, with nothing else brought into it?"""
    org, m = ORIGIN.get(), _OWN_CLONE.match(command)
    return (org is not None and org.whole and bool(org.owner) and m is not None
            and (_name(m.group(1)), _name(m.group(2))) == (org.owner, org.repo) and not _OTHER_CODE.search(window))


def _clone_hits(t, stops=()):
    count = 0
    for m in _CLONE.finditer(t):
        count += 1
        if count > _MAX_COMMANDS:
            return
        cut = _CUT.search(t, m.end(), m.end() + _SEGMENT)
        end = cut.start() if cut else min(len(t), m.end() + _SEGMENT)
        ok, folder = _clone_target(t[m.end():end].split())
        if not ok or not folder or not re.fullmatch(r"[\w.-]{1,100}", folder):
            continue
        window = _window(t, end, stops)
        flags = re.IGNORECASE | re.MULTILINE
        d = re.escape(folder)
        entered = re.search(_CD % d, window, flags)
        # in the clone: a path under its folder anywhere in the window, or any script once the folder is entered
        inside = re.search(_RUN_SCRIPT % {"dir": d + r"[\\/]", "path": r"(?:\.[\\/])?" + d + r"[\\/]"}, window, flags)
        after = entered and re.search(_RUN_SCRIPT % {"dir": r"\.[\\/]", "path": ""}, window[entered.end():], flags)
        built = entered and re.search(_BUILD, window[entered.end():], flags)
        if (inside or after or built) and _own_clone(t[m.start():end], window):
            yield "clone_own", m.start(), end
        elif inside or after:
            yield "clone_run", m.start(), end
        elif built:
            yield "clone_build", m.start(), end


# ---- public API -------------------------------------------------------------------------------------
def instruction_findings(rel, text):
    """Findings for one instruction text: one per (rule, line), at most MAX_PER_RULE per rule."""
    low = text.lower() if text.isascii() else None
    cleaned, cmap = clean(text)
    hay = low if low is not None else cleaned.lower()
    hits = []  # (key, start, end) in the original text
    regions = back = None  # the code regions of the cleaned text, the map of an original offset into it
    for view, vmap in ((cleaned, cmap), *extra_views(text)):
        vhay = hay if view is cleaned else view.lower()
        fetch, clone = any(w in vhay for w in _FETCH_WORDS), "clone" in vhay
        stops = () if view is cleaned or vmap is None or not (fetch or clone) else join_stops(view, vmap)
        found = []
        if _RUNNER.search(view):
            if regions is None:
                regions, back = _Regions(cleaned), invert_map(cmap, len(cleaned))
            where = None if view is cleaned else (cleaned, lambda q, vmap=vmap: back(vmap(q)))
            found.extend(_package_hits(view, regions, where))
        if fetch:
            found.extend(_fetch_hits(view, stops))
        if clone:
            found.extend(_clone_hits(view, stops))
        hits.extend((key, vmap(s), vmap(e)) if vmap is not None else (key, s, e) for key, s, e in found)
    out, seen, per_rule = [], set(), {}
    for key, s, e in hits:
        if isinstance(key, tuple):  # an install: the message names the registry (a word of ours)
            rid, sev, cat, msg = _RULES[key[0]]
            msg = msg % key[1:]
        else:
            rid, sev, cat, msg = _RULES[key]
        line = line_of(text, s)
        if (rid, line) in seen:
            continue
        seen.add((rid, line))
        n = per_rule[rid] = per_rule.get(rid, 0) + 1
        if n > MAX_PER_RULE:
            continue
        out.append(Finding(rid, sev, cat, msg, file=rel, line=line, evidence=make_evidence(text, s, e)))
    out.sort(key=lambda f: (f.line or 0, f.rule))
    return out
