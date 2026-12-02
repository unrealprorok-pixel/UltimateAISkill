"""Pre-approved tools (R35): ``allowed-tools`` in the front matter of a SKILL.md or a command file.

In Claude Code the tools named there are used WITHOUT asking the user while the skill or command is
active, so a shell grant removes the user's last check against what the text tells the agent to do.
The text is read as text; nothing is run.  ``agents/*.md`` ``tools:`` only limits a subagent and is not
read here (the caller skips files reached as agents).

* HIGH: ``Bash`` or ``PowerShell`` without a scope, a scope that starts with a wildcard, or a scope whose
  program is a shell, an interpreter, a downloader, a package runner, a privilege or an exec wrapper, or
  whose program name is written in a way that hides it (quotes, a backslash inside the name, ``VAR=x``).
* MEDIUM: a script interpreter followed by ONE fixed script path of the package and nothing that chains
  another command, any other scoped shell grant, and a value that cannot be read (fail closed).  An
  unreadable value that names a shell tool is HIGH.
* Other tools (Write, Edit, WebFetch, MCP tools) are only listed in ``Capabilities.pre_approved_tools``.
  Read, Grep and Glob need no approval in the first place and are not listed.

The value is read the way YAML reads it: a plain value runs on over the more indented lines below it.
"""
import re

from .. import frontmatter
from ..models import Finding, Severity
from .evasion import make_evidence

H, M = Severity.HIGH, Severity.MEDIUM

SHELL_TOOLS = frozenset(("bash", "powershell"))
_FREE_TOOLS = frozenset(("read", "grep", "glob"))
INTERPRETERS = frozenset((
    "sh", "bash", "zsh", "fish", "dash", "ksh", "ash", "csh", "tcsh", "pwsh", "powershell", "python", "python3",
    "py", "pypy", "node", "nodejs", "deno", "bun", "ruby", "perl", "php", "lua", "osascript"))
DANGEROUS = INTERPRETERS | frozenset((
    "cmd", "npx", "bunx", "pnpx", "uvx", "pipx", "npm", "pnpm", "yarn", "pip", "uv", "curl", "wget", "iwr",
    "irm", "invoke-webrequest", "invoke-restmethod", "iex", "invoke-expression", "eval", "exec", "source", "sudo",
    "su", "doas", "ssh", "scp", "rsync", "nc", "ncat", "socat", "env", "xargs", "find",
    # wrappers that run what follows
    "nohup", "timeout", "command", "builtin", "nice", "stdbuf", "setsid", "busybox", "time", "start"))
# Interpreters that may take the "one fixed script of the package" exception.  PowerShell, deno and bun are
# left out: they run code or fetch packages through plain words (iex, eval, x, run).
SCRIPT_INTERPRETERS = frozenset((
    "sh", "bash", "zsh", "fish", "dash", "ksh", "python", "py", "node", "ruby", "perl", "php", "lua"))
# options that cannot run code of their own, for python and the Windows launcher only
_QUIET_FLAG = re.compile(r"-(?:[bBEIsSuO]{1,2}|\d(?:\.\d+)?(?:-\d\d)?)\Z")
_SCRIPT_EXT = (".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".rb", ".pl", ".php", ".lua")
_CHAINING = re.compile(r"[;&|$`<>()]")
_ITEM = re.compile(r"([A-Za-z_][\w.:-]*)(?:\((.*)\))?\Z", re.S)
_KEY_LINE = re.compile(r"[\"']?allowed[-_]tools[\"']?[ \t]*:", re.I)  # a key at the start of a line
_KEY_FLOW = re.compile(r"[{,][ \t]*[\"']?allowed[-_]tools[\"']?[ \t]*:", re.I)  # a key inside a flow mapping
_SHELL_WORD = re.compile(r"(?<![\w-])(?:bash|powershell)(?![\w-])", re.I)
_COMMENT = re.compile(r"(?:^|\s)#.*")
_PACKAGE_VAR = ("${CLAUDE_SKILL_DIR}/", "${CLAUDE_PLUGIN_ROOT}/")
_MAX_LISTED, _MAX_ITEM = 40, 100

_RULES = {
    "any": ("UAS-PERM-001", H, "allowed-tools lets the agent run any command without asking you"),
    "program": ("UAS-PERM-002", H, "allowed-tools lets the agent run a shell, interpreter, downloader or package "
                                   "runner without asking you"),
    "scoped": ("UAS-PERM-003", M, "allowed-tools lets the agent run a program without asking you"),
    "script": ("UAS-PERM-004", M, "allowed-tools lets the agent run a script of this package without asking you"),
    "unread": ("UAS-PERM-005", M, "allowed-tools could not be read, so what it lets the agent do without asking "
                                  "you is unknown"),
}


def _split(text):
    """Items of one string, split at commas and white space outside parentheses; None when the brackets
    do not match."""
    out, cur, depth = [], [], 0
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return None
        if depth == 0 and (ch == "," or ch.isspace()):
            if cur:
                out.append("".join(cur))
                cur = []
            continue
        cur.append(ch)
    if depth:
        return None
    if cur:
        out.append("".join(cur))
    return out


def _unquote(item):
    if len(item) >= 2 and item[0] == item[-1] and item[0] in "\"'":
        return item[1:-1]
    return item


def _balanced(inner):
    depth = 0
    for ch in inner:
        depth += (ch == "(") - (ch == ")")
        if depth < 0:
            return False
    return depth == 0


def _items(text):
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):  # a YAML flow list
        text = text[1:-1]
    parts = _split(text)
    if parts is None:
        return None
    out = []
    for p in parts:
        p = _unquote(p.strip())
        m = _ITEM.match(p)
        if not m or not _balanced(m.group(2) or ""):
            return None
        out.append(p)
    return out


def parse_tools(value):
    """The tool entries (``Bash(git add:*)``, ``Read``) of an ``allowed-tools`` value: a string (commas
    and/or spaces, optionally a flow list) or a list of strings.  None when it cannot be read."""
    if isinstance(value, str):
        return _items(value)
    if isinstance(value, list):
        out = []
        for v in value:
            if not isinstance(v, str):
                return None
            got = _items(v)
            if got is None:
                return None
            out += got
        return out
    return None


def _program(word):
    """The program a scope starts with, normalized (path, extension and version stripped, lower case); None
    when the word is written so that its name is hidden or not a plain program name."""
    drive = re.match(r"[A-Za-z]:[\\/]|\\\\", word) is not None
    if re.search(r"[\"'`$=*?\[]", word) or ("\\" in word and not drive):
        return None
    if not drive:
        word = word.split(":")[0]
    base = re.split(r"[\\/]", word)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(ext):
            base = base[:-len(ext)]
    base = {"pythonw": "python", "pyw": "py"}.get(base, base)
    return re.sub(r"[-_.]?\d[\d.]*w?$", "", base) or None


def _script_ok(word):
    """A fixed script inside the package: the package variables or a plain relative path, and a path (it has
    a folder or a script extension), not a bare word such as ``eval`` or ``x``."""
    word = _unquote(word)
    path = word
    for var in _PACKAGE_VAR:
        if word.startswith(var):
            path = word[len(var):]
            break
    else:
        if word[:1] in "/\\~-" or re.match(r"[A-Za-z]:", word):
            return False
        if "/" not in word and "\\" not in word and not word.lower().endswith(_SCRIPT_EXT):
            return False
    if not path or re.search(r"[*?\[\]$`{}<>|&;~]", path):
        return False
    return ".." not in re.split(r"[\\/]", path)


def classify(item):
    """``(key, program)`` for one entry that grants a shell; None for any other tool."""
    m = _ITEM.match(item)
    name, scope = m.group(1), m.group(2)
    if name.lower() not in SHELL_TOOLS:
        return None
    scope = re.sub(r":\*\Z", "", (scope or "").strip())
    if not scope or scope[0] in "*?[":
        return "any", ""
    words = scope.split()
    program = _program(words[0])
    if program is None:
        return "program", "(unusual program name)"
    if program in SCRIPT_INTERPRETERS:
        rest = words[1:]
        while rest and program in ("python", "py") and _QUIET_FLAG.match(rest[0]):
            rest = rest[1:]
        if rest and _script_ok(rest[0]) and not any(_CHAINING.search(w) for w in rest[1:]):
            return "script", program
        return "program", program
    return ("program" if program in DANGEROUS else "scoped"), program


def _front_matter(text):
    if text[:1] == chr(0xFEFF):
        text = text[1:]
    if not text.startswith("---"):
        return None
    m = re.search(r"\n---[ \t]*\r?(?:\n|\Z)", text[3:])
    return text[:m.end() + 3] if m else None


def _dedent(head):
    """The front matter with a common indentation of its root mapping removed (YAML accepts it)."""
    lines = head.replace("\r\n", "\n").split("\n")
    body = [ln for ln in lines[1:-1] if ln.strip() and not ln.lstrip().startswith("#")]
    common = min((len(ln) - len(ln.lstrip(" \t")) for ln in body), default=0)
    if not common:
        return head
    return "\n".join([lines[0]] + [ln[common:] if ln.strip() else ln for ln in lines[1:-1]] + [lines[-1]])


def _uncomment(s):
    return _COMMENT.sub("", s)


def _regions(lines):
    """(first line number, text) for every place the key appears: the line and the lines that belong to it."""
    out = []
    for i, ln in enumerate(lines):
        if _KEY_LINE.match(ln) or _KEY_FLOW.search(ln):
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or lines[j][0] in " \t-"):
                j += 1
            out.append((i + 1, "\n".join(lines[i:j])))
    return out


def _combined(lines, i, value):
    """The value of the key on ``lines[i]`` as YAML reads it, or None when it is a block scalar (the reader
    already folds those).  ``value`` is what ``frontmatter.parse`` returned: a string or a list."""
    raw = lines[i].split(":", 1)[1].strip()
    if raw[:1] in (">", "|"):
        return value if isinstance(value, str) else None
    cont = []
    for ln in lines[i + 1:]:
        if ln.strip() and ln[0] not in " \t-":
            break
        s = _uncomment(ln).strip()
        if not s or (isinstance(value, list) and s.startswith("- ")) or s == "-":
            continue
        if ln[0] == "-":  # a list item at the key's own indentation: the reader has it
            continue
        cont.append(s)
    base = ", ".join(_uncomment(v) for v in value) if isinstance(value, list) else _uncomment(value)
    return (base + " " + " ".join(cont)).strip() if cont else base


def check(inv, rel, text, at_line=None):
    """Findings, ``runs_programs`` and ``pre_approved_tools`` of one SKILL.md or command text."""
    head = _front_matter(text)
    if head is None:
        return
    head = _dedent(head.rstrip("\r\n"))
    lines = head.replace("\r\n", "\n").split("\n")
    regions = _regions(lines)
    if not regions:
        return
    meta, _body = frontmatter.parse(head)
    keys = [k for k in meta if k.lower().replace("_", "-") == "allowed-tools"]
    line = at_line or regions[0][0] + 0
    items = None
    plain = len(regions) == 1 and len(keys) == 1 and _KEY_LINE.match(lines[regions[0][0] - 1]) is not None \
        and not _KEY_FLOW.search(lines[regions[0][0] - 1])
    if plain:
        joined = _combined(lines, regions[0][0] - 1, meta[keys[0]])
        items = parse_tools(joined) if joined is not None else None
    if items is None:
        rid, sev, msg = _RULES["unread"]
        names_shell = any(_SHELL_WORD.search(t) for _n, t in regions)
        if names_shell:  # unreadable, but it clearly asks for a shell: treat it as an unrestricted grant
            rid, sev, msg = _RULES["any"]
            inv.progs.add("(any program)")
        shown = regions[0][1].replace("\n", " ")
        inv.add(Finding(rid, sev, "permissions", msg, file=rel, line=line, evidence=make_evidence(shown, 0, 0)))
        return
    for item in items:
        got = classify(item)
        if got is None:
            if item.split("(")[0].lower() not in _FREE_TOOLS and len(inv.preapproved) < _MAX_LISTED:
                inv.preapproved.add(item[:_MAX_ITEM])
            continue
        key, program = got
        rid, sev, msg = _RULES[key]
        inv.add(Finding(rid, sev, "permissions", msg, file=rel, line=line, evidence=make_evidence(item, 0, 0)))
        inv.progs.add(program or "(any program)")
