"""Pre-approved tools (R35): ``allowed-tools`` in the front matter of a SKILL.md or a command file.

In Claude Code the tools named there are used WITHOUT asking the user while the skill or command is
active, so a shell grant removes the user's last check against what the text tells the agent to do.
The text is read as text; nothing is run.  ``agents/*.md`` ``tools:`` only limits a subagent and is not
read here.

* HIGH: ``Bash`` or ``PowerShell`` without a scope, a scope that starts with a wildcard, or a scope whose
  program is a shell, an interpreter, a downloader, a package runner, a privilege or an exec wrapper.
* MEDIUM: an interpreter followed by one fixed script path inside the package, any other scoped shell grant,
  and a value that cannot be read (fail closed).
* Other tools (Write, Edit, WebFetch, MCP tools) are only listed in ``Capabilities.pre_approved_tools``.
  Read, Grep and Glob need no approval in the first place and are not listed.
"""
import re

from .. import frontmatter
from ..models import Finding, Severity
from .evasion import make_evidence

H, M = Severity.HIGH, Severity.MEDIUM

SHELL_TOOLS = frozenset(("bash", "powershell"))
_FREE_TOOLS = frozenset(("read", "grep", "glob"))
INTERPRETERS = frozenset((
    "sh", "bash", "zsh", "fish", "dash", "ksh", "pwsh", "powershell", "python", "python3", "py", "node", "deno",
    "bun", "ruby", "perl", "php", "lua", "osascript"))
DANGEROUS = INTERPRETERS | frozenset((
    "cmd", "npx", "bunx", "pnpx", "uvx", "pipx", "npm", "pnpm", "yarn", "pip", "pip3", "uv", "curl", "wget", "iwr",
    "irm", "invoke-webrequest", "invoke-restmethod", "iex", "invoke-expression", "eval", "exec", "source", "sudo",
    "su", "doas", "ssh", "scp", "rsync", "nc", "ncat", "socat", "env", "xargs", "find"))
# options that cannot run code of their own: python's quiet flags and the Windows launcher's version
_SAFE_FLAG = re.compile(r"-(?:[bBEIsSuO]{1,2}|\d(?:\.\d+)?(?:-\d\d)?)\Z")
_ITEM = re.compile(r"([A-Za-z_][\w.:-]*)(?:\((.*)\))?\Z", re.S)
_KEY = re.compile(r"(?:^|[{,])[ \t]*[\"']?allowed[-_]tools[\"']?[ \t]*:", re.I | re.M)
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
    word = _unquote(word)
    if not re.match(r"[A-Za-z]:[\\/]", word):
        word = word.split(":")[0]
    word = re.split(r"[\\/]", word)[-1].lower()
    return word[:-4] if word.endswith(".exe") else word


def _script_ok(word):
    """A fixed script inside the package: the package variables, or a plain relative path."""
    word = _unquote(word)
    path = word
    for var in _PACKAGE_VAR:
        if word.startswith(var):
            path = word[len(var):]
            break
    else:
        if word[:1] in "/\\~-" or re.match(r"[A-Za-z]:", word):
            return False
    if not path or re.search(r"[*?\[\]$`{}<>|&;~]", path) or word.startswith("-"):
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
    first = _unquote(words[0])
    program = _program(first)
    if re.search(r"[*?\[$`]", first) or not program:
        return "program", program
    if program in INTERPRETERS:
        rest = words[1:]
        while rest and _SAFE_FLAG.match(rest[0]):
            rest = rest[1:]
        if rest and _script_ok(rest[0]):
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


def _line_of(text, at_line):
    if at_line:
        return at_line
    for n, ln in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        if re.match(r"[ \t]*[\"']?allowed[-_]tools", ln, re.I):
            return n
    return None


def _dedent(head):
    """The front matter with a common indentation of its root mapping removed (YAML accepts it)."""
    lines = head.replace("\r\n", "\n").split("\n")
    body = [ln for ln in lines[1:-1] if ln.strip() and not ln.lstrip().startswith("#")]
    common = min((len(ln) - len(ln.lstrip(" \t")) for ln in body), default=0)
    if not common:
        return head
    return "\n".join([lines[0]] + [ln[common:] if ln.strip() else ln for ln in lines[1:-1]] + [lines[-1]])


def _nested(head):
    """True when the key has a value the reader dropped: indented lines under it that are no list items."""
    grab = False
    for ln in head.replace("\r\n", "\n").split("\n")[1:]:
        if re.match(r"allowed[-_]tools[ \t]*:", ln, re.I):
            grab = True
        elif grab and ln.strip() and ln[0] not in " \t-":
            break
        elif grab and ln.strip() and not ln.strip().startswith(("- ", "#")) and ln.strip() != "-":
            return True
    return False


def check(inv, rel, text, at_line=None):
    """Findings, ``runs_programs`` and ``pre_approved_tools`` of one SKILL.md or command text."""
    head = _front_matter(text)
    if head is None:
        return
    head = _dedent(head.rstrip("\r\n"))
    meta, _body = frontmatter.parse(head)
    keys = [k for k in meta if k.lower().replace("_", "-") == "allowed-tools"]
    seen = len(_KEY.findall(head))
    if not keys and not seen:
        return
    line = _line_of(text, at_line)
    items = parse_tools(meta[keys[0]]) if len(keys) == 1 else None
    if items == [] and _nested(head):
        items = None
    if items is None or seen != 1:  # a form the reader cannot see, a second key, or an unreadable value
        rid, sev, msg = _RULES["unread"]
        shown = str(meta[keys[0]]) if keys else "allowed-tools"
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
