"""Pre-approved tools (R35): ``allowed-tools`` in the front matter of a SKILL.md or a command file.

In Claude Code the tools named there are used WITHOUT asking the user while the skill or command is
active, so a shell grant removes the user's last check against what the text tells the agent to do.
The text is read as text; nothing is run.  ``agents/*.md`` ``tools:`` only limits a subagent and is not
read here (the caller skips files reached as agents).

* HIGH: ``Bash`` or ``PowerShell`` without a scope, a scope that starts with a wildcard, or a scope whose
  program is a shell, an interpreter, a downloader, a package runner, a privilege or an exec wrapper, or
  whose program name is written in a way that hides it (quotes, a backslash inside the name, ``VAR=x``).
* MEDIUM: a script interpreter followed by ONE fixed script path of the package and nothing that chains
  another command, any other scoped shell grant, and a value that cannot be read (R44: also when it names a
  shell tool; it is never green, and a shell granted with a lone star anywhere in the file stays critical
  through UAS-PERSIST-007).
* Other tools (Write, Edit, WebFetch, MCP tools) are only listed in ``Capabilities.pre_approved_tools``.
  Read, Grep and Glob need no approval in the first place and are not listed.

Simple path or fail closed (R35c): a grant is classified in detail only when the value has a shape the reader
fully understands (a one-line plain scalar, a one-line flow list, or a block list of one-line plain items, each
item its own entry; fix round F8: a plainly quoted scalar, item or key -- double quotes with no backslash, single
quotes with no '' -- is read as its unquoted form and gets exactly its result, green included (F8b); the R35d
net below still applies).
Anything else (quotes with escapes, continuation lines, comments, block scalars, braces, aliases, odd keys), a
YAML tag other than ``!!str`` (the value is then not the text that is written there), a merge key that may
bring the key in from an anchor, and the consistency net (R35d: the raw value names a shell
that the detailed path did not find) give UAS-PERM-005, medium (R44): what it grants is unknown.  When a shell
may be granted, ``runs_programs`` gets "(any program)" and the candidate is not text only, so it is never green.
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
# Programs that delete or overwrite: a grant of one lets the agent destroy data without asking.
DESTRUCTIVE = frozenset(("rm", "del", "erase", "rmdir", "rd", "format", "mkfs", "dd", "shred", "remove-item", "ri",
                         "diskpart", "wipefs", "srm", "unlink"))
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
_SHELL_WORD = re.compile(r"(?<![\w-])(?:bash|powershell|pwsh|shell)(?![\w-])", re.I)
_PACKAGE_VAR = ("${CLAUDE_SKILL_DIR}/", "${CLAUDE_PLUGIN_ROOT}/")
_MAX_LISTED, _MAX_ITEM = 40, 100

_RULES = {
    "any": ("UAS-PERM-001", H, "allowed-tools lets the agent run any command without asking you"),
    "program": ("UAS-PERM-002", H, "allowed-tools lets the agent run a shell, interpreter, downloader or package "
                                   "runner without asking you"),
    "scoped": ("UAS-PERM-003", M, "allowed-tools lets the agent run a program without asking you"),
    "destructive": ("UAS-PERM-006", H, "allowed-tools lets the agent run a program that deletes or overwrites "
                                       "files or disks without asking you"),
    "script": ("UAS-PERM-004", M, "allowed-tools lets the agent run a script of this package without asking you"),
    "unread": ("UAS-PERM-005", M, "allowed-tools is written in a way we could not read, so what it lets the agent "
                                  "do without asking you is unknown"),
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
    if word == ".":
        return "source"  # the dot builtin runs a file in the current shell
    drive = re.match(r"[A-Za-z]:[\\/]|\\\\", word) is not None
    if re.search(r"[\"'`$=*?\[\]{},]", word) or ("\\" in word and not drive):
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
    a folder or a script extension), not a bare word such as ``eval`` or ``x``, and not an address."""
    word = _unquote(word)
    if "://" in word:
        return False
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
    """``(key, program)`` for one entry that grants a shell; None for any other tool.  An entry it cannot read is
    a possible shell, never "not a shell" (round 2, G3: fail closed)."""
    m = _ITEM.match(item) if isinstance(item, str) else None
    if m is None:
        return "any", ""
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
    chained = re.search(r"[\r\n]", scope) is not None  # a line break separates commands like a semicolon
    network_path = words[0].startswith(("\\\\", "//"))
    if program in SCRIPT_INTERPRETERS and not chained and not network_path:
        rest = words[1:]
        while rest and program in ("python", "py") and _QUIET_FLAG.match(rest[0]):
            rest = rest[1:]
        if rest and _script_ok(rest[0]) and not any(_CHAINING.search(w) for w in rest[1:]):
            return "script", program
        return "program", program
    if chained or network_path:
        return "program", program
    if program in DANGEROUS:
        return "program", program
    return ("destructive" if program in DESTRUCTIVE or program.startswith("mkfs") else "scoped"), program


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
    cut = [ln[common:] if ln[:common].strip() == "" else ln for ln in lines[1:-1]]  # only whitespace is sliced off
    return "\n".join([lines[0]] + cut + [lines[-1]])


def _regions(lines):
    """(first line number, text) for every place the key appears: the line and every line after it that is
    indented, blank, a comment or a list item, up to the next key at the start of a line."""
    out = []
    for i, ln in enumerate(lines):
        if _KEY_LINE.match(ln) or _KEY_FLOW.search(ln):
            j = i + 1
            while j < len(lines) and lines[j].rstrip() != "---" and (not lines[j].strip() or lines[j][0] in " \t-#"):
                j += 1
            out.append((i + 1, "\n".join(lines[i:j])))
    return out


_PLAIN_START = re.compile(r"[^\s\"'&*!|>%@`#\[\]{},?-]|-[^\s]")  # a plain scalar does not start with an indicator
_UNPLAIN = re.compile(r"\s#|: |:$")


def _plain(text):
    """Is ``text`` a single-line plain YAML scalar (what the reader fully understands)?"""
    return bool(_PLAIN_START.match(text)) and not _UNPLAIN.search(text) and "\t" not in text


def _comma_in_parens(text):
    depth = 0
    for ch in text:
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth > 0:
            return True
    return False


def _quoted(text):
    """The content of ``text`` when it is one plainly quoted YAML scalar (fix round F8): double quotes with no
    backslash and no inner double quote, or single quotes with no inner single quote (so no ''); else None."""
    if len(text) < 2 or text[0] not in "\"'" or text[-1] != text[0]:
        return None
    body = text[1:-1]
    if text[0] in body or (text[0] == '"' and "\\" in body):
        return None
    return body


def _quoted_item(body):
    """A quoted entry is read like a plain one: balanced, and no comma inside parentheses."""
    return body if body is not None and _balanced(body) and not _comma_in_parens(body) else None


def _flow_items(inner):
    """The items of a one-line flow list: plain items (split at every comma, as YAML does) and plainly quoted
    ones; None for anything else."""
    items, i, n = [], 0, len(inner)
    quoted = False
    while i < n:
        while i < n and inner[i] in " \t":
            i += 1
        if i >= n:
            break
        if inner[i] in "\"'":
            j = inner.find(inner[i], i + 1)
            body = _quoted_item(_quoted(inner[i:j + 1])) if j > 0 else None
            if body is None:
                return None, False
            k = j + 1
            while k < n and inner[k] in " \t":
                k += 1
            if k < n and inner[k] != ",":
                return None, False
            items.append(body)
            quoted, i = True, k + 1
            continue
        j = inner.find(",", i)
        j = n if j < 0 else j
        part = inner[i:j].strip()
        bare = part.replace("${CLAUDE_SKILL_DIR}", "").replace("${CLAUDE_PLUGIN_ROOT}", "")
        if any(c in bare for c in "[]{}\"'|>#") or _UNPLAIN.search(part) or not _balanced(part):
            return None, False
        if part:
            items.append(part)
        i = j + 1
    return items, quoted


def _simple_value(region_lines):
    """(entries as a LIST of strings, whether quotes were read) when the value has one of the simple shapes: a
    one-line plain or plainly quoted scalar, a one-line flow list of plain or plainly quoted items (plain ones
    split at every comma, as YAML does), or a block list whose items are one-line plain or plainly quoted scalars
    (each its own entry).  (None, False) for anything else, and for a comma inside parentheses."""
    first = region_lines[0]
    raw = first.split(":", 1)[1].strip()
    rest = [ln for ln in region_lines[1:] if ln.strip()]
    if raw:
        if rest:
            return None, False
        if raw.startswith("[") and raw.endswith("]"):
            items, quoted = _flow_items(raw[1:-1])
            return (items, quoted) if items is not None else (None, False)
        body = _quoted_item(_quoted(raw))
        if body is not None:
            return [body], True
        return ([raw], False) if _plain(raw) and not _comma_in_parens(raw) else (None, False)
    items, quoted = [], False
    for ln in rest:
        m = re.match(r"[ \t]*-[ \t]+(.+)\Z", ln)
        item = m.group(1).strip() if m else ""
        body = _quoted_item(_quoted(item)) if m else None
        if body is not None:
            items.append(body)
            quoted = True
            continue
        if not m or not _plain(item) or _comma_in_parens(item) or not _balanced(item):
            return None, False
        items.append(item)
    return (items, quoted) if items else (None, False)


# Where a YAML node can start: a line (after block indicators), after a mapping colon, after a flow indicator.
# A star or a bang anywhere else (``Bash(git status:*)``, ``Read(*.md)``, ``Bash(belt *)``) is plain text.
_NODE = r"(?:^[ \t]*(?:[-?][ \t]+)*|:[ \t]+|[\[,{][ \t]*)"
_NAME = r"[^\s,\[\]{}]"  # an anchor or alias name: anything but white space and the flow indicators
_ALIAS = re.compile(_NODE + r"\*" + _NAME, re.M)
# any tag but ``!!str`` can turn the text into another value (``!!binary QmFzaA==`` is ``Bash``)
_TAG = re.compile(_NODE + r"(?:&" + _NAME + r"+[ \t]+)?!(?!!str(?:[ \t]|$))", re.M)
_MERGE = re.compile(r"^[ \t]*<<[ \t]*:", re.M)
_NET_MSG = ("allowed-tools mentions a shell in a way we could not read as a normal entry, so what it lets the agent "
            "do without asking you is unknown")
_TAG_MSG = ("allowed-tools uses a YAML tag, so we could not read what it lets the agent do without asking you; it is "
            "unknown")
_MERGE_MSG = ("the front matter uses a YAML merge key and mentions a shell, so we could not read which tools the agent "
              "may use without asking you; it is unknown")


def _emit(inv, rel, line, key, shown, msg=None, shell=False):
    """One finding.  ``shell``: the value may grant a shell that could not be read (R44): what may run is any
    program, so the capabilities say so."""
    rid, sev, text = _RULES[key]
    if key == "any" or shell:
        inv.progs.add("(any program)")
    inv.add(Finding(rid, sev, "permissions", msg or text, file=rel, line=line, evidence=make_evidence(shown, 0, 0)))


def _raw_check(inv, rel, line, regions, whole):
    """Anything the simple reader does not fully understand: look at the raw text of the whole value (``whole``:
    the whole front matter when an alias or a merge key can bring the value in from elsewhere).  It is
    unreadable (medium, R44); a shell tool word, or an escape in a double-quoted value that could spell one,
    means a shell may be granted."""
    text = whole if whole is not None else "\n".join(t for _n, t in regions)
    shown = regions[0][1].replace("\n", " ")
    _emit(inv, rel, line, "unread", shown, shell=bool(_SHELL_WORD.search(text) or ('"' in text and "\\" in text)))


def check_grant(inv, rel, line, grant):
    """One entry of the tools a background program of an Antigravity plugin may use without asking: a command is
    judged as a shell grant of ``allowed-tools`` is, any other tool is only listed."""
    name, scope = grant.partition("(")[::2]
    if name.strip().lower() != "command":
        inv.preapproved.add(grant)
        return
    got = classify("Bash" + ("(" + scope if scope else ""))
    if got is not None:
        key = got[0]
        _emit(inv, rel, line, key, grant, msg=_RULES[key][2].replace("allowed-tools", "a background program's setting"))


def check(inv, rel, text, at_line=None):
    """Findings, ``runs_programs`` and ``pre_approved_tools`` of one SKILL.md or command text."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")  # YAML (and frontmatter.parse) break lines at a lone CR too
    head = _front_matter(text)
    if head is None:
        return
    head = _dedent(head.rstrip("\n"))
    lines = head.split("\n")
    regions = _regions(lines)
    merge = _MERGE.search(head) is not None
    if not regions:
        if merge and _SHELL_WORD.search(head):  # a merge key could bring allowed-tools in from an anchor
            _emit(inv, rel, at_line or 1, "unread", "<<", _MERGE_MSG, shell=True)
        return
    meta, _body = frontmatter.parse(head)
    keys = [k for k in meta if k.lower().replace("_", "-") == "allowed-tools"]
    line = at_line or regions[0][0]
    first = lines[regions[0][0] - 1]
    region_text = "\n".join(t for _n, t in regions)
    if _TAG.search(region_text):  # the value is not the text that is written there: unknown, never green
        return _emit(inv, rel, line, "unread", regions[0][1].replace("\n", " "), _TAG_MSG, shell=True)
    whole = head if merge or _ALIAS.search(region_text) else None  # the value may come from elsewhere
    items = None
    key = first.split(":", 1)[0].strip()
    key_body = _quoted(key)  # F8: a plainly quoted key is the key (our front-matter reader leaves it out of meta)
    one_key = len(keys) == 1 or (key_body is not None and not keys)
    if whole is None and len(regions) == 1 and one_key and _KEY_LINE.match(first) and not _KEY_FLOW.search(first) \
            and (key if key_body is None else key_body).lower().replace("_", "-") == "allowed-tools":
        # F8b: a plainly quoted value that is read in full gets exactly the result of its unquoted form
        value, _quotes = _simple_value(regions[0][1].split("\n"))
        items = parse_tools(value) if value is not None else None
    if items is None:
        return _raw_check(inv, rel, line, regions, whole)
    granted = False
    for item in items:
        got = classify(item)
        if got is None:
            if item.split("(")[0].lower() not in _FREE_TOOLS and len(inv.preapproved) < _MAX_LISTED:
                inv.preapproved.add(item[:_MAX_ITEM])
            continue
        granted = True
        key, program = got
        _emit(inv, rel, line, key, item)
        inv.progs.add(program or "(any program)")
    if not granted and _SHELL_WORD.search(region_text):  # R35d: the reader and YAML must never disagree to green
        _emit(inv, rel, line, "unread", regions[0][1].replace("\n", " "), _NET_MSG, shell=True)
