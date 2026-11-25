"""Minimal YAML front matter parser (no third-party dependencies).

Supports: `key: value`, quoted strings, `>` / `|` block scalars, `- item` lists.
"""
import re

_KEY_RE = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_.-]*)\s*:(?:\s+(.*)|\s*)$")


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        inner = value[1:-1]
        return re.sub(
            r'\\(["\\nt])',
            lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)),
            inner,
        )
    if len(value) >= 2 and value[0] == value[-1] == "'":
        return value[1:-1].replace("''", "'")
    return value


def _block(lines: list[str], folded: bool) -> str:
    stripped = [ln.strip() for ln in lines]
    while stripped and not stripped[-1]:
        stripped.pop()
    if not folded:
        return "\n".join(stripped)
    paragraphs: list[list[str]] = [[]]
    for ln in stripped:
        if ln:
            paragraphs[-1].append(ln)
        elif paragraphs[-1]:
            paragraphs.append([])
    return "\n".join(" ".join(p) for p in paragraphs if p)


def parse(text: str) -> tuple[dict, str]:
    """Return (fields, body). Without front matter: ({}, text)."""
    src = text[1:] if text.startswith("\ufeff") else text
    lines = src.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if not lines or lines[0].rstrip() != "---":
        return {}, text
    end = None
    for i in range(1, len(lines)):
        if lines[i].rstrip() == "---":
            end = i
            break
    if end is None:
        return {}, text
    meta: dict = {}
    head = lines[1:end]
    body = "\n".join(lines[end + 1:])
    i = 0
    while i < len(head):
        raw = head[i]
        i += 1
        if not raw.strip() or raw.lstrip().startswith("#") or raw[0] in " \t":
            continue
        m = _KEY_RE.match(raw)
        if not m:
            continue
        key, value = m.group(1), (m.group(2) or "").strip()
        if value[:1] in (">", "|"):
            block: list[str] = []
            while i < len(head) and (not head[i].strip() or head[i][0] in " \t"):
                block.append(head[i])
                i += 1
            meta[key] = _block(block, folded=value[0] == ">")
        elif value == "":
            items: list[str] = []
            while i < len(head) and (not head[i].strip() or head[i][0] in " \t-"):
                s = head[i].strip()
                i += 1
                if s.startswith("- ") or s == "-":
                    items.append(_unquote(s[1:]))
            meta[key] = items if items else ""
        else:
            meta[key] = _unquote(value)
    return meta, body
