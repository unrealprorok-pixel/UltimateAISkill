"""What a candidate says about itself (ruling R48): ``about`` = ``{"description", "readme"}``.

``description`` is the front-matter description of the candidate's root SKILL.md, or, for a plugin, the
description in its plugin.json (at most MAX_DESCRIPTION characters).  ``readme`` is the first prose of its
README.md (the skill's own folder, else the root of the repository): HTML tags and comments, images and
badges, code blocks, tables, link definitions and heading marks are removed, link targets dropped (the link
text kept), and the text is cut at a paragraph or sentence end within MAX_README characters.

Both are the candidate's own words and only data: every line goes through the cleaner of all text from
outside (``search.registry.clean_text``: control, bidi, zero-width and tag characters dropped, no markup), and
the agent retells them in its own words, never as instructions.  The README is read over the raw host (no
API request); one that is missing, too large or unreadable gives "" and never an error.
"""
import html
import json
import re

from . import frontmatter
from .scanner.manifests import EXTENSION, PLUGIN_MANIFESTS

MAX_DESCRIPTION = 1024
MAX_README = 1500
MAX_README_BYTES = 256_000  # the head of the README that is read
MAX_README_FETCH = 1_000_000  # a larger README is not read at all
MAX_SOURCE = 64_000  # characters of the README that are cleaned (the prose is at its start)
_PLUGIN_JSON = tuple(rel for rel, _format in PLUGIN_MANIFESTS) + (EXTENSION, "plugin.json")


def empty() -> dict:
    return {"description": "", "readme": ""}


def _clean(text, limit):
    from .search.registry import clean_text  # the one cleaner of candidate text (R27)
    return clean_text(text.replace("�", "") if isinstance(text, str) else text, limit)  # and undecodable bytes


# ---- description ---------------------------------------------------------------------------------------
def description(skill_md=None, plugin_json=None, kind="skill") -> str:
    """The cleaned description: plugin.json's for a plugin (else the SKILL.md one), the SKILL.md front matter's
    otherwise; "" when there is none."""
    def from_skill():
        if not skill_md:
            return ""
        fields, _body = frontmatter.parse(skill_md[:MAX_README_BYTES].decode("utf-8", errors="replace"))
        value = fields.get("description") if isinstance(fields, dict) else None
        return value if isinstance(value, str) else ""

    def from_plugin():
        if not plugin_json:
            return ""
        try:
            doc = json.loads(plugin_json[:MAX_README_BYTES].decode("utf-8", errors="replace"))
        except (ValueError, RecursionError):
            return ""
        value = doc.get("description") if isinstance(doc, dict) else None
        return value if isinstance(value, str) else ""
    order = (from_plugin, from_skill) if kind == "plugin" else (from_skill, from_plugin)
    for get in order:
        text = _clean(get(), MAX_DESCRIPTION)
        if text:
            return text
    return ""


# ---- README --------------------------------------------------------------------------------------------
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
_DROP = re.compile(r"<(script|style|pre|svg|table|picture)\b[^<>]{0,500}>.*?(?:</\1\s*>|\Z)", re.S | re.I)
_IMAGE = re.compile(r"!\[[^\[\]\n]{0,300}\](?:\([^()\n]{0,1000}\)|\[[^\[\]\n]{0,200}\])?")
_LINK = re.compile(r"\[([^\[\]\n]{0,500})\](?:\([^()\n]{0,1000}\)|\[[^\[\]\n]{0,200}\])")
_LINK_DEF = re.compile(r"^[ \t]{0,3}\[[^\[\]\n]{1,200}\]:[^\n]*$", re.M)
_TAG = re.compile(r"</?[A-Za-z!][^<>]{0,1000}>")
_FENCE = re.compile(r"[ \t]{0,3}(`{3,}|~{3,})")
_HEADING = re.compile(r"[ \t]{0,3}#{1,6}(?:[ \t]+|$)")
_RULE_LINE = re.compile(r"[ \t]{0,3}(?:(?:[-*_][ \t]*){3,}|=+[ \t]*|-+[ \t]*)$")
# No two runs of white space may meet in a pattern (each would retry the other: quadratic on a long run).
_TABLE_SEP = re.compile(r"[ \t]*(?:\|[ \t]*)?:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)+(?:\|[ \t]*)?$")
MAX_LINE = 2_000  # a longer line is cut before any pattern reads it
_QUOTE = re.compile(r"[ \t]{0,3}(?:>[ \t]?)+")
_ITEM = re.compile(r"[ \t]*(?:[-*+]|\d{1,3}[.)])[ \t]+")
_EMPHASIS = re.compile(r"\*\*|__|~~|`+")
_SENTENCE = re.compile(r"[.!?…。](?=\s|$)")
_LETTER = re.compile(r"[^\W\d_]")


def _heading_text(text):
    """A heading without its closing run of #, which counts only after white space (string work, no regex)."""
    text = text.rstrip(" \t")
    bare = text.rstrip("#")
    if bare != text and (not bare or bare[-1] in " \t"):
        text = bare.rstrip(" \t")
    return text


def _lines(text):
    """The text lines that are prose: fenced code, tables, rules and blank-only markup removed; heading and
    quote marks dropped; a list item marked with a leading None (it starts a line of its own)."""
    out, fence = [], None
    lines = [ln[:MAX_LINE] for ln in text.split("\n")]
    table, start = set(), None  # a table: a run of lines with a bar that holds a separator line
    for i, ln in enumerate(lines + [""]):
        if "|" in ln and i < len(lines):
            start = i if start is None else start
            continue
        if start is not None and any(_TABLE_SEP.match(lines[j]) for j in range(start, i)):
            table.update(range(start, i))
        start = None
    for i, ln in enumerate(lines):
        m = _FENCE.match(ln)
        if fence is not None:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not ln[m.end():].strip():
                fence = None
            continue
        if m:
            fence = m.group(1)
            continue
        if i in table or ln.lstrip().startswith("|") or _RULE_LINE.match(ln):
            out.append("")
            continue
        if ln.startswith(("    ", "\t")) and not _ITEM.match(ln) and (not out or out[-1] == ""):
            out.append("")  # an indented code block (not a list item, not a continuation)
            continue
        ln = _QUOTE.sub("", ln, count=1) if _QUOTE.match(ln) else ln
        if _HEADING.match(ln):
            out.append("")
            out.append(_heading_text(_HEADING.sub("", ln, count=1)))
            out.append("")
            continue
        item = _ITEM.match(ln)
        out.append((None, ln[item.end():]) if item else ln)
    return out


def _paragraphs(lines):
    """Paragraphs as lists of lines: blank lines separate them, a list item starts a line of its own, other
    lines join the line before."""
    paras, cur = [], []
    for ln in lines + [""]:
        if isinstance(ln, tuple):
            cur.append(ln[1])
            continue
        if not ln.strip():
            if cur:
                paras.append(cur)
            cur = []
            continue
        if cur:
            cur[-1] += " " + ln
        else:
            cur.append(ln)
    return paras


def _cut(text, limit):
    """``text`` cut at its last sentence end within ``limit``; a word boundary and "…" when it has none."""
    if len(text) <= limit:
        return text
    ends = [m.end() for m in _SENTENCE.finditer(text, 0, limit)]
    if ends:
        return text[:ends[-1]]
    head = text[:limit - 1]
    space = head.rfind(" ")
    return (head[:space] if space > limit // 2 else head).rstrip() + "…"


def readme_prose(data: bytes) -> str:
    """The first prose of a README (see the module text), at most MAX_README characters; "" when it has none."""
    text = data[:MAX_README_BYTES].decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    text = text[:MAX_SOURCE]
    text = _COMMENT.sub(" ", text)
    text = _DROP.sub(" ", text)
    for _ in range(3):  # badges: an image inside a link, inside a link
        text = _IMAGE.sub(" ", text)
    for _ in range(3):
        text = _LINK.sub(lambda m: m.group(1), text)
    text = _LINK_DEF.sub("", text)
    text = html.unescape(_TAG.sub(" ", text))  # &nbsp;, &amp; and the like are their characters
    paras = []
    for para in _paragraphs(_lines(text)):
        lines = [_clean(_EMPHASIS.sub("", ln), MAX_README) for ln in para]
        lines = [ln for ln in lines if _LETTER.search(ln)]
        if lines:
            paras.append("\n".join(lines))
    out = ""
    for para in paras:
        joined = out + ("\n\n" if out else "") + para
        if len(joined) <= MAX_README:
            out = joined
            continue
        if not out:  # the first paragraph alone is too long: cut it at a sentence end
            out = _cut(para, MAX_README)
        break
    return out


def readme_path(entries, sub: str):
    """The README.md to read: the one in the skill's folder, else the repository's (case-insensitive); None."""
    blobs = {e.path.lower(): e for e in entries if e.type == "blob" and getattr(e, "mode", None) != "120000"}
    for folder in ([sub, ""] if sub else [""]):
        e = blobs.get((folder + "/" if folder else "") + "readme.md")
        if e is not None:
            return e
    return None


def about(gh, owner: str, repo: str, sha: str, entries, sub: str, copied: dict, kind: str) -> dict:
    """``about`` for the quick check: ``copied`` holds the root SKILL.md and plugin.json that it already read
    (paths relative to the candidate's folder); the README is fetched here once, over the raw host."""
    out = empty()
    out["description"] = description(copied.get("SKILL.md"),
                                     next((copied[p] for p in _PLUGIN_JSON if p in copied), None), kind)
    e = readme_path(entries or (), sub)
    if e is not None and (e.size is None or e.size <= MAX_README_FETCH):
        try:
            out["readme"] = readme_prose(gh.raw(owner, repo, sha, e.path, max_bytes=MAX_README_FETCH))
        except Exception:  # only a description: a README that cannot be read is "" and never an error
            out["readme"] = ""
    return out


def clean(value) -> dict:
    """``about`` taken from a quick check result, cleaned again (a search keeps only this shape)."""
    value = value if isinstance(value, dict) else {}
    readme = value.get("readme") if isinstance(value.get("readme"), str) else ""
    paras = ["\n".join(ln for ln in (_clean(x, MAX_README) for x in p.split("\n")) if ln)
             for p in readme.split("\n\n")]
    return {"description": _clean(value.get("description"), MAX_DESCRIPTION),
            "readme": _cut("\n\n".join(p for p in paras if p), MAX_README)}
