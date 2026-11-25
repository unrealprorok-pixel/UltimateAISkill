"""Archives and office documents inside a candidate, inspected in memory.

Nothing is extracted to disk and nothing is run.  Members are read with the
quarantine limits (``quarantine.Limits``: file count, per-file and total bytes),
shared by all nesting levels; a member whose declared size is over the limit or
whose compression ratio exceeds 100 is not read at all (possible zip bomb).

Paths: a member is named ``<outer>!<member>``, nested ones
``<outer>!<inner.zip>!<member>``; findings and returned member texts use that
name as their ``file``.

Office documents (docx/xlsx/pptx and OpenDocument) are zip files: their text
parts are returned as plain text (XML tags removed, so text split into runs is
joined again), macros and embedded objects are findings, and a relationship
that loads a template or object from a web address is a finding.
"""
import html
import io
import re
import tarfile
import zipfile
import zlib

from ..models import Finding, Severity
from ..quarantine import Limits
from .evasion import as_text
from .files import INERT_MEDIA_EXT, archive_type, classify_name, decode_bytes

try:  # optional in minimal Python builds
    import bz2
except ImportError:  # pragma: no cover
    bz2 = None
try:
    import lzma
except ImportError:  # pragma: no cover
    lzma = None

C, H = Severity.CRITICAL, Severity.HIGH
MAX_RATIO = 100
RATIO_MIN_SIZE = 65536

_MSG = {
    "UAS-ARC-001": (C, "unscannable", "Contains a password-protected archive whose contents cannot be inspected"),
    "UAS-ARC-002": (H, "unscannable", "Contains an archive in a format the scanner cannot inspect"),
    "UAS-ARC-003": (H, "unscannable", "Contains an archive member that may be a decompression bomb and was not read"),
    "UAS-ARC-004": (H, "unscannable", "Contains archives nested deeper than the scanner follows"),
    "UAS-ARC-005": (H, "unscannable",
                    "An archive is damaged or uses an unsupported method and was not fully inspected"),
    "UAS-ARC-006": (H, "unscannable", "An archive holds more files or data than the scanner limits allow"),
    "UAS-ARC-007": (H, "binary", "An office document contains macros that cannot be reviewed as text"),
    "UAS-ARC-008": (H, "remote_exec", "An office document loads a template or object from a web address"),
    "UAS-ARC-009": (H, "binary", "An office document embeds an object or program that cannot be inspected"),
    "UAS-BIN-001": (H, "binary", "Contains a compiled binary that cannot be reviewed as text"),
    "UAS-BIN-002": (H, "binary", "Contains executable machine code hidden behind an ordinary file extension"),
}

# Office/OpenDocument parts whose text is extracted (tags removed).
_TEXT_PART = re.compile(
    r"(?:^|/)(?:word/(?:document|footnotes|endnotes|comments|header\d{0,3}|footer\d{0,3})\.xml"
    r"|xl/sharedStrings\.xml|xl/comments\d{0,3}\.xml|ppt/(?:slides/slide|notesSlides/notesSlide)\d{0,4}\.xml"
    r"|content\.xml)$", re.IGNORECASE)
_TAG = re.compile(r"<(/?)([\w:.-]{1,40})(?:\s[^<>]{0,2000})?/?>")
_BREAK_CLOSE = {"w:p", "a:p", "text:p", "text:h", "si", "row", "w:tr", "p"}
_BREAK = {"w:br", "w:cr", "a:br", "text:line-break"}
_SPACE = {"w:tab", "text:tab", "text:s", "c", "w:tc"}
_REL = re.compile(r"<Relationship\b[^<>]{0,2000}>", re.IGNORECASE)
_REMOTE_REL = re.compile(r"/(?:attachedTemplate|oleObject|frame|subDocument|externalLinkPath)\"", re.IGNORECASE)
_EXTERNAL = re.compile(r"TargetMode\s{0,3}=\s{0,3}\"External\"", re.IGNORECASE)
_REMOTE_TARGET = re.compile(r"Target\s{0,3}=\s{0,3}\"(?:https?:|file:|\\\\|//)", re.IGNORECASE)


def member_scope(name, text=""):
    """Rule scope for a returned member: extracted document text reads like instructions."""
    inner = name.rsplit("!", 1)[-1]
    if _TEXT_PART.search(inner):
        return "instructions"
    if text.startswith("#!"):
        return "code"
    return classify_name(inner, b"")


def xml_text(xml):
    """Plain text of an office XML part: tags removed, paragraphs on separate lines."""
    def repl(m):
        tag = m.group(2)
        if m.group(1) and tag in _BREAK_CLOSE or tag in _BREAK:
            return "\n"
        if tag in _SPACE and not m.group(1):
            return " "
        return ""
    return html.unescape(_TAG.sub(repl, xml))


class _State:
    def __init__(self, limits):
        self.limits = limits
        self.files = 0
        self.total = 0
        self.findings = []
        self.members = []
        self.reported = set()

    def add(self, rid, file, evidence=""):
        key = (rid, file)
        if key in self.reported:
            return
        self.reported.add(key)
        sev, cat, msg = _MSG[rid]
        self.findings.append(Finding(rid, sev, cat, msg, file=file, evidence=evidence[:160]))


def scan_archive(rel, data, depth=2):
    """Inspect an archive in memory: (findings, [(member path, text)]) for the text rules.

    ``depth`` is how many levels of archives inside this one are opened."""
    st = _State(Limits())
    _scan(rel, data, depth, st)
    return st.findings, st.members


def has_zip_tail(data):
    """True when a zip directory ends the data (a zip appended to an image, say)."""
    return b"PK\x05\x06" in data[-65557:]


def _scan(rel, data, depth, st):
    kind = archive_type(data[:1024])
    if kind is None and has_zip_tail(data):
        kind = "zip"
    if kind == "zip":
        _zip(rel, data, depth, st)
    elif kind in ("gzip", "bz2", "xz", "tar"):
        _tar_or_stream(rel, data, kind, depth, st)
    elif kind is None and data and b"\0" not in data[:1024]:
        st.members.append((rel, decode_bytes(data)))  # a text file under an archive name
    elif kind is None and not data:
        return
    else:
        st.add("UAS-ARC-002", rel, kind or "unknown format")


def _limit_ok(rel, size, st):
    lim = st.limits
    if st.files >= lim.max_files or st.total + size > lim.max_total_bytes:
        st.add("UAS-ARC-006", rel)
        return False
    if size > lim.max_file_bytes:
        st.add("UAS-ARC-003", rel, "declared size %d bytes" % size)
        return None
    return True


def _zip(rel, data, depth, st):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, OSError, EOFError, RuntimeError):
        st.add("UAS-ARC-005", rel)
        return
    with zf:
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/").lstrip("/")
            mrel = rel + "!" + name
            if info.flag_bits & 0x1:
                st.add("UAS-ARC-001", mrel)
                continue
            ok = _limit_ok(mrel, info.file_size, st)
            if ok is False:
                return
            if ok is None:
                continue
            if info.file_size >= RATIO_MIN_SIZE and info.file_size > MAX_RATIO * max(info.compress_size, 1):
                st.add("UAS-ARC-003", mrel, "compression ratio over %d" % MAX_RATIO)
                continue
            try:
                with zf.open(info) as fh:
                    raw = fh.read(info.file_size + 1)
            except NotImplementedError:
                st.add("UAS-ARC-005", mrel, "unsupported compression method")
                continue
            except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError, ValueError):
                st.add("UAS-ARC-005", mrel)
                continue
            if len(raw) > info.file_size:
                st.add("UAS-ARC-003", mrel, "member larger than declared")
                continue
            st.files += 1
            st.total += len(raw)
            _member(mrel, name, raw, depth, st)


def _decompress(data, kind, cap):
    """(bytes, complete) for a single compressed stream, or (None, False)."""
    try:
        if kind == "gzip":
            out = zlib.decompressobj(31).decompress(data, cap + 1)
        elif kind == "bz2" and bz2 is not None:
            out = bz2.BZ2Decompressor().decompress(data, max_length=cap + 1)
        elif kind == "xz" and lzma is not None:
            out = lzma.LZMADecompressor().decompress(data, max_length=cap + 1)
        else:
            return None, False
    except (zlib.error, OSError, EOFError, ValueError) + ((lzma.LZMAError,) if lzma else ()):
        return None, False
    return out[:cap], len(out) <= cap


def _tar_or_stream(rel, data, kind, depth, st):
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except (tarfile.TarError, OSError, EOFError, zlib.error, ValueError):
        tf = None
    if tf is None:
        if kind == "tar":
            st.add("UAS-ARC-005", rel)
            return
        base = rel.rsplit("!", 1)[-1].rsplit("/", 1)[-1]
        inner = base.rsplit(".", 1)[0] if "." in base else base + ".out"
        mrel = rel + "!" + inner
        lim = st.limits
        cap = min(lim.max_file_bytes, max(0, lim.max_total_bytes - st.total))
        out, complete = _decompress(data, kind, cap)
        if out is None:
            st.add("UAS-ARC-005", rel)
        elif not complete:
            st.add("UAS-ARC-003", mrel, "decompressed size over the limit")
        else:
            st.files += 1
            st.total += len(out)
            _member(mrel, inner, out, depth, st)
        return
    with tf:
        while True:
            try:
                info = tf.next()
            except (tarfile.TarError, OSError, EOFError, zlib.error, ValueError) + (
                    (lzma.LZMAError,) if lzma else ()):
                st.add("UAS-ARC-005", rel)
                return
            if info is None:
                return
            if not info.isreg():
                continue
            name = info.name.replace("\\", "/").lstrip("/")
            mrel = rel + "!" + name
            if not _limit_ok(mrel, info.size, st):
                return  # skipping a member would still decompress it: stop instead
            try:
                fh = tf.extractfile(info)
                raw = fh.read(info.size) if fh is not None else b""
            except (tarfile.TarError, OSError, EOFError, zlib.error, ValueError):
                st.add("UAS-ARC-005", mrel)
                return
            st.files += 1
            st.total += len(raw)
            _member(mrel, name, raw, depth, st)


def _member(mrel, name, raw, depth, st):
    head = raw[:1024]
    low = name.lower()
    base = low.rsplit("/", 1)[-1]
    ext = base[base.rfind("."):] if "." in base else ""
    if base.startswith("vbaproject") and base.endswith(".bin"):
        st.add("UAS-ARC-007", mrel)
        return
    kind = classify_name(name, head)
    if kind == "binary":
        rid = "UAS-BIN-001" if ext in (".exe", ".dll", ".so", ".dylib", ".pyc", ".class", ".wasm", ".pyo",
                                       ".pyd", ".node", ".scr", ".msi") else "UAS-BIN-002"
        st.add(rid, mrel)
        return
    if kind == "archive":
        if archive_type(head) == "ole" and "/embeddings/" in "/" + low:
            st.add("UAS-ARC-009", mrel)
            return
        if depth <= 0:
            st.add("UAS-ARC-004", mrel)
            return
        _scan(mrel, raw, depth - 1, st)
        return
    if has_zip_tail(raw):  # a zip hidden behind a picture or other data
        if depth <= 0:
            st.add("UAS-ARC-004", mrel)
        else:
            _scan(mrel, raw, depth - 1, st)
        return
    if ext in INERT_MEDIA_EXT:
        return
    if b"\0" in head:
        if "/embeddings/" in "/" + low or base.startswith("oleobject"):
            st.add("UAS-ARC-009", mrel)
        return  # other binary data (fonts, printer settings, pictures): nothing to run or read
    if kind == "other" and as_text(raw[:65536]) is None:
        return  # binary data without NUL bytes near the start: same
    text = decode_bytes(raw)
    if ext == ".rels":
        for m in _REL.finditer(text):
            tag = m.group()
            if _EXTERNAL.search(tag) and _REMOTE_REL.search(tag) and _REMOTE_TARGET.search(tag):
                st.add("UAS-ARC-008", mrel, tag)
                break
    if _TEXT_PART.search(name):
        text = xml_text(text)
    st.members.append((mrel, text))
