"""Archives and office documents inside a candidate, inspected in memory.

Nothing is extracted to disk and nothing is run.

Limits (``SCAN_LIMITS``, the quarantine limits: file count, per-file and total
bytes) are shared by every archive of one candidate scan and every nesting
level (pass the same ``ScanState`` to each call).  An archive that would unpack
to more than 100 times its size (from 1 MB of output), a member whose declared
size is over the limit or whose own ratio exceeds 100, and a tar header block
over 64 KiB (long names, pax records) are not read: each is an ``unscannable``
finding.  Every limit that stops reading is a finding; nothing stops silently.

Paths: a member is named ``<outer>!<member>``, nested ones
``<outer>!<inner.zip>!<member>`` (member names over 300 characters are cut);
findings and returned member texts use that name as their ``file``.

Members are decoded like files at the top level (byte-order marks, UTF-16
without one, NUL bytes, any extension).  Only real pictures and fonts (the
bytes match the extension) are skipped.  Office documents (docx/xlsx/pptx and
OpenDocument) are zip files: their text parts are returned as plain text (XML
tags removed, so text split into runs is joined again), macros and embedded
objects are findings, and a relationship that loads a template or object from
outside the document is a finding.
"""
import codecs
import html
import io
import re
import tarfile
import zipfile
import zlib

from ..models import Finding, Severity
from ..quarantine import Limits
from .evasion import (as_text, decompress_stream, looks_like_text, media_matches, noisy_lines,
                      stream_length)
from .files import PROGRAM_EXT, archive_type, classify_name, decode_bytes, kind_by_name

C, H = Severity.CRITICAL, Severity.HIGH
SCAN_LIMITS = Limits()
MAX_RATIO = 100
RATIO_MIN_SIZE = 65536
ARCHIVE_RATIO_MIN = 1_000_000
HEADER_MAX = 65536
NAME_MAX = 300

_MSG = {
    "UAS-ARC-001": (C, "unscannable", "Contains a password-protected archive whose contents cannot be inspected"),
    "UAS-ARC-002": (H, "unscannable", "Contains an archive in a format the scanner cannot inspect"),
    "UAS-ARC-003": (H, "unscannable", "Contains an archive that may be a decompression bomb and was not read"),
    "UAS-ARC-004": (H, "unscannable", "Contains archives nested deeper than the scanner follows"),
    "UAS-ARC-005": (H, "unscannable",
                    "An archive is damaged or uses an unsupported method and was not fully inspected"),
    "UAS-ARC-006": (H, "unscannable", "Archives hold more files or data than the scanner limits allow"),
    "UAS-ARC-007": (H, "binary", "An office document contains macros that cannot be reviewed as text"),
    "UAS-ARC-008": (H, "remote_exec", "An office document loads a template or object from outside the document"),
    "UAS-ARC-009": (H, "binary", "An office document embeds an object or program that cannot be inspected"),
    "UAS-ARC-010": (Severity.MEDIUM, "unscannable",
                    "A compressed file is cut short; the part that could be unpacked was inspected"),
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
_REL = re.compile(r"<Relationship\b[^<>]{0,4000}>", re.IGNORECASE)
_REMOTE_REL = re.compile(r"/(?:attachedTemplate|oleObject|frame|subDocument|externalLinkPath|package)\"",
                         re.IGNORECASE)
_EXTERNAL = re.compile(r"TargetMode\s{0,3}=\s{0,3}\"External\"", re.IGNORECASE)
_BINARY_EXT = (".exe", ".dll", ".so", ".dylib", ".pyc", ".class", ".wasm", ".pyo", ".pyd", ".node", ".scr", ".msi")
_EXT_MIME = {
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
    ".ico": "image/x-icon", ".bmp": "image/bmp", ".tif": "image/tiff", ".tiff": "image/tiff",
    ".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf",
    ".eot": "application/vnd.ms-fontobject",
}


def member_scope(name, text="", polyglot=False):
    """Rule scope for a returned member: extracted document text reads like instructions.

    ``polyglot``: the member's own bytes parse as an archive and its name has no extension (see
    ``ScanState.polyglots``).  Only such a member is of unknown type ("other") when its text is
    mostly binary; any other name keeps the scope a file of that name has at the top level."""
    inner = name.rsplit("!", 1)[-1]
    if _TEXT_PART.search(inner):
        return "instructions"
    if text.startswith("#!"):
        return "code"
    if polyglot and kind_by_name(inner) is None and not looks_like_text(text):
        return "other"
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


def reads_as_text(name):
    """Does the name say text (instructions, code, config, or no extension at all)?  Such a file
    is also read as text when its bytes parse as an archive (a polyglot)."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return kind_by_name(base) in ("instructions", "code", "config") or "." not in base.lstrip(".")


def has_zip_tail(data):
    """True when a zip directory ends the data (a zip appended to an image, say)."""
    return b"PK\x05\x06" in data[-65557:]


def _packed_spans(raw):
    """Sorted (start, end, packed) byte ranges of ``raw`` that hold archive data.  ``packed``:
    compressed data that is inspected unpacked (a deflated zip member, a gzip/bzip2/xz stream),
    so its bytes are nothing a reader sees; otherwise archive structures and stored data, which
    are binary noise with, possibly, text in between.  Bytes outside every range are no archive
    data at all.  None: the layout is not known (a damaged stream)."""
    kind = archive_type(raw[:1024])
    cap = max(MAX_RATIO * len(raw), ARCHIVE_RATIO_MIN)
    if kind in ("gzip", "bz2", "xz", "tar"):
        if kind == "tar":
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:", tarinfo=_BoundedTarInfo) as tf:
                while tf.next() is not None:
                    pass
                end = min(tf.offset, len(raw))
        else:
            end = stream_length(raw, kind, min(cap, SCAN_LIMITS.max_file_bytes))
            if end is None:
                return None
        while end < len(raw) and raw[end] == 0:  # the zero blocks that end a tar, zero padding
            end += 1
        return [(0, end, kind != "tar")]
    if kind not in ("zip", None):
        return None
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        infos = sorted(zf.infolist(), key=lambda i: i.header_offset)
        first = min([i.header_offset for i in infos] + [zf.start_dir])
    last = raw.rfind(b"PK\x05\x06") + 22
    if not 0 <= first <= last:
        return None
    spans, pos = [], first
    if sum(i.file_size for i in infos) <= cap:
        # a member is unpacked (in pieces, see stream_length) only within the limits the archive
        # pass reads members by; one it does not read is not known to be compressed data
        left = SCAN_LIMITS.max_total_bytes
        for info in infos:
            off = info.header_offset
            start = off + 30 + int.from_bytes(raw[off + 26:off + 28], "little") \
                + int.from_bytes(raw[off + 28:off + 30], "little")
            if info.compress_type != zipfile.ZIP_DEFLATED or start < pos or raw[off:off + 4] != b"PK\x03\x04":
                continue
            limit = min(info.file_size, SCAN_LIMITS.max_file_bytes, left)
            size = stream_length(raw[start:start + info.compress_size], "deflate", limit)
            left -= min(info.file_size, left)
            if size is None or start + size > last:
                continue
            spans += [(pos, start, False), (start, start + size, True)]
            pos = start + size
    return spans + [(pos, last, False)]


def unicode_view(raw, text):
    """What the hidden-character checks read of a file that is text and an archive at once
    (``text`` is ``raw`` decoded).  Archive structures and stored data are binary noise for
    them (``noisy_lines``) and compressed data is left out (``_packed_spans``), but whatever
    stands before the first member of a zip, after the end of its directory (the archive comment
    included), after a compressed stream or after the end of a tar archive is no archive data and
    is read in full: control characters there are findings however the lines are padded.  Line
    numbers match ``text``."""
    try:
        spans = _packed_spans(raw)
    except Exception:  # not an archive the layout of which is known
        spans = None
    if spans is None:
        return noisy_lines(text)
    out, pos = [], len(codecs.BOM_UTF8) if raw.startswith(codecs.BOM_UTF8) else 0
    for start, end, packed in spans:
        out.append(raw[pos:start].decode("utf-8", errors="replace"))
        out.append("\n" * raw.count(b"\n", start, end) if packed
                   else noisy_lines(raw[start:end].decode("utf-8", errors="replace")))
        pos = max(pos, end)
    out.append(raw[pos:].decode("utf-8", errors="replace"))
    view = "".join(out)
    if view.count("\n") != text.count("\n"):
        return noisy_lines(text)  # decoded as UTF-16 or the like: byte offsets say nothing
    return view


class ScanState:
    """Counters shared by all archives of one candidate scan."""

    def __init__(self, limits=None):
        self.limits = limits or SCAN_LIMITS
        self.files = 0
        self.total = 0
        # members returned as text whose bytes also parse as an archive, with no extension:
        # member path -> the text for the hidden-character checks (see unicode_view)
        self.polyglots = {}


class _Run:
    def __init__(self, state):
        self.state = state
        self.limits = state.limits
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

    def room(self, rel, size):
        """True if a member of ``size`` bytes may be read; else a finding (None: skip it only)."""
        st, lim = self.state, self.limits
        if size > lim.max_file_bytes:
            self.add("UAS-ARC-003", rel, "declared size %d bytes" % size)
            return None
        if st.files >= lim.max_files or st.total + size > lim.max_total_bytes:
            self.add("UAS-ARC-006", rel)
            return False
        return True

    def took(self, size):
        self.state.files += 1
        self.state.total += size


def _name(rel, name):
    name = name.replace("\\", "/").lstrip("/")
    if len(name) > NAME_MAX:
        name = name[:NAME_MAX] + "..."
    return name, rel + "!" + name


def scan_archive(rel, data, depth=2, state=None):
    """Inspect an archive in memory: (findings, [(member path, text)]) for the text rules.

    ``depth`` is how many levels of archives inside this one are opened; ``state`` carries
    the limits shared with the other archives of the same scan."""
    run = _Run(state if state is not None else ScanState())
    _scan(rel, data, depth, run)
    return run.findings, run.members


def _scan(rel, data, depth, run):
    kind = archive_type(data[:1024])
    if kind is None and has_zip_tail(data):
        kind = "zip"
    if kind == "zip":
        _zip(rel, data, depth, run)
    elif kind in ("gzip", "bz2", "xz", "tar"):
        _tar_or_stream(rel, data, kind, depth, run)
    elif kind is None and data and as_text(data[:65536]) is not None:
        run.members.append((rel, decode_bytes(data)))  # a text file under an archive name
    elif kind is None and not data:
        return
    else:
        run.add("UAS-ARC-002", rel, kind or "unknown format")


def _zip(rel, data, depth, run):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = [i for i in zf.infolist() if not i.is_dir()]
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, OSError, EOFError, RuntimeError):
        run.add("UAS-ARC-005", rel)
        return
    unpacked = sum(i.file_size for i in infos if not i.flag_bits & 0x1)
    if unpacked >= ARCHIVE_RATIO_MIN and unpacked > MAX_RATIO * max(len(data), 1):
        run.add("UAS-ARC-003", rel, "unpacks to %d bytes from %d" % (unpacked, len(data)))
        return
    with zf:
        for info in infos:
            name, mrel = _name(rel, info.filename)
            if info.flag_bits & 0x1:
                run.add("UAS-ARC-001", mrel)
                continue
            ok = run.room(mrel, info.file_size)
            if ok is False:
                return
            if ok is None:
                continue
            if info.file_size >= RATIO_MIN_SIZE and info.file_size > MAX_RATIO * max(info.compress_size, 1):
                run.add("UAS-ARC-003", mrel, "compression ratio over %d" % MAX_RATIO)
                continue
            try:
                with zf.open(info) as fh:
                    raw = fh.read(info.file_size + 1)
            except NotImplementedError:
                run.add("UAS-ARC-005", mrel, "unsupported compression method")
                continue
            except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError, ValueError):
                run.add("UAS-ARC-005", mrel)
                continue
            if len(raw) > info.file_size:
                run.add("UAS-ARC-003", mrel, "member larger than declared")
                continue
            run.took(len(raw))
            _member(mrel, name, raw, depth, run)


class _HeaderTooLarge(Exception):
    pass


class _BoundedTarInfo(tarfile.TarInfo):
    """Refuses long-name, pax and sparse header blocks over HEADER_MAX before they are read."""

    def _proc_member(self, tarfile_obj):
        if self.type in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.GNUTYPE_SPARSE,
                         tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE) and self.size > HEADER_MAX:
            raise _HeaderTooLarge(self.size)
        return super()._proc_member(tarfile_obj)


_TAR_ERRORS = (tarfile.TarError, OSError, EOFError, zlib.error, ValueError)


def _tar_or_stream(rel, data, kind, depth, run):
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*", tarinfo=_BoundedTarInfo)
    except _HeaderTooLarge:
        run.add("UAS-ARC-003", rel, "oversized tar header")
        return
    except _TAR_ERRORS:
        tf = None
    except Exception:  # lzma errors and the like: not a tar archive
        tf = None
    if tf is None:
        if kind == "tar":
            run.add("UAS-ARC-005", rel)
            return
        _single_stream(rel, data, kind, depth, run)
        return
    with tf:
        _tar_members(rel, data, tf, depth, run)


def _single_stream(rel, data, kind, depth, run):
    base = rel.rsplit("!", 1)[-1].rsplit("/", 1)[-1]
    inner = base.rsplit(".", 1)[0] if "." in base else base + ".out"
    name, mrel = _name(rel, inner)
    lim, st = run.limits, run.state
    cap = min(lim.max_file_bytes, max(0, lim.max_total_bytes - st.total),
              max(MAX_RATIO * len(data), ARCHIVE_RATIO_MIN))
    out, complete, truncated = decompress_stream(data, kind, cap)
    if out is None:
        run.add("UAS-ARC-005", rel)
    elif not complete:
        run.add("UAS-ARC-003", mrel, "decompressed size over the limit")
    else:
        if truncated:  # what unpacked is inspected; the cut itself is reported
            run.add("UAS-ARC-010", rel)
        run.took(len(out))
        _member(mrel, name, out, depth, run)


def _tar_members(rel, data, tf, depth, run):
    budget = max(MAX_RATIO * len(data), ARCHIVE_RATIO_MIN)
    while True:
        try:
            info = tf.next()
        except _HeaderTooLarge:
            run.add("UAS-ARC-003", rel, "oversized tar header")
            return
        except Exception:  # damaged stream (tar, gzip, bzip2 or xz errors)
            run.add("UAS-ARC-005", rel)
            return
        if info is None:
            return
        if tf.offset > budget:  # whole-archive ratio, measured on the unpacked stream
            run.add("UAS-ARC-003", rel, "unpacks to more than %d times its size" % MAX_RATIO)
            return
        if not info.isreg():
            continue
        name, mrel = _name(rel, info.name)
        if tf.offset + info.size > budget:
            run.add("UAS-ARC-003", rel, "unpacks to more than %d times its size" % MAX_RATIO)
            return
        if not run.room(mrel, info.size):
            return  # skipping a member would still unpack it: stop here
        try:
            fh = tf.extractfile(info)
            raw = fh.read(info.size) if fh is not None else b""
        except Exception:
            run.add("UAS-ARC-005", mrel)
            return
        run.took(len(raw))
        _member(mrel, name, raw, depth, run)


def _member(mrel, name, raw, depth, run):
    head = raw[:1024]
    low = name.lower()
    base = low.rsplit("/", 1)[-1]
    ext = base[base.rfind("."):] if "." in base else ""
    embedded = "/embeddings/" in "/" + low
    if base.startswith("vbaproject") and base.endswith(".bin"):
        run.add("UAS-ARC-007", mrel)
        return
    kind = classify_name(name, head)
    if kind == "binary":
        run.add("UAS-BIN-001" if ext in _BINARY_EXT or ext in PROGRAM_EXT or not ext else "UAS-BIN-002", mrel)
        return
    if kind == "archive" or has_zip_tail(raw):
        if archive_type(head) == "ole" and embedded:
            run.add("UAS-ARC-009", mrel)
            return
        if depth <= 0:
            run.add("UAS-ARC-004", mrel)
        else:
            _scan(mrel, raw, depth - 1, run)
        if reads_as_text(name):  # a script or document that also parses as an archive
            text = decode_bytes(raw)
            run.members.append((mrel, text))
            if kind_by_name(name) is None:
                run.state.polyglots[mrel] = text if looks_like_text(text) else unicode_view(raw, text)
        return
    if ext in _EXT_MIME and media_matches(_EXT_MIME[ext], raw):
        return  # a real picture or font
    if embedded and as_text(raw[:65536]) is None:
        run.add("UAS-ARC-009", mrel)
        return
    text = decode_bytes(raw)
    if ext == ".rels":
        for m in _REL.finditer(text):
            tag = m.group()
            if _EXTERNAL.search(tag) and _REMOTE_REL.search(tag):
                run.add("UAS-ARC-008", mrel, tag)
                break
    if _TEXT_PART.search(name):
        text = xml_text(text)
    run.members.append((mrel, text))
