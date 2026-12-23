"""File classification for the static scanner (no candidate code is ever run)."""
import codecs
import re
from pathlib import Path

INSTRUCTION_EXT = {".md", ".mdx", ".txt", ".rst", ".adoc"}
CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".psm1",
    ".bat", ".cmd", ".rb", ".pl", ".lua", ".go", ".rs",
    ".vbs", ".vbe", ".jsx", ".tsx", ".php", ".pyw", ".command", ".hta", ".wsf", ".wsh",
    ".applescript", ".scpt", ".fish", ".psd1", ".ps1xml", ".reg", ".desktop", ".service",
    ".plist", ".awk", ".tcl", ".r", ".jl", ".kts", ".groovy", ".swift", ".java", ".cs",
    ".c", ".cpp", ".h", ".bsl", ".os",
}
INERT_MEDIA_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
}
CONFIG_EXT = {".json", ".toml", ".yaml", ".yml", ".ini", ".cfg", ".env", ".csv", ".tsv"}
# 1.1.3: other names a compiled program has openly; the name promises no picture or text, so it hides nothing
PROGRAM_EXT = frozenset({".bin", ".o", ".a", ".lib", ".obj", ".elf", ".out", ".run", ".appimage", ".ko", ".com"})
BINARY_EXT = {
    ".exe", ".dll", ".so", ".dylib", ".pyc", ".class", ".wasm",
    ".pyo", ".pyd", ".node", ".scr", ".msi",
}
ARCHIVE_EXT = {
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl",
}
SHELL_DOTFILES = {
    ".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile", ".zshenv", ".bash_login",
    ".envrc",  # shell code that direnv sources when the folder is entered
}
# Files without an extension that are documents, not programs (LICENSE, LICENSE-MIT, README, ...).  Any
# other file without an extension is code: an interpreter runs it whatever its name is.  One list for the
# scanner and the quick check (meta).
DOC_NAME = re.compile(r"(?:LICEN[CS]E|UNLICENSE|COPYING|NOTICE|README|CHANGELOG|CHANGES|HISTORY|AUTHORS|"
                      r"CONTRIBUTORS|CONTRIBUTING|CODEOWNERS|OWNERS|MAINTAINERS|VERSION|PATENTS|SECURITY|TODO)"
                      r"(?:[-_][A-Z0-9_-]*)?")
# build and task files without an extension: their recipes are commands that a tool runs
CODE_NAMES = {
    "makefile", "gnumakefile", "dockerfile", "containerfile", "justfile", "rakefile", "vagrantfile",
    "jenkinsfile",
}

# (signature, name) -- only trusted together with a NUL byte in the first KiB,
# so text files that merely start with "MZ" are not mistaken for programs.
MAGIC = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)
PYC_MAGIC_TAIL = b"\r\n"  # CPython bytecode: 2 magic bytes then CR LF
# Containers the scanner cannot open (zip, gzip, bzip2, xz and tar are recognised in code).
ARCHIVE_MAGIC = (
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"MSCF\0\0\0\0", "cab"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"xar!", "xar"),
    (b"LZIP", "lzip"),
)


def read_head(path, n=1024):
    """The first KiB: enough for every signature (tar's is at offset 257)."""
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def has_binary_signature(head):
    """True for known executable magic combined with a NUL byte."""
    if b"\0" not in head:
        return False
    if head.startswith(MAGIC):
        return True
    return len(head) >= 4 and head[2:4] == PYC_MAGIC_TAIL


def executable_signature(data):
    """A strict check for data that carries no file name (decoded blocks): ELF and Mach-O magic,
    a universal Mach-O or Java class header, "MZ" with a real PE header behind it, or a CPython
    bytecode header (magic 2900-4999 + CR LF).  Two-byte magics alone are too likely in random
    bytes."""
    if data.startswith((b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                        b"\xcf\xfa\xed\xfe")):
        return True
    if data.startswith(b"\xca\xfe\xba\xbe") and len(data) >= 28:
        # universal Mach-O (a few architectures with known CPU types) or a Java class file
        count = int.from_bytes(data[4:8], "big")
        cpu = int.from_bytes(data[8:12], "big") & 0xFFFFFF
        major = int.from_bytes(data[6:8], "big")
        return (1 <= count <= 20 and cpu in (7, 12, 18)) or (data[4:6] == b"\0\0" and 45 <= major <= 80)
    if data.startswith(b"MZ") and len(data) >= 0x40:
        off = int.from_bytes(data[0x3C:0x40], "little")
        return data[off:off + 4] == b"PE\0\0"
    if len(data) >= 17 and data[2:4] == b"\r\n":
        magic = int.from_bytes(data[0:2], "little")
        if 3390 <= magic <= 4999:  # Python 3.7+: flags word, then a marshalled code object
            return int.from_bytes(data[4:8], "little") in (0, 1, 3) and data[16] in (0x63, 0xE3)
        if 2900 <= magic < 3390:  # older headers are 8 or 12 bytes long
            return data[8] in (0x63, 0xE3) or data[12] in (0x63, 0xE3)
    return False


def archive_type(head):
    """Container format from the first bytes, or None."""
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head[:3] == b"BZh" and head[4:10] == b"\x31\x41\x59\x26\x53\x59":
        return "bz2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head[257:262] == b"ustar":
        return "tar"
    for magic, name in ARCHIVE_MAGIC:
        if head.startswith(magic):
            return name
    return None


def is_doc_name(name):
    """Is this file name (no extension) the name of a document?"""
    return DOC_NAME.fullmatch(name.replace("\\", "/").rsplit("/", 1)[-1].upper()) is not None


def extensionless_kind(lname):
    """The kind of a text file without an extension: a document name and the dot files of tools
    (.gitignore, ...) are text; anything else may be a program (fail closed)."""
    return "instructions" if lname.startswith(".") or is_doc_name(lname) else "code"


def is_inert_media(path):
    return Path(path).suffix.lower() in INERT_MEDIA_EXT


def kind_by_name(name):
    """What the file name alone says: instructions, code, config, binary, archive, or None."""
    lname = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    dot = lname.rfind(".")
    ext = lname[dot:] if dot > 0 else ""
    if lname.endswith((".tar.gz", ".tar.bz2", ".tar.xz")) or ext in ARCHIVE_EXT:
        return "archive"
    if ext in BINARY_EXT:
        return "binary"
    if lname in SHELL_DOTFILES or lname in CODE_NAMES:
        return "code"
    if lname == ".env" or lname.startswith(".env."):
        return "config"
    for kind, exts in (("instructions", INSTRUCTION_EXT), ("code", CODE_EXT), ("config", CONFIG_EXT)):
        if ext in exts:
            return kind
    return None


def classify_name(name, head):
    """Classify by file name and first bytes: instructions, code, config, binary, archive, other."""
    lname = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    dot = lname.rfind(".")
    ext = lname[dot:] if dot > 0 else ""
    if lname.endswith((".tar.gz", ".tar.bz2", ".tar.xz")):
        return "archive"
    if ext in BINARY_EXT:
        return "binary"
    if ext in ARCHIVE_EXT:
        return "archive"
    if has_binary_signature(head):
        return "binary"  # an executable disguised under a harmless extension
    if archive_type(head):
        return "archive"  # office documents, packages, or an archive under another name
    if head.startswith(b"#!"):
        return "code"  # any script with an interpreter line
    if lname in SHELL_DOTFILES or lname in CODE_NAMES:
        return "code"
    if lname == ".env" or lname.startswith(".env."):
        return "config"
    if ext in INSTRUCTION_EXT:
        return "instructions"
    if ext in CODE_EXT:
        return "code"
    if ext in CONFIG_EXT:
        return "config"
    if ext == "" and b"\0" not in head:
        return extensionless_kind(lname)
    return "other"


def classify(path):
    """Return one of: instructions, code, config, binary, archive, other."""
    path = Path(path)
    return classify_name(path.name, read_head(path))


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
