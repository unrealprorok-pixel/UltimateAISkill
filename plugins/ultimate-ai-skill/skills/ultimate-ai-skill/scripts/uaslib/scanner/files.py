"""File classification for the static scanner (no candidate code is ever run)."""
from pathlib import Path

INSTRUCTION_EXT = {".md", ".mdx", ".txt", ".rst", ".adoc"}
CODE_EXT = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".psm1",
    ".bat", ".cmd", ".rb", ".pl", ".lua", ".go", ".rs",
    ".vbs", ".vbe", ".jsx", ".tsx", ".php", ".pyw", ".command", ".hta", ".wsf", ".wsh",
    ".applescript", ".scpt", ".fish", ".psd1", ".ps1xml", ".reg", ".desktop", ".service",
    ".plist", ".awk", ".tcl", ".r", ".jl", ".kts", ".groovy", ".swift", ".java", ".cs",
    ".c", ".cpp", ".h",
}
INERT_MEDIA_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
}
CONFIG_EXT = {".json", ".toml", ".yaml", ".yml", ".ini", ".cfg", ".env", ".csv", ".tsv"}
BINARY_EXT = {
    ".exe", ".dll", ".so", ".dylib", ".pyc", ".class", ".wasm",
    ".pyo", ".pyd", ".node", ".scr", ".msi",
}
ARCHIVE_EXT = {
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl",
}
SHELL_DOTFILES = {
    ".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile", ".zshenv", ".bash_login",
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


def read_head(path, n=1024):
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


def is_inert_media(path):
    return Path(path).suffix.lower() in INERT_MEDIA_EXT


def classify(path):
    """Return one of: instructions, code, config, binary, archive, other."""
    path = Path(path)
    name = path.name.lower()
    ext = path.suffix.lower()
    if name.endswith((".tar.gz", ".tar.bz2", ".tar.xz")):
        return "archive"
    if ext in BINARY_EXT:
        return "binary"
    if ext in ARCHIVE_EXT:
        return "archive"
    head = read_head(path)
    if has_binary_signature(head):
        return "binary"  # an executable disguised under a harmless extension
    if head.startswith(b"#!"):
        return "code"  # any script with an interpreter line
    if name in SHELL_DOTFILES:
        return "code"
    if name == ".env" or name.startswith(".env."):
        return "config"
    if ext in INSTRUCTION_EXT:
        return "instructions"
    if ext in CODE_EXT:
        return "code"
    if ext in CONFIG_EXT:
        return "config"
    if ext == "" and b"\0" not in head:
        return "instructions"
    return "other"
