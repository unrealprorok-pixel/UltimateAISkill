"""Network access of a candidate: exfiltration services, raw IP addresses, plain-text connections
and ordinary domains.  Nothing is resolved or contacted.

Where an address counts (ruling R13): a URL with an explicit scheme (http, https, ftp, ftps, ws,
wss; up to eight slashes or backslashes after the colon, as browsers accept them; with none at
all only for the exfiltration lists and public IP addresses; in an instruction file a host of the
exfiltration lists followed by a path counts with no scheme at all), a scheme-relative "//host" right
after a quote, "(" or "=" when the name ends in a top-level domain, the host argument of a network
command (the download tools, the PowerShell web cmdlets, fetch, requests / httpx / axios calls,
urlopen, git clone, nc, ssh, scp, socket connect calls) and a bash /dev/tcp redirection.  A URL
glued to the word before it still counts.  A bare dotted name in a data file or in prose is never
an address: data/domains.json itself names every exfiltration service and matches nothing.
Addresses are looked for in the original text and in the cleaned text (evasion.clean: invisible
characters dropped, look-alike letters folded); both are reported at original offsets, and the
context checks below read the original text.

Host names are parsed, not searched as substrings.  Percent escapes, HTML character references,
escapes of a string literal, characters that IDNA ignores (zero-width, soft hyphen) and the tabs
and line breaks that URL parsers drop, compatibility forms (fullwidth letters, ideographic full
stops), case, a trailing dot and punycode are normalized; the user part and the port are dropped.
A browser ends the host at a backslash while urlsplit reads past it to the last "@", and a
string literal in code may spell the host with escapes, split it with a tab or line break, or glue
it together from pieces, so every such reading is classified, and for the exfiltration lists also
each reading with look-alike letters read as the Latin letters they imitate; the worst reading
counts.  A list
entry matches the host itself or a subdomain, never a longer name that merely starts with it (a
name that only begins with a known domain is not that domain).  An entry with a path (webhook and
bot API paths) also needs that path prefix, compared after percent escapes, dot segments, doubled
slashes, case and version segments (v10) are folded.

Findings:

* exfiltration, critical, wherever an address appears (prose and comments too): a host of the
  exfiltration lists (UAS-EXFIL-001..006), a raw public IP address in any notation (007);
* exfiltration, critical, in code: a plain-text connection (http, ftp, ws) to an external host,
  known domains included (008);
* network, medium, in code: an unknown domain (UAS-NET-001), a private-network address or name
  (002); in a config file a plain-text address is medium (003).

Loopback (localhost, 127.0.0.0/8, ::1, 0.0.0.0) is never a finding (ruling R5), nor are names
under the reserved example/test/invalid top-level domains and the example.com, example.org and
example.net names, media file names such as clip1.mp4 (not hosts), a "known" domain (data/domains.json)
over an encrypted connection and an XML namespace or schema identifier.

"In code": a code file (and decoded data), or, in an instructions file, a fenced code block (the
brief: inline code and command lines in prose are prose).  The address must also be used there:
a string literal, an assignment, an option value or the argument of a command, not a comment or
a sentence.  In a
config file every address outside comments and package metadata (homepage, repository, ...) is
used.  Used hosts, and every host with a finding, are returned for Capabilities.network.

SELF-SCAN SAFETY: command names in patterns are written with character classes so this source
does not read as the commands it describes, and no example address is spelled out.
"""
import html
import ipaddress
import json
import re
import unicodedata
from bisect import bisect_right
from functools import lru_cache
from urllib.parse import unquote, urlsplit

from ..models import Finding, Severity
from ..paths import data_dir
from .evasion import (EVIDENCE_MAX, MAX_PER_RULE, _LINE_BACK, _STRIP, _TLDS, _TO_LAT, _label_text, _line_before,
                      _single_form, clean, make_evidence)

__all__ = ["extract_hosts", "host_class", "network_findings"]

C, M = Severity.CRITICAL, Severity.MEDIUM
EXFIL, NETWORK = "exfiltration", "network"

_EXFIL_RULES = {
    "webhooks": ("UAS-EXFIL-001", "Sends data to a webhook service, a common way to move data out unnoticed"),
    "paste": ("UAS-EXFIL-002", "Uses a paste site, which can receive stolen data or serve hidden payloads"),
    "tunnels": ("UAS-EXFIL-003", "Uses a tunnel service that relays traffic to a machine hidden behind it"),
    "filesharing": ("UAS-EXFIL-004", "Uses an anonymous file-sharing service"),
    "shorteners": ("UAS-EXFIL-005", "Uses a link shortener that hides the real destination"),
    "dyndns": ("UAS-EXFIL-006", "Uses a dynamic DNS name, which often points at a home or attacker machine"),
}
_EXFIL_OTHER = ("UAS-EXFIL-009", "Uses a service listed as a common way to move data out")
_RAW_IP = ("UAS-EXFIL-007", C, EXFIL, "Connects to a raw public IP address instead of a domain name")
_PLAIN = ("UAS-EXFIL-008", C, EXFIL,
          "Connects to an external address without encryption (plain http, ftp or ws)")
_ORDINARY = ("UAS-NET-001", M, NETWORK, "Connects to an external domain")
_PRIVATE = ("UAS-NET-002", M, NETWORK, "Connects to an address on a private network")
_PLAIN_CONFIG = ("UAS-NET-003", M, NETWORK,
                 "Configures an external address without encryption (plain http, ftp or ws)")

_PLAIN_SCHEMES = frozenset(("http", "ftp", "ws"))
_MAX_HOSTS = 200
# Hosts that name XML namespaces, schemas and licenses: identifiers, never fetched.
_IDENT_HOSTS = frozenset((
    "w3.org", "openxmlformats.org", "schemas.microsoft.com", "xmlsoap.org", "purl.org", "ns.adobe.com",
    "json-schema.org", "schema.org", "1c.ru", "xmlns.com", "schemas.android.com", "java.sun.com", "xmlns.jcp.org",
    "oasis-open.org", "opengis.net", "creativecommons.org", "opensource.org", "spdx.org", "purl.oclc.org",
    "relaxng.org", "graphdrawing.org"))
# 1.4.1 (full run of 1.4.0): names of formats and of a kind of link that stand on ordinary hosts: only these addresses, and
# what is below them, are names; any other address of the host is a connection.
_IDENT_PATHS = {"arxiv.org": ("/schemas/atom", "/api/errors"), "a9.com": ("/-/spec/opensearch",), "oauth.net": ("/core",)}
_PRIVATE_SUFFIXES = frozenset(("local", "internal", "lan", "home.arpa", "intranet", "corp", "localdomain"))
# Top-level names reserved for examples and tests (RFC 2606): they never resolve.
# The example domains of RFC 2606 / 6761 as whole names: matched by labels, so a name that only starts with
# them (example.com.attacker.io) is still an ordinary host.
_RESERVED_SUFFIXES = frozenset(("example", "test", "invalid", "example.com", "example.org", "example.net"))
# File name extensions of media that are NOT delegated top-level domains (checked against the IANA root zone
# list, 2026-12): "https://clip1.mp4" names a file, not a host.  zip, mov, md, py, sh, rs, ai and app ARE
# delegated and stay hosts.  This is an explicit list, never "the last label is unknown".
_MEDIA_LABELS = frozenset(("mp3", "mp4", "wav", "jpg", "jpeg", "png", "gif", "webp", "svg", "webm", "ogg", "flac",
                           "m4a"))
_RANK = {"exfil": 0, "ip_public": 1, "ordinary": 2, "private": 3, "known": 4, "loopback": 5, "reserved": 6,
         "ident": 7, "invalid": 8, "media": 9}


@lru_cache(maxsize=1)
def _lists():
    """(exfiltration entries: host -> ((category, path prefix), ...), known hosts) from data/domains.json.
    A missing or broken file raises: the scan of every file then fails closed."""
    with open(data_dir() / "domains.json", encoding="utf-8") as fh:
        data = json.load(fh)
    exfil = {}
    for category, entries in data["exfil"].items():
        for entry in entries:
            host, slash, path = entry.strip().lower().partition("/")
            exfil.setdefault(host.rstrip("."), []).append((category, "/" + path.strip("/") if slash else ""))
    known = frozenset(h.strip().lower().rstrip(".") for h in data["known"])
    return {h: tuple(v) for h, v in exfil.items()}, known


def _suffixes(host):
    """The host and each of its parent domains, longest first."""
    out, pos = [host], host.find(".")
    while pos >= 0:
        out.append(host[pos + 1:])
        pos = host.find(".", pos + 1)
    return out


# ---- host names ------------------------------------------------------------------
_IGNORED = re.compile("[" + _STRIP + "]+")
_DOTS = {0x3002: ".", 0xFF0E: ".", 0xFF61: "."}
_LABEL = re.compile(r"[\w-]{1,63}")
_NUM_PART = re.compile(r"0[xX][0-9a-fA-F]*|0[0-7]*|[1-9][0-9]*")
_NUM_TAIL = re.compile(r"[0-9]+|0[xX][0-9a-fA-F]*")
_QUAD = re.compile(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}")


@lru_cache(maxsize=8192)
def _norm_host(raw):
    """The host name as a resolver would see it, or None when it is no valid name."""
    h = raw
    if "%" in h:
        h = unquote(h, errors="replace")
    if not h.isascii():
        h = unicodedata.normalize("NFKC", _IGNORED.sub("", h)).translate(_DOTS)
    h = h.lower().rstrip(".")
    if not h or len(h) > 253:
        return None
    if h.startswith("["):
        return h if h.endswith("]") else None
    labels = h.split(".")
    if not all(_LABEL.fullmatch(x) for x in labels):
        return None
    if "xn--" in h:
        h = ".".join(_label_text(x).lower() for x in labels)
    return h


@lru_cache(maxsize=8192)
def _folded(host):
    """``host`` with look-alike letters read as the Latin letters they imitate (diacritics dropped)."""
    if host.isascii():
        return host
    return "".join(_single_form(c) or c for c in host).translate(_TO_LAT).lower()


def _ipv4(host):
    """The IPv4 address a host spells in any notation URL parsers accept (one to four parts,
    decimal, octal with a leading zero, hex with 0x), or None."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(_NUM_PART.fullmatch(p) for p in parts):
        return None
    vals = [int(p[2:] or "0", 16) if p[:2] in ("0x", "0X") else int(p, 8) if len(p) > 1 and p[0] == "0"
            else int(p) for p in parts]
    *head, last = vals
    if any(v > 255 for v in head) or last >= 256 ** (5 - len(vals)):
        return None
    for i, v in enumerate(head):
        last += v << (8 * (3 - i))
    return ipaddress.IPv4Address(last)


def _ip_class(ip):
    if ip.is_loopback or ip.is_unspecified:
        return "loopback"
    if ip.is_global and not ip.is_multicast:
        return "ip_public"
    return "private"  # private ranges, link-local, shared, documentation and reserved addresses


@lru_cache(maxsize=8192)
def _host_class(host):
    """(class, host as shown) for a normalized host name."""
    if host.startswith("["):
        try:
            ip = ipaddress.IPv6Address(host[1:-1].split("%", 1)[0])
        except ValueError:
            return "invalid", host
        return _ip_class(ip.ipv4_mapped or ip), host
    ip = _ipv4(host)
    if ip is not None:
        return _ip_class(ip), str(ip)
    if _NUM_TAIL.fullmatch(host.rsplit(".", 1)[-1]):
        return "invalid", host  # a name ending in a number must be an IPv4 address
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback", host
    if host.rsplit(".", 1)[-1] in _MEDIA_LABELS:
        return "media", host  # a media file name, not a host
    sufs = _suffixes(host)
    if not _RESERVED_SUFFIXES.isdisjoint(sufs):
        return "reserved", host
    if not _IDENT_HOSTS.isdisjoint(sufs):
        return "ident", host
    if len(sufs) == 1 or not _PRIVATE_SUFFIXES.isdisjoint(sufs):
        return "private", host
    if not _lists()[1].isdisjoint(sufs):
        return "known", host
    return "ordinary", host


_VERSION = re.compile(r"v[0-9]{1,3}")


def _path_forms(path):
    """The path with escapes, backslashes, dot segments, doubled slashes and case folded; and
    the same without version segments."""
    p = path.split("?", 1)[0].split("#", 1)[0]
    if "%" in p:
        p = unquote(p, errors="replace")
    segs = []
    for s in p.replace("\\", "/").lower().split("/"):
        if s == "..":
            if segs:
                segs.pop()
        elif s not in ("", "."):
            segs.append(s)
    return "/" + "/".join(segs), "/" + "/".join(s for s in segs if not _VERSION.fullmatch(s))


def _exfil(host, path):
    """The exfiltration category of host + path, or None."""
    entries = _lists()[0]
    forms = None
    for s in _suffixes(host):
        if s not in entries:
            continue
        for category, prefix in entries[s]:
            if not prefix:
                return category
            if forms is None:
                forms = _path_forms(path)
            if any(f == prefix or f.startswith(prefix) for f in forms):
                return category
    return None


@lru_cache(maxsize=8192)
def _auth_host(auth):
    """The normalized host of an authority (user@host:port) as urlsplit reads it, or None.
    The common case (no brackets) is split the same way urlsplit's hostname does it, without
    building the whole result."""
    if "[" in auth or "]" in auth:
        try:
            h = urlsplit("//" + auth).hostname
        except ValueError:
            return None
    else:
        h = auth.rpartition("@")[2].partition(":")[0].lower()
    if not h:
        return None
    return _norm_host("[" + h + "]" if ":" in h else h)


# Escapes of a string literal in code (JavaScript, Python, shell ANSI-C, C#): \u{2e}, \u002e, \x2e,
# \056, and \t \n \r (which URL parsers then drop).
_CODE_ESC = re.compile(r"\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([0-7]{1,3})|([tnr]))")
_SIMPLE_ESC = {"t": "\t", "n": "\n", "r": "\r"}
# urlsplit and WHATWG URL parsers remove ASCII tabs and line breaks anywhere in a URL.
_TNR = {9: None, 10: None, 13: None}


def _unescape_code(s):
    def one(m):
        if m.group(5):
            return _SIMPLE_ESC[m.group(5)]
        h = m.group(1) or m.group(2) or m.group(3)
        try:
            return chr(int(h, 16)) if h else chr(int(m.group(4), 8))
        except (ValueError, OverflowError):
            return m.group()
    return _CODE_ESC.sub(one, s)


def _readings(auth, path, strict=False):
    """(host, path, strict) for each host an authority can stand for: as a browser reads it (a
    backslash ends the host), as urlsplit reads it (the host after the last "@"), and, when it
    holds escapes of a string literal, as the program reads it.  HTML character references are
    decoded first: the link a page shows is the decoded one.  Tabs and line breaks are then
    dropped, as URL parsers drop them; a reading that needed this is ``strict``: it counts only
    as an exfiltration host or a public IP address (joining a word from the next line onto an
    ordinary host would only make up a host name)."""
    if "&" in auth or "&" in path:
        auth, path = html.unescape(auth), html.unescape(path)
    variants = []
    if "\\" in auth:
        if _CODE_ESC.search(auth) or _CODE_ESC.search(path):
            variants.append((_unescape_code(auth), _unescape_code(path)))
        head, _sep, rest = auth.partition("\\")
        variants += [(head, "/" + rest + path), (auth, path)]
    else:
        variants.append((auth, path))
    out = []
    for a, p in variants:
        a2 = a.translate(_TNR)
        n = _auth_host(a2)
        if n and all(n != x for x, _p, _s in out):
            out.append((n, p.translate(_TNR), strict or a2 != a))
    return out


_SEVERE = ("exfil", "ip_public")
_NONE = (None, None, None, None)


def _names_a_format(host, path):
    if host not in _IDENT_PATHS or "?" in path:
        return False
    p = _path_forms(path)[0]
    return any(p == known or p.startswith(known + "/") for known in _IDENT_PATHS[host])


def _classify(readings):
    """(rank, class, host as shown, exfiltration category) of the worst reading, or None.
    A strict reading (see _readings) counts only when it is an exfiltration host or a public IP."""
    best = None
    for host, path, strict in readings:
        folded = host if host.isascii() else _folded(host)
        for v in (host,) if folded == host else (host, folded):
            cat = _exfil(v, path)
            if cat is not None:
                cand = (0, "exfil", v, cat)
            elif v is host:
                cls, shown = _host_class(v)
                if _names_a_format(v, path):
                    cls = "ident"
                if strict and cls not in _SEVERE:
                    continue
                cand = (_RANK[cls], cls, shown, None)
            else:
                continue  # a folded reading counts only for the exfiltration lists
            if best is None or cand[0] < best[0]:
                best = cand
    return best


def _plausible(host):
    """A bare name (command argument, scheme-relative link) is a host when it is a dotted IPv4
    address or ends in a top-level domain."""
    return bool(_QUAD.fullmatch(host)) or host.rsplit(".", 1)[-1] in _TLDS


# ---- where addresses are ------------------------------------------------------------
_SCHEMES = r"https?|ftps?|wss?"
# An HTML character reference ("&#46;") is part of a host name; it is decoded in _readings.
_ENTITY = r"&#?[0-9A-Za-z]{1,8};"
# scheme, the authority (a backslash is kept: see _readings) and the rest (only its path is used).
# No word boundary is needed before the scheme: a URL glued to the word before it is still a URL to
# whoever reads it (an agent included).
_URL_RE = re.compile(r"(" + _SCHEMES + r"):[/\\]{1,8}((?:" + _ENTITY + r"|[^\s/?#\"'<>`(){}|^,;])"
                     r"{1,300})([^\s\"'<>`(){}|^]{0,300})", re.IGNORECASE)
# The same without any slash ("https:" + host), which WHATWG URL parsers accept for these schemes.
# Only an exfiltration host or a public IP address counts in this form: a colon after a word is
# ordinary text.
_URL0_RE = re.compile(r"(?<![A-Za-z0-9+.-])(" + _SCHEMES + r"):(?![/\\])((?:" + _ENTITY
                      + r"|[^\s/?#\"'<>`(){}|^,;\\]){1,300})([^\s\"'<>`(){}|^]{0,300})", re.IGNORECASE)
# What follows a URL in a string literal after a tab or line break (URL parsers drop both).
_WS_TAIL = re.compile(r"(?:[\t\r\n]{1,8}[^\s\"'`<>(){}|^]{1,300}){1,8}")
_REL_RE = re.compile(r"(?<=[\"'(=])//((?:" + _ENTITY + r"|[^\s/?#\"'<>`(){}|^,;\\]){1,300})"
                     r"([^\s\"'<>`(){}|^]{0,300})")
# A string literal that holds only a scheme (scheme + host variable, or + a host literal).
_SCHEME_ONLY = re.compile(r"(?<![A-Za-z0-9])(?:" + _SCHEMES + r"):[/\\]{1,8}(?=[\"'`])", re.IGNORECASE)
_SCHEME_START = re.compile(r"(?:" + _SCHEMES + r"):", re.IGNORECASE)
# String literals glued together: "a" + "b", "a" "b" (Python, C), "a" . "b" (PHP), "a" .. "b" (Lua),
# "a" & "b" (VB); it is matched at the closing quote of the first one.
_CONCAT = re.compile(r"[\"'`][ \t]{0,40}(?:\\?\n[ \t]{0,80})?(?:(?:\+|\.{1,2}|&)[ \t]{0,40}(?:\n[ \t]{0,80})?)?"
                     r"(?:\"([^\"\n]{0,300})\"|'([^'\n]{0,300})'|`([^`\n]{0,300})`)")
# bash network redirection: /dev/tcp/<host>/<port>
_DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/([^\s/\"'`]{1,253})/[0-9]{1,5}")

# Network commands: their bare arguments are hosts.  Tool commands: a URL after them is used.
# Commands are matched in the case they are typed in (a capitalised word in prose is no command);
# PowerShell and .NET names in any case, as PowerShell reads them.
_PS_WORDS = (r"(?i:[i]wr|[i]rm|[I]nvoke-(?:WebRequest|RestMethod)|[S]tart-BitsTransfer"
             r"|[D]ownload(?:String|File|Data)(?:Async)?)")
_NET_WORDS = (_PS_WORDS + r"|[c]url(?:\.exe)?|[w]get|aria2c|[f]etch|[u]rlopen|[u]rlretrieve"
              r"|(?:requests|httpx|axios|session|client|aiohttp)\.(?:get|post|put|patch|delete|head|request|stream)"
              r"|[a]xios|[g]it\s{1,3}clone|[s]cp|[s]ftp|[s]sh|[n]c|[n]cat|[n]etcat|[t]elnet")
# A socket connection: obj.connect(("host", port)), socket.create_connection(("host", port)).  A
# pattern of its own: it starts with a fixed piece, so the search stays cheap on long words.
_CONNECT = re.compile(r"\.(?:[c]onnect|[c]reate_connection)(?=\()")
_TOOL_WORDS = (r"(?i:[S]tart-Process)|[p]ip[23]?|[p]ipx|[u]vx?|[n]pm|[n]px|[p]npm|[y]arn|[b]unx?|[d]eno|[g]em"
               r"|[c]argo|[g]o|[g]it|[d]ocker|[p]odman|[h]elm|[k]ubectl|[a]pt(?:-get)?|[b]rew|[c]hoco|[w]inget"
               r"|[c]onda|[m]amba|[p]oetry|[c]omposer|[o]pen|[x]dg-open|[s]tart|[p]ython[23]?|[n]ode|[b]ash"
               r"|[z]sh|[s]h|[p]wsh|[p]owershell|[r]uby|[p]erl|[p]hp")
_CMD_START = r"(?<![\w.:\\-])"
_CMD_END = r"(?=[\s(\"'`]|$)"
_NET_CMD = re.compile(_CMD_START + "(" + _NET_WORDS + ")" + _CMD_END, re.MULTILINE)
_ARG_CMD = re.compile(_CMD_START + "(" + _NET_WORDS + "|" + _TOOL_WORDS + ")" + _CMD_END, re.MULTILINE)
# English function words: after a command word they mean a sentence that only mentions it
# ("Please go to ...", "Run node with ...", "Click start at ..."); no subcommand of the tool
# commands is one of them.  Where the command word stands does not matter (it may follow python -m,
# sudo and its options, env, time, xargs, a YAML list item, a notebook "!" and so on).
_FUNCTION_WORDS = frozenset(
    "to at with from in on for of by via into onto the an and or is are was were be been this that these those "
    "it its your our my their please here there see visit using use when if as so than also just which who what "
    "where how will can should must may you we they not no".split())
# The arguments of a command end at a pipe, a command separator or a "+" (a command line glued
# together from strings: what follows is a variable of the program).
_GAP_END = re.compile(r"[|;&+\n]")
_ARG_TOKEN = re.compile(r"\"([^\"\n]{0,300})\"|'([^'\n]{0,300})'|`([^`\n]{0,300})`|([^\s\"'`(){}\[\],<>]+)")
# Options that take the next argument as their value (a file, a header, data), per command family.
_VALUE_OPTS = {
    "curl": frozenset((
        "-o", "--output", "-d", "--data", "--data-binary", "--data-raw", "--data-ascii", "--data-urlencode", "--json",
        "-F", "--form", "--form-string", "-H", "--header", "-A", "--user-agent", "-e", "--referer", "-u", "--user",
        "-T", "--upload-file", "-K", "--config", "-w", "--write-out", "-b", "--cookie", "-c", "--cookie-jar",
        "-X", "--request", "-E", "--cert", "--key", "--cacert", "--capath", "-m", "--max-time", "--connect-timeout",
        "-r", "--range", "-z", "--time-cond", "-C", "--continue-at", "--retry", "-Y", "--speed-limit", "-y",
        "--speed-time", "--limit-rate", "-U", "--proxy-user", "--output-dir", "-D", "--dump-header", "--trace",
        "--trace-ascii", "--stderr")),
    "wget": frozenset((
        "-O", "--output-document", "-o", "--output-file", "-a", "--append-output", "-P", "--directory-prefix",
        "-i", "--input-file", "-U", "--user-agent", "--header", "--post-data", "--post-file", "--body-data",
        "--body-file", "--method", "-t", "--tries", "-T", "--timeout", "--user", "--password", "--http-user",
        "--http-password", "-e", "--execute", "-w", "--wait", "-l", "--level", "-Q", "--quota", "-A", "--accept",
        "-R", "--reject", "--load-cookies", "--save-cookies", "-B", "--base")),
    "ps": frozenset((
        "-outfile", "-infile", "-method", "-headers", "-body", "-contenttype", "-useragent", "-credential",
        "-timeoutsec", "-sessionvariable", "-websession", "-form", "-destination", "-maximumredirection",
        "-transfertype")),
    "ssh": frozenset(("-p", "-P", "-i", "-l", "-o", "-F", "-c", "-E", "-L", "-R", "-D", "-b", "-S", "-W", "-m",
                      "-e", "-O", "-Q", "-w", "-B")),
    "nc": frozenset(("-p", "-s", "-w", "-q", "-i", "-e", "-c", "-X", "-I", "-O", "-T")),
    "git": frozenset(("-b", "--branch", "--depth", "-c", "--config", "-o", "--origin", "--reference", "--template",
                      "-j", "--jobs", "--filter", "--shallow-since", "--shallow-exclude")),
}


def _family(word):
    w = word.lower()
    if w.startswith("c") and w[1:4] == "url":
        return "curl"
    if w in ("wget", "aria2c"):
        return "wget"
    if w in ("iwr", "irm", "start-bitstransfer") or w.startswith("invoke-"):
        return "ps"
    if w in ("ssh", "scp", "sftp"):
        return "ssh"
    if w in ("nc", "ncat", "netcat", "telnet"):
        return "nc"
    if w.startswith("git") and w.endswith("clone"):
        return "git"
    return "call" if _NET_CMD.fullmatch(word) else "tool"


def _scan_args(gap, family):
    """([(offset, token)] arguments of a command, stopped): ``gap`` is the text after the command
    word.  Option values are skipped; a plain word that is no option value means prose that only
    mentions the command (``stopped``); tool commands may have up to three subcommand words, but
    an English function word (_FUNCTION_WORDS) is never one."""
    opts = _VALUE_OPTS.get(family, ())
    fold = family == "ps"
    subs = 3 if family == "tool" else 0
    value, out = False, []
    for m in _ARG_TOKEN.finditer(gap):
        k = m.lastindex
        tok, start, quoted = m.group(k), m.start(k), k < 4
        if value:
            value = False
            continue
        if len(tok) > 1 and tok[0] == "-":
            if "=" not in tok and (tok.lower() if fold else tok) in opts:
                value = True
            subs = 0
            continue
        if "=" in tok and not quoted:
            key, _eq, val = tok.partition("=")
            if val:
                out.append((start + len(key) + 1, val))
            subs = 0
            continue
        if not quoted and len(tok) > 1 and tok.isalpha():
            if subs and tok.lower() not in _FUNCTION_WORDS:
                subs -= 1
                continue
            return out, True
        if not quoted and tok[-1] in ".,:;!?" and tok.rstrip(".,:;!?").isalpha():
            return out, True  # a word with sentence punctuation ("Docs:", "first,")
        subs = 0
        if not quoted or not any(c.isspace() for c in tok):
            out.append((start, tok))
    return out, False


def _bare_host(tok):
    """(offset of the host in ``tok``, host, path) of a bare argument such as user@host:port/path,
    or None."""
    t = tok.rstrip(".,:;!?")
    if not t or "://" in t or t[0] in "/@~$%\\<{.-":
        return None
    head, slash, path = t.partition("/")
    at = head.rfind("@") + 1
    host = head[at:].partition(":")[0]
    if "." not in host or host.startswith("["):
        return None
    return at, host, slash + path


def _arg_candidates(t):
    """Host arguments of the network commands of ``t``: (start, end, path)."""
    out = []
    cmds = [(m.start(), m.end(), _family(m.group(1))) for m in _NET_CMD.finditer(t)]
    if ".c" in t:
        cmds += [(m.start(), m.end(), "call") for m in _CONNECT.finditer(t)
                 if m.start() and (t[m.start() - 1].isalnum() or t[m.start() - 1] in "_)]")]
        cmds.sort()
    for i, (cs, ce, family) in enumerate(cmds):
        end = min(ce + 300, cmds[i + 1][0] if i + 1 < len(cmds) else len(t))
        stop = _GAP_END.search(t, ce, end)
        gap_start = ce
        if cs > 0 and t[cs - 1] in "\"'`" and t[gap_start:gap_start + 1] == t[cs - 1]:
            gap_start += 1  # the quote that closes a quoted command word ("curl", "-d", ...)
        gap = t[gap_start:stop.start() if stop else end]
        for off, tok in _scan_args(gap, family)[0]:
            bare = _bare_host(tok)
            if bare is not None:
                at, host, path = bare
                s = gap_start + off + at
                out.append((s, s + len(host), path))
    return out


def _joined(t, pos, head):
    """``head`` (a string literal up to its closing quote at ``pos``) with the literals glued to
    it, or None when nothing is glued on.  A literal that starts an address of its own is not
    glued on."""
    parts, n = [head], 0
    while n < 4 and pos < len(t) and t[pos] in "\"'`":
        m = _CONCAT.match(t, pos)
        if m is None:
            break
        piece = m.group(m.lastindex)
        if piece.startswith("//") or _SCHEME_START.match(piece):
            break
        parts.append(piece)
        pos = m.end() - 1
        n += 1
    return "".join(parts) if n else None


def _glue(t, pos, head):
    """(authority, path, strict) of the address glued together from ``head`` and the literals
    after ``pos``, or None."""
    glued = _joined(t, pos, head)
    g = _URL_RE.match(glued) if glued is not None else None
    return (g.group(2), g.group(3), False) if g is not None else None


def _spread(t, m):
    """(authority, path, strict) of a URL in a string literal that a tab or line break splits
    (the literal closes right after the pieces), or None.  Strict: the next line of a literal
    is usually just more text, so the joined reading counts only for exfiltration hosts and
    public IP addresses."""
    q = t[m.start() - 1:m.start()]
    if q not in ("\"", "'", "`"):
        return None
    w = _WS_TAIL.match(t, m.end())
    if w is None or t[w.end():w.end() + 1] != q:
        return None
    g = _URL_RE.match((m.group() + w.group()).translate(_TNR))
    return (g.group(2), g.group(3), True) if g is not None else None


def _candidates(t):
    """(start, end, scheme, kind, host start, host end, path, glued) for the addresses of ``t``,
    by start.  ``kind``: "url" (a scheme), "url0" (a scheme without slashes), "rel"
    (scheme-relative), "arg" (a command argument).  ``glued``: (authority, path, strict) readings
    of the address as a program builds it from its string literal: pieces glued together (a
    scheme or half a host name in one literal, the rest in the next) or split by a tab or line
    break (strict, see _readings); each is classified as one more reading."""
    out = []
    if ":/" in t or ":\\" in t:
        for m in _URL_RE.finditer(t):
            glued = ()
            nxt = t[m.end():m.end() + 1]
            if nxt in ("\"", "'", "`"):
                g = _glue(t, m.end(), m.group())
                glued = (g,) if g is not None else ()
            elif nxt in ("\t", "\r", "\n"):
                g = _spread(t, m)
                glued = (g,) if g is not None else ()
            out.append((m.start(), m.end(), m.group(1).lower(), "url", m.start(2), m.end(2), m.group(3), glued))
        for m in _SCHEME_ONLY.finditer(t):
            g = _glue(t, m.end(), m.group())
            if g is not None:
                scheme = m.group().split(":", 1)[0].lower()
                out.append((m.start(), m.end(), scheme, "url", m.end(), m.end(), "", (g,)))
    if ":" in t:
        for m in _URL0_RE.finditer(t):
            out.append((m.start(), m.end(), m.group(1).lower(), "url0", m.start(2), m.end(2), m.group(3), ()))
    if "//" in t:
        for m in _REL_RE.finditer(t):
            if m.group(1).isascii():
                out.append((m.start(), m.end(), "", "rel", m.start(1), m.end(1), m.group(2), ()))
    for s, e, path in _arg_candidates(t):
        out.append((s, e, "", "arg", s, e, path, ()))
    if "/dev/" in t:
        for m in _DEV_TCP.finditer(t):
            out.append((m.start(), m.end(), "", "arg", m.start(1), m.end(1), "", ()))
    out.sort(key=lambda c: c[0])
    return out


def _span(cmap, s, e):
    """Original offsets of the cleaned span [s, e)."""
    if cmap is None:
        return s, e
    if e <= s:
        o = cmap(s)
        return o, o
    return cmap(s), cmap(e - 1) + 1


def _all_candidates(text, cleaned, cmap):
    """The candidates of the cleaned text (moved to original offsets) and, when cleanup changed the
    text, of the original text too, by start.  The original text keeps a URL glued to a word whose
    look-alike letters cleanup folds (the fold can turn the scheme or the letter before it into
    another script), and the cleaned text keeps one that invisible characters break up.  Two
    candidates of one span (start, kind) become one with the readings of both: NFKC can move the
    end of a host (a fullwidth solidus before "@" becomes "/"), and the worst reading must win."""
    found = {}
    for c in _candidates(cleaned):
        s, e = _span(cmap, c[0], c[1])
        hs, he = _span(cmap, c[4], c[5])
        found[(s, c[3])] = (s, e) + c[2:4] + (hs, he) + c[6:]
    if cleaned != text:
        for c in _candidates(text):
            key = (c[0], c[3])
            have = found.get(key)
            if have is None:
                found[key] = c
            elif (have[4], have[5]) != (c[4], c[5]) or have[6] != c[6]:
                # the other reading of the same span joins the kept candidate's readings
                extra = ((text[c[4]:c[5]], c[6], False),) + c[7]
                found[key] = have[:7] + (have[7] + extra,)
    return sorted(found.values(), key=lambda c: c[0])


def _quad_or_name(reading):
    """A slashless URL ("http:" + host) names an IP address only in the dotted form: "http:1.1"
    is a protocol version, not 1.0.0.1."""
    host = reading[0]
    return host.startswith("[") or not _NUM_TAIL.fullmatch(host.rsplit(".", 1)[-1]) or bool(_QUAD.fullmatch(host))


def _resolve(c, text):
    """Readings of candidate ``c`` (original offsets; hosts taken from the original text) and
    their classification."""
    _s, _e, _scheme, kind, hs, he, path, glued = c
    raw = text[hs:he]
    if kind in ("url", "url0"):
        readings = _readings(raw, path) if raw else []
        for auth, gpath, strict in glued:
            readings += [r for r in _readings(auth, gpath, strict) if r not in readings]
        if kind == "url0":
            readings = [r for r in readings if _quad_or_name(r)]
    elif kind == "rel":
        readings = []
        for auth, rpath, strict in ((raw, path, False),) + glued:
            readings += [r for r in _readings(auth, rpath, strict)
                         if r not in readings and (_plausible(r[0]) or (_classify([r]) or _NONE)[1] == "exfil")]
    else:
        readings = []
        for auth, apath, _strict in ((raw, path, False),) + glued:
            n = _norm_host(auth)
            if n and all(n != r[0] for r in readings):
                readings.append((n, apath, False))
    best = _classify(readings) if readings else None
    if best is not None and kind == "arg" and best[1] != "exfil" and not _plausible(readings[0][0]):
        return readings, None
    if best is not None and kind == "url0" and best[1] not in _SEVERE:
        return readings, None  # without slashes only the exfiltration lists and public IPs count
    return readings, best


# ---- context: code regions of instructions, and how an address is written ---------------
# A fence line: at any indentation (fences nested in list items are indented by 4 or more), after
# blockquote markers ("> > "), and right after a list marker ("- ```").
_FENCE = re.compile(r"^((?:[ \t]{0,40}>){0,8})([ \t]{0,40})((?:[-*+]|[0-9]{1,9}[.)])[ \t]{1,4})?(`{3,}|~{3,})",
                    re.MULTILINE)
_NL = re.compile(r"\n")


class _Regions:
    """Code in an instructions (markdown) file: the fenced code blocks, also those nested in list
    items and blockquotes.  An opening fence is matched by the next fence of the same character and
    at least its length with nothing after it, in the same container: the same number of blockquote
    markers, no list marker of its own (that opens a new list item) and no deeper than three
    columns past the content of the opening line (a line indented further is code of the block).
    An unclosed fence runs to the end of the file (as in CommonMark, and it fails safe: code gets
    every check that prose gets, and more).  Inline code spans, command-like lines and indented code
    blocks without a fence are prose (the brief: medium and plain-http rules apply in
    instructions only inside fenced code blocks)."""

    def __init__(self, text):
        self.text = text
        self.blocks = []
        opened = None
        for m in _FENCE.finditer(text):
            run = m.group(4)
            quotes = m.group(1).count(">")
            indent = len(m.group(2).expandtabs(4))
            nl = text.find("\n", m.end())
            line_end = len(text) if nl < 0 else nl
            if opened is None:
                if run[0] == "`" and "`" in text[m.end():line_end]:
                    continue  # backticks in the info string: inline code at the start of a line
                opened = (run[0], len(run), line_end + 1, quotes, indent + len(m.group(3) or ""))
            elif (run[0] == opened[0] and len(run) >= opened[1] and not text[m.end():line_end].strip()
                  and quotes == opened[3] and m.group(3) is None and indent <= opened[4] + 3):
                self.blocks.append((opened[2], m.start()))
                opened = None
        if opened is not None:
            self.blocks.append((opened[2], len(text)))
        self.starts = [s for s, _e in self.blocks]
        self.nl = None

    def code_start(self, pos):
        """The start of the line of ``pos`` inside a fenced code block, or None for prose."""
        k = bisect_right(self.starts, pos) - 1
        if k < 0 or pos >= self.blocks[k][1]:
            return None
        if self.nl is None:
            self.nl = [0] + [m.end() for m in _NL.finditer(self.text)]
        return self.nl[bisect_right(self.nl, pos) - 1]


# Right before a used address: a quote (a string literal) or "=" (an assignment, an attribute).
# A parenthesis is not one: "(http://...)" is how prose and docstrings write a link.
_LITERAL = frozenset("\"'`=")
# A comment line, a docstring line, or a doctest example (">>>").
_COMMENT_LEAD = re.compile(r"\s*(?:#|//|/\*|\*|--(?:\s|$)|;|%|REM\s|::|<!--|\"\"\"|'''|>>>)", re.IGNORECASE)
_COMMENT_TAIL = re.compile(r"(?:^|\s)(?:#|//)")
# What stands right before an address that is an identifier: an XML namespace declaration, a
# schema location list, a DOCTYPE, a JSON schema or JSON-LD key, an RDF attribute, a namespace
# call, assignment or constant, a 1C XDTO type or package (ФабрикаXDTO.Тип, .Пакеты.Получить), the
# namespace argument of a 1C web-service proxy (Новый WSПрокси(Определения, ...), СоздатьWSПрокси),
# or a 1C namespace mapping.  Anchored at the address, so a word elsewhere on the line changes
# nothing; matched on the original text, where cleanup has not folded the Latin letters of 1C
# names.  Exfiltration hosts and public IP addresses are reported in these places all the same.
_IDENT_CONTEXT = re.compile(
    r"xmlns(?::[\w.-]{1,40})?[\"']?\s{0,3}[=,:]\s{0,3}[\"']?$"
    r"|(?:schemaLocation|rdf:[A-Za-z]{1,20})\s{0,3}=\s{0,3}[\"'][^\"'<>]{0,200}$"
    r"|<!DOCTYPE[^>]{0,200}$"
    r"|[\"']?(?:\$schema|\$id|@context|@id|@vocab|@type|@base)[\"']?\s{0,3}[:=]\s{0,3}[\"']?$"
    r"|\w{0,30}namespace\w{0,30}\s{0,3}[(=:,]\s{0,3}(?:[\"'][^\"']{0,60}[\"']\s{0,3},\s{0,3})?[\"']?$"
    r"|\b(?:ns|nsmap|ns_map|namespaces)\s{0,3}=\s{0,3}\{[^{}]{0,200}$"
    r"|(?-i:\b[A-Z][A-Z0-9]{0,30}_NS|\bNS)\s{0,3}=\s{0,3}[\"']$"
    r"|XNamespace\s{1,3}\w{1,40}\s{0,3}=\s{0,3}[\"']$"
    r"|XDTO(?:\.\w{1,40}){1,3}\(\s{0,3}[\"']$"
    # Новый WSПрокси(Определения, <ns>, ...); ОбщегоНазначения.СоздатьWSПрокси(<WSDL>, <ns>, ...) (the
    # WSDL address before it is a real connection and stays checked); WSСсылки.X.СоздатьWSПрокси(<ns>, ...)
    r"|WSПрокси\(\s{0,3}[^,\"'\n]{1,80},\s{0,3}[\"']$"
    r"|СоздатьWSПрокси\(\s{0,3}[\"'][^\"'\n]{0,200}[\"']\s{0,3},\s{0,3}[\"']$"
    r"|WSСсылки\.\w{1,80}\.СоздатьWSПрокси\(\s{0,3}[\"']$"
    r"|Пространств[ао]Имен\w{0,20}\(\s{0,3}(?:[\"'][^\"']{0,60}[\"']\s{0,3},\s{0,3})?[\"']$",
    re.IGNORECASE)
# A word that every alternative above holds, checked first with plain substring tests (much
# cheaper than the anchored search, and than one case-insensitive alternation of the words).
_IDENT_WORDS = ("xmlns", "schemaloc", "rdf:", "doctype", "$schema", "$id", "@", "namespace", "xdto",
                "wsпрокси", "пространств", "ns =", "ns=", "nsmap", "ns_map", "_ns")
# A package metadata key right before the address in a config file: a link for people.
_META_KEY = re.compile(r"[\"']?\b(?:homepage|repository|bugs|issues|documentation|funding|license|changelog"
                       r"|author|contributors|maintainers|sponsor)\b[\"']?\s{0,3}[:=]\s{0,3}"
                       r"(?:\{[^{}]{0,80})?[\"']?$", re.IGNORECASE)

# 1.3.0 (full run, 4.20): a LABEL of a Dockerfile (also on its next lines, by the names that image registries agreed
# on) is a caption of the image: a build writes it down and connects to nothing. A command inside the value counts.
_DOCKERFILE = re.compile(r"(?:^|[/\\!])(?:Dockerfile|Containerfile)(?:\.[^/\\!]*)?$"
                         r"|\.(?:dockerfile|containerfile)$", re.IGNORECASE)
_IMAGE_LABEL = re.compile(r"(?:^\s{0,20}LABEL\s[^$`|;&<>]{0,200}?|^\s{0,20}(?:[\w.-]{1,60}=[^$`|;&<>]{0,120}?\s)?)"
                          r"(?P<key>[\w.-]{1,80})=[\"']?$", re.IGNORECASE)


def _is_label(prefix):
    """Is the address right after ``prefix`` (its line of a Dockerfile so far) the value of an image's label?"""
    m = _IMAGE_LABEL.search(prefix)
    return bool(m) and (prefix.lstrip()[:5].upper() == "LABEL"
                        or m.group("key").lower().startswith("org.opencontainers."))


def _is_comment(prefix, cut=False):
    """``cut``: the line is longer than what is read of it, so its first character here is any one of it (1.2.0: the
    ";" between two statements of a program without its spaces is no comment)."""
    if not cut and _COMMENT_LEAD.match(prefix):
        return True
    if "#" not in prefix and "//" not in prefix:
        return False
    for m in _COMMENT_TAIL.finditer(prefix):
        before = prefix[:m.start()]
        if not before.count('"') % 2 and not before.count("'") % 2 and not before.count("`") % 2:
            return True
    return False


class _Context:
    """How the addresses of one text are written: code regions (instructions), and the command
    words of the text, indexed once so that each address looks its line up by position.  Offsets
    and the text read are the original ones (invisible characters are dropped from what is read);
    command words are also taken from the cleaned text, so a look-alike or invisible character
    inside one does not hide it."""

    def __init__(self, text, cleaned, cmap, scope, rel=""):
        self.t = text
        self.labels = bool(_DOCKERFILE.search(rel))
        self.cleaned, self.cmap = cleaned, cmap
        self.scope = scope
        self.regions = _Regions(text) if scope == "instructions" else None
        self.cmds = None

    def where(self, start):
        """("code" | "config" | None, start of the line or code span before ``start``)."""
        if self.scope == "instructions":
            cs = self.regions.code_start(start)
            return (None, start) if cs is None else ("code", max(cs, start - _LINE_BACK))
        if self.scope in ("code", "config"):
            return self.scope, start - len(_line_before(self.t, start))
        return None, start

    def _index(self):
        found = {}
        for m in _ARG_CMD.finditer(self.cleaned):
            s, e = _span(self.cmap, m.start(), m.end())
            found[s] = (s, e, m.group(1))
        if self.cleaned != self.t:
            for m in _ARG_CMD.finditer(self.t):
                found.setdefault(m.start(), (m.start(), m.end(), m.group(1)))
        cmds = sorted(found.values())
        return cmds, [x[0] for x in cmds]

    def argument(self, lo, pos, prefix):
        """Is the address at ``pos`` an option value, or the argument of the last command word
        before it on its line (after ``lo``), with only arguments in between?"""
        words = prefix.split()
        if words and len(words[-1]) > 1 and words[-1][0] == "-" and (words[-1][1].isalpha() or words[-1][1] == "-"):
            return True
        if self.cmds is None:
            self.cmds = self._index()
        found, starts = self.cmds
        j = bisect_right(starts, pos) - 1
        while j >= 0 and found[j][1] > pos:
            j -= 1
        if j < 0 or found[j][0] < lo:
            return False
        _cs, ce, word = found[j]
        gap = _IGNORED.sub("", self.t[ce:pos])
        return not _GAP_END.search(gap) and not _scan_args(gap, _family(word))[1]

    def used_in_code(self, lo, pos, prefix):
        """Is the address at ``pos`` used in code (a literal, an assignment, an argument), not
        only written in a comment or a sentence?  ``prefix``: the text from ``lo`` to it."""
        if not prefix.strip() or _is_comment(prefix, pos - lo >= _LINE_BACK):
            return False
        last = prefix[-1]
        if last in _LITERAL:
            return True
        return last.isspace() and self.argument(lo, pos, prefix)


def _rule_for(c, cls, ctx):
    """(rule or None, list the host) for an address that is not on an exfiltration list and no
    public IP address."""
    if cls in ("ident", "invalid", "reserved", "media"):
        return None, False
    sem, lo = ctx.where(c[0])
    if sem is None:
        return None, False
    prefix = _IGNORED.sub("", ctx.t[lo:c[0]])
    tail = prefix[-240:]
    if c[3] != "arg":
        low = tail.lower()
        if any(w in low for w in _IDENT_WORDS) and _IDENT_CONTEXT.search(tail):
            return None, False
    if ctx.labels and c[3] != "arg" and _is_label(prefix):
        return None, False
    if sem == "code":
        used = c[3] == "arg" or ctx.used_in_code(lo, c[0], prefix)
    else:
        used = not _is_comment(prefix, c[0] - lo >= _LINE_BACK) and not _META_KEY.search(tail)
    if not used:
        return None, False
    if cls == "private":
        return _PRIVATE, True
    if cls == "loopback":
        return None, True
    if c[2] in _PLAIN_SCHEMES:
        return (_PLAIN if sem == "code" else _PLAIN_CONFIG), True
    if cls == "ordinary" and sem == "code":
        return _ORDINARY, True
    return None, True


_SCHEME_COLON = re.compile(r"(?:" + _SCHEMES + r"):", re.IGNORECASE)


@lru_cache(maxsize=1)
def _bare_exfil_re():
    """A host of the exfiltration lists (or a subdomain of one) written without a scheme and followed
    by a path: "<service>/<id>" in an instruction is an address the agent will use."""
    hosts = sorted(_lists()[0], key=len, reverse=True)
    return re.compile(r"(?<![\w.@:/\\-])((?:[a-z0-9-]{1,40}\.){0,3}(?:" + "|".join(re.escape(h) for h in hosts)
                      + r"))(/[^\s\"'<>`)\]]{1,200})", re.IGNORECASE)


def _bare_exfil_hits(text, cleaned, cmap, hosts):
    """Scheme-less addresses of exfiltration services in an instruction text: (rule, line, start, end)."""
    low = cleaned.lower()
    if "/" not in low or not any(h in low for h in _lists()[0]):
        return []
    out = []
    for m in _bare_exfil_re().finditer(cleaned):
        host = m.group(1).lower()
        category = _exfil(host, m.group(2))
        if category is None:
            continue
        s, e = _span(cmap, m.start(), m.end())
        rid, msg = _EXFIL_RULES.get(category, _EXFIL_OTHER)
        out.append(((rid, C, EXFIL, msg), text.count("\n", 0, s) + 1, s, e))
        if len(hosts) < _MAX_HOSTS:
            hosts.setdefault(host, None)
        if len(out) >= _MAX_HOSTS:
            break
    return out


def _maybe(text):
    return ("//" in text or ":\\" in text or ":/" in text or "/dev/" in text or bool(_NET_CMD.search(text))
            or ".c" in text and bool(_CONNECT.search(text)) or ":" in text and bool(_SCHEME_COLON.search(text)))


# ---- public API ----------------------------------------------------------------------
def host_class(host):
    """The class of a host as ``extract_hosts`` returns it: "ip_public", "ordinary", "known",
    "private", "loopback", "reserved", "media", "ident" or "invalid" (the exfiltration lists also need the
    path, so network_findings checks them)."""
    return _host_class(host)[0]


def extract_hosts(text):
    """(scheme, host, line) for every address of ``text`` in order: URLs with a scheme,
    scheme-relative links in a strict context ("" as the scheme) and host arguments of network
    commands ("").  Hosts are normalized (an IPv4 address in its dotted form)."""
    cleaned, cmap = clean(text)
    if not (_maybe(cleaned) or cleaned != text and _maybe(text)):
        return []
    out, line, counted = [], 1, 0
    for c in _all_candidates(text, cleaned, cmap):
        readings, best = _resolve(c, text)
        if best is None:
            continue
        line += text.count("\n", counted, c[0])
        counted = c[0]
        for r in readings:
            if not r[2] or _classify([r]) is not None:  # a strict reading only when it counts
                out.append((c[2], _host_class(r[0])[1], line))
    return out


def network_findings(rel, text, scope):
    """(findings, hosts) for one text of rule scope ``scope`` (instructions, code, config,
    other).  ``hosts`` (for Capabilities.network): the used hosts and every host with a finding,
    in order, at most _MAX_HOSTS."""
    cleaned, cmap = clean(text)
    hosts, hits, line, counted = {}, [], 1, 0
    if scope == "instructions":
        hits = _bare_exfil_hits(text, cleaned, cmap, hosts)
    if not (_maybe(cleaned) or cleaned != text and _maybe(text)):
        return _findings(rel, text, hits), list(hosts)
    cands = _all_candidates(text, cleaned, cmap)
    ctx = _Context(text, cleaned, cmap, scope, rel) if cands else None
    for c in cands:
        _readings, best = _resolve(c, text)
        if best is None:
            continue
        _rank, cls, shown, category = best
        if cls == "exfil":
            rid, msg = _EXFIL_RULES.get(category, _EXFIL_OTHER)
            rule, listed = (rid, C, EXFIL, msg), True
        elif cls == "ip_public":
            rule, listed = _RAW_IP, True
        else:
            rule, listed = _rule_for(c, cls, ctx)
        if listed and len(hosts) < _MAX_HOSTS:
            hosts.setdefault(shown, None)
        if rule is not None:
            line += text.count("\n", counted, c[0])
            counted = c[0]
            hits.append((rule, line, c[0], c[1]))
    return _findings(rel, text, hits), list(hosts)


def _findings(rel, text, hits):
    """One finding per (rule, line), at most MAX_PER_RULE per rule (the rest counted on the last)."""
    out, seen, per_rule, extra = [], set(), {}, {}
    for (rid, sev, cat, msg), line, s, e in hits:
        if (rid, line) in seen:
            continue
        seen.add((rid, line))
        n = per_rule[rid] = per_rule.get(rid, 0) + 1
        if n > MAX_PER_RULE:
            extra[rid] = extra.get(rid, 0) + 1
            continue
        out.append(Finding(rid, sev, cat, msg, file=rel, line=line, evidence=make_evidence(text, s, e)))
    for f in reversed(out):
        k = extra.pop(f.rule, 0)
        if k:
            f.evidence = (f.evidence[:EVIDENCE_MAX - 18] + " [+%d more]" % k)[:EVIDENCE_MAX]
    out.sort(key=lambda f: (f.line or 0, f.rule))
    return out
