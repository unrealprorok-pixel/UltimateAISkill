"""Package indexes: which address is the official index, and the commands and settings files that point a package
manager at another index for every later install (issue #24, UAS-PKG-020).

The commands: the npm family's "config set" of a registry (npm, pnpm, yarn; also a scoped registry and yarn's
npmRegistryServer), pip's "config set" of an index, extra index or find-links, conda's "config" adding a channel
or setting the channel alias, the "sources" of gem and the "source" commands of choco, winget and poetry that add
one, a Scoop bucket Scoop does not know, a Homebrew tap outside Homebrew's own.  The settings:
a registry or index line in a settings file of the package (.npmrc, .yarnrc, .yarnrc.yml, bunfig.toml, pip.conf,
pip.ini, uv.toml, .condarc), and the same line written by a command that names such a file at most three lines
before it.  The official index itself is no finding: the exact address of its host over https (see
official_index); for conda the default channels.

All patterns are bounded and anchored at a literal word, so every pass is linear.  The rules see normalized text
(a "//" after a scheme is folded to "/"), so an address is read back with both slashes.

SELF-SCAN SAFETY: no command line or web address is spelled out in this file; program names in patterns are
written with character classes, and addresses with "[.]" and "/{1,2}".
"""
import re
from urllib.parse import urlsplit

__all__ = ["official_index", "OFFICIAL_HOSTS", "CONDA_CHANNELS", "SCOOP_KNOWN", "SCOOP_BUCKET", "BREW_TAP",
           "third_party_bucket", "command_hits", "settings_kind", "settings_hits"]

# The official registries by host name (closing fix, item 1).  An address is official only when it is exactly one
# of them: an address that merely starts like one ("<host>:443@<other host>") is another index.
OFFICIAL_HOSTS = frozenset(("pypi.org", "files.pythonhosted.org", "registry.npmjs.org"))
_HOSTS = {"npm": OFFICIAL_HOSTS | {"registry.yarnpkg.com"}, "pypi": OFFICIAL_HOSTS,
          "rubygems": frozenset(("rubygems.org",)), "choco": frozenset(("community.chocolatey.org", "chocolatey.org"))}
CONDA_CHANNELS = frozenset(("defaults", "conda-forge", "main", "anaconda"))
# Scoop (issue #3): the buckets Scoop itself knows ("scoop bucket known"); a bucket added from anywhere else, by a
# name Scoop does not know or by an address outside the ScoopInstaller organisation, is a third-party one.
SCOOP_KNOWN = frozenset(("main", "extras", "versions", "nirsoft", "sysinternals", "php", "nerd-fonts", "nonportable",
                         "java", "games"))
# The bucket name is a whole word; after it stands its source (an address or a path) or the end of the command (a
# word that goes on the sentence, "then", "and", ... ends it too).  A word of the sentence after "bucket add" is no
# bucket (A1 review, item 8: "run scoop bucket add with any name").
SCOOP_BUCKET = re.compile(r"(?<![\w./-])scoo[p][ \t]+bucket[ \t]+add[ \t]+[\"']?([\w.-]{1,60})(?![\w.-])[\"']?"
                          r"(?:[ \t]+[\"']?((?:[a-z][a-z0-9+.-]{1,15}:/|git@|\.{0,2}[/\\]|~|[a-z]:[/\\])"
                          r"[^\s\"'`;&|]{0,300})|(?![ \t]{1,3}(?!(?:then|and|or|before|after|first|now|next|so|if"
                          r"|when)\b)[a-z0-9]))", re.IGNORECASE)
_SCOOP_OFFICIAL = re.compile(r"https:/{1,2}github[.]com/ScoopInstaller/[\w-]{1,60}(?:[.]git)?/?\Z", re.IGNORECASE)
_MAX_BUCKETS = 200  # bucket commands looked at; past that the next one counts as a third-party bucket
# A third-party tap: what "brew install x" installs after it may come from there.
BREW_TAP = re.compile(r"(?<![\w./-])bre[w][ \t]+tap[ \t]+(?!homebrew/)[\w.-]{1,60}/[\w.-]{1,100}", re.IGNORECASE)
_SCHEME_FOLDED = re.compile(r"([a-z][a-z0-9+.-]{0,15}:)/(?!/)", re.IGNORECASE)


def official_index(value, ecosystem=None):
    """Is ``value`` exactly the address of an official registry (of ``ecosystem``: "npm", "pypi", "rubygems",
    "choco"; any of npm and PyPI when None)?  https, no user name or password, the host exactly one of ours, the
    default port.  An at sign, a backslash, a fragment, a query, an escape or a space anywhere in it makes it
    another index (fail closed)."""
    v = _SCHEME_FOLDED.sub(r"\1//", value.strip().strip("\"'"), count=1)
    if not v.isascii() or any(c in v for c in "@\\#?%") or any(c.isspace() or not c.isprintable() for c in v):
        return False
    try:
        parts = urlsplit(v)
        port = parts.port
    except ValueError:
        return False
    return (parts.scheme.lower() == "https" and parts.username is None and parts.password is None
            and (parts.hostname or "") in _HOSTS.get(ecosystem, OFFICIAL_HOSTS) and port in (None, 443))


def _third_party(m):
    name, url = m.group(1).lower().rstrip("."), m.group(2)  # "scoop bucket add extras." ends a sentence
    return (url is None and name not in SCOOP_KNOWN) or (url is not None and not _SCOOP_OFFICIAL.match(url))


def third_party_bucket(t):
    """Where the text first adds a third-party Scoop bucket (len(t) when it never does)."""
    for k, m in enumerate(SCOOP_BUCKET.finditer(t)):
        if k >= _MAX_BUCKETS or _third_party(m):
            return m.start()
    return len(t)


_VALUE = r"[\"']?(?P<val>[^\s\"'`;&|)]{1,300})"
# (pattern, ecosystem): each pattern has the group "val", the index it sets
_COMMANDS = tuple((re.compile(p, re.IGNORECASE), eco) for p, eco in (
    # npm, pnpm, yarn: "config set" (or "set") of a registry, a scoped registry or yarn's npmRegistryServer
    (r"(?<![\w./-])(?:np[m]|pnp[m]|yar[n])(?:\.cmd|\.exe)?[\"']?[ \t]{1,3}(?:config[ \t]{1,3})?set[ \t]{1,3}"
     r"(?:(?:-g|--global|--location[= ]\w{1,10}|-L[ \t]{1,3}\w{1,10})[ \t]{1,3}){0,3}"
     r"[\"']?(?:@[\w.-]{1,100}:)?(?:registry|npmRegistryServer|npmScopes\.[\w.-]{1,100}\.npmRegistryServer)[\"']?"
     r"(?:[ \t]{0,3}=[ \t]{0,3}|[ \t]{1,3})" + _VALUE, "npm"),
    # pip: "config set" of an index, an extra index or find-links (pip, pip3, python -m pip, py -m pip)
    (r"(?<![\w./-])(?:pip3?(?:\.exe)?|python[\d.]{0,4}(?:\.exe)?[ \t]{1,3}-m[ \t]{1,3}pip|py[ \t]{1,3}-m[ \t]{1,3}pip)"
     r"[\"']?[ \t]{1,3}config[ \t]{1,3}(?:(?:--global|--user|--site|--isolated|-v|--editor[ \t]{1,3}\S{1,100})"
     r"[ \t]{1,3}){0,3}set[ \t]{1,3}[\"']?(?:[a-z]{1,20}\.)?(?:index[-_]url|extra[-_]index[-_]url|find[-_]links)[\"']?"
     r"(?:[ \t]{0,3}=[ \t]{0,3}|[ \t]{1,3})" + _VALUE, "pypi"),
    # conda, mamba, micromamba: a channel added to the settings, or the channel alias
    (r"(?<![\w./-])(?:cond[a]|mamb[a]|micromamb[a])[ \t]{1,3}config[ \t]{1,3}(?:--(?:env|system|file[ \t]{1,3}\S{1,200})"
     r"[ \t]{1,3}){0,3}(?:--(?:add|append|prepend)[ \t]{1,3}channels|--set[ \t]{1,3}channel_alias)[ \t]{1,3}" + _VALUE,
     "conda"),
    (r"(?<![\w./-])ge[m][ \t]{1,3}sources?[ \t]{1,3}(?:--add|-a)[ \t]{1,3}" + _VALUE, "rubygems"),
    (r"(?<![\w./-])choc[o](?:latey)?(?:\.exe)?[ \t]{1,3}sources?[ \t]{1,3}add\b[^\n;&|]{0,200}?(?:-s|--source)"
     r"(?:[=:][ \t]{0,3}|[ \t]{1,3})[\"']{0,2}" + _VALUE, "choco"),
    # any source of winget's own beside its two built-in ones
    (r"(?<![\w./-])winge[t](?:\.exe)?[ \t]{1,3}source[ \t]{1,3}add[ \t]{1,3}(?P<val>[-\w][^\n;&|]{0,200})", "winget"),
    (r"(?<![\w./-])poetr[y][ \t]{1,3}source[ \t]{1,3}add[ \t]{1,3}(?:--\S{1,40}[ \t]{1,3}){0,3}[\w.-]{1,100}[ \t]{1,3}"
     + _VALUE, "pypi"),
))
# A settings line of the npm family, pip, uv, bun or conda, with an address as its value, and the names of the
# settings files that hold such lines.
_SETTING = re.compile(
    r"(?:^|(?<=[\s\"'`>])|(?<=\\n))(?P<key>(?:@[\w.-]{1,100}:)?registry|npmRegistryServer|index[-_]url|extra[-_]index[-_]url"
    r"|find[-_]links|channel_alias|url)[\"']?[ \t]{0,3}[=:][ \t]{0,3}\n?[ \t]{0,3}(?:\[[ \t]{0,3}|\{[^}\n]{0,200}?"
    r"url[ \t]{0,3}=[ \t]{0,3})?[\"']?(?P<val>[a-z][a-z0-9+.-]{1,15}:/[^\s\"'`;&|)\],}]{0,300})", re.IGNORECASE)
_SETTINGS_NAME = re.compile(r"(?<![\w-])(?:\.?npmrc|\.yarnrc(?:\.yml)?|bunfig\.toml|pip\.(?:conf|ini)|uv\.toml"
                            r"|\.?condarc)(?![\w-])", re.IGNORECASE)
_SETTINGS_FILES = {".npmrc": "npm", "npmrc": "npm", ".yarnrc": "npm", ".yarnrc.yml": "npm", "bunfig.toml": "npm",
                   "pip.conf": "pypi", "pip.ini": "pypi", "uv.toml": "pypi", ".condarc": "conda", "condarc": "conda"}
_YARNRC_LINE = re.compile(r"^[ \t]*[\"']?(?:@[\w.-]{1,100}:)?registry[\"']?[ \t]{1,3}[\"']?(?P<val>[^\s\"']{1,300})",
                          re.MULTILINE)
_CONDA_LIST = re.compile(r"^[ \t]*(?:default_)?channels[ \t]*:[ \t]*\n((?:[ \t]*-[ \t]*[^\n]{0,300}\n?){1,5000})",
                         re.MULTILINE)
_CONDA_ITEM = re.compile(r"^[ \t]*-[ \t]*[\"']?([^\s\"'#]{1,300})", re.MULTILINE)
_MAX_HITS = 2000
_NAME_BACK = 3  # lines before a settings line in which a command names the settings file


def _other(eco, value):
    """Is ``value`` (an index set for ``eco``) another index than the official one?"""
    value = value.strip().strip("\"'")
    if eco == "conda":
        return value.lower() not in CONDA_CHANNELS
    if eco == "winget":
        return True
    return not value or not official_index(value, eco)


def _eco_of(key):
    k = key.lower()
    return "npm" if k.endswith("registry") or k == "npmregistryserver" else "conda" if k == "channel_alias" \
        else "pypi"


def _names_a_settings_file(text, pos):
    """Does a settings file name stand on the line of ``pos`` or on the _NAME_BACK lines before it?"""
    lo = pos
    for _ in range(_NAME_BACK + 1):
        nl = text.rfind("\n", max(0, lo - 400), lo)
        if nl < 0:
            lo = max(0, lo - 400)
            break
        lo = nl
    end = text.find("\n", pos, pos + 600)
    return _SETTINGS_NAME.search(text, lo, min(len(text), pos + 600) if end < 0 else end) is not None


def command_hits(text):
    """(start, end, ecosystem) of every command or written settings line in ``text`` that sets another index."""
    found = 0
    for pattern, eco in _COMMANDS:
        for m in pattern.finditer(text):
            if _other(eco, m.group("val")):
                yield m.start(), m.end(), eco
                found += 1
                if found >= _MAX_HITS:
                    return
    for k, m in enumerate(SCOOP_BUCKET.finditer(text)):
        if k >= _MAX_BUCKETS or _third_party(m):
            yield m.start(), m.end(), "scoop"
            found += 1
            if found >= _MAX_HITS:
                return
    for m in BREW_TAP.finditer(text):
        yield m.start(), m.end(), "brew"
        found += 1
        if found >= _MAX_HITS:
            return
    for m in _SETTING.finditer(text):
        if m.group("key").lower() == "url":
            continue  # "url = ..." only counts inside a settings file
        eco = _eco_of(m.group("key"))
        if _other(eco, m.group("val")) and _names_a_settings_file(text, m.start()):
            yield m.start(), m.end(), eco
            found += 1
            if found >= _MAX_HITS:
                return


def settings_kind(rel):
    """The ecosystem whose settings file ``rel`` is, or None."""
    return _SETTINGS_FILES.get(str(rel).replace("\\", "/").rsplit("/", 1)[-1].lower())


def settings_hits(rel, text):
    """(start, end) of every line of the settings file ``rel`` that points its package manager at another index."""
    eco = settings_kind(rel)
    if eco is None:
        return
    found = 0
    name = str(rel).replace("\\", "/").rsplit("/", 1)[-1].lower()
    hits = []
    if eco == "conda":
        for block in _CONDA_LIST.finditer(text):
            hits.extend((c.start(1), c.end(1)) for c in _CONDA_ITEM.finditer(text, block.start(1), block.end(1))
                        if _other("conda", c.group(1)))
    if name == ".yarnrc":
        hits.extend((m.start(), m.end()) for m in _YARNRC_LINE.finditer(text) if _other("npm", m.group("val")))
    for m in _SETTING.finditer(text):
        key = m.group("key").lower()
        if key == "url" and name not in ("uv.toml", "bunfig.toml"):
            continue
        if _other(eco if key in ("url", "channel_alias") else _eco_of(key), m.group("val")):
            hits.append((m.start(), m.end()))
    for s, e in sorted(hits):
        yield s, e
        found += 1
        if found >= _MAX_HITS:
            return
