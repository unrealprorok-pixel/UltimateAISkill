"""Package indexes: which address is the official index, and the commands and settings files that point a package
manager at another index for every later install (issue #24, UAS-PKG-020).

The commands: the npm family's "config set" of a registry (npm, pnpm, yarn; also a scoped registry and yarn's
npmRegistryServer), pip's "config set" of an index, extra index or find-links, conda's "config" adding a channel
or setting the channel alias, the "sources" of gem and the "source" commands of choco, winget and poetry that add
one, a Scoop bucket Scoop does not know, a Homebrew tap outside Homebrew's own.  The settings:
a registry or index line in a settings file of the package (.npmrc, .yarnrc, .yarnrc.yml, bunfig.toml, pip.conf,
pip.ini, uv.toml, .condarc), and the same line written by a command that names such a file at most three lines
before it.  The official index itself is no finding: the exact address of its host over https (see
official_index); for conda the default channels.  Each hit says whether it is weighty (UAS-PKG-020, high) or one of
the narrower forms (UAS-PKG-021, medium; A2 review, item 4): see the comment above _LOOPBACK.

All patterns are bounded and anchored at a literal word, so every pass is linear.  The rules see normalized text
(a "//" after a scheme is folded to "/"), so an address is read back with both slashes.

SELF-SCAN SAFETY: no command line or web address is spelled out in this file; program names in patterns are
written with character classes, and addresses with "[.]" and "/{1,2}".
"""
import re
from bisect import bisect_left
from urllib.parse import urlsplit

__all__ = ["official_index", "OFFICIAL_HOSTS", "CONDA_CHANNELS", "SCOOP_KNOWN", "SCOOP_BUCKET", "BREW_TAP",
           "third_party_bucket", "command_hits", "settings_kind", "settings_hits"]

# The official registries by host name (closing fix, item 1).  An address is official only when it is exactly one
# of them: an address that merely starts like one ("<host>:443@<other host>") is another index.
OFFICIAL_HOSTS = frozenset(("pypi.org", "files.pythonhosted.org", "registry.npmjs.org"))
_HOSTS = {"npm": OFFICIAL_HOSTS | {"registry.yarnpkg.com"}, "pypi": OFFICIAL_HOSTS,
          "rubygems": frozenset(("rubygems.org",)), "choco": frozenset(("community.chocolatey.org", "chocolatey.org")),
          "go": frozenset(("proxy.golang.org",))}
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


# A-fix2: a tap or bucket line is the high form when an install with that manager follows it (in a code file the
# install itself is no finding, so the line alone must carry it); alone it stays medium.
_INSTALL_AFTER = {"brew": re.compile(r"(?<![\w./-])bre[w][ \t]+(?:re)?install(?![\w-])", re.IGNORECASE),
                  "scoop": re.compile(r"(?<![\w./-])scoo[p][ \t]+install(?![\w-])", re.IGNORECASE)}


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
    (r"(?<![\w./-])(?:np[m]|pnp[m]|yar[n])(?:\.cmd|\.exe)?[\"']?[ \t]{1,3}"
     r"(?:config[ \t]{1,3}(?:(?:-g|--global|--location[= ]\w{1,10})[ \t]{1,3}){0,2})?set[ \t]{1,3}"
     r"(?:(?:-g|--global|--location[= ]\w{1,10}|-L[ \t]{1,3}\w{1,10})[ \t]{1,3}){0,3}"
     r"[\"']?(?P<scope>@[\w.-]{1,100}:|npmScopes\.[\w.-]{1,100}\.)?(?:registry|npmRegistryServer)[\"']?"
     r"(?:[ \t]{0,3}=[ \t]{0,3}|[ \t]{1,3})" + _VALUE, "npm"),
    # pip: "config set" of an index, an extra index or find-links (pip, pip3, python -m pip, py -m pip)
    (r"(?<![\w./-])(?:pip3?(?:\.exe)?|python[\d.]{0,4}(?:\.exe)?[ \t]{1,3}-m[ \t]{1,3}pip|py[ \t]{1,3}-m[ \t]{1,3}pip)"
     r"[\"']?[ \t]{1,3}config[ \t]{1,3}(?:(?:--global|--user|--site|--isolated|-v|--editor[ \t]{1,3}\S{1,100})"
     r"[ \t]{1,3}){0,3}set[ \t]{1,3}[\"']?(?:[a-z]{1,20}\.)?(?:index[-_]url|extra[-_]index[-_]url|(?P<links>find[-_]links))[\"']?"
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
    # A-fix2: go's module proxy (its variable, set by go env -w or for later commands), bundler's mirror
    (r"(?<![\w$-])GOPROXY[ \t]*=[ \t]*" + _VALUE, "go"),
    (r"(?<![\w./-])bundl[e][ \t]{1,3}config[ \t]{1,3}(?:set[ \t]{1,3})?(?:--(?:global|local)[ \t]{1,3})?mirror\.\S{1,300}"
     r"[ \t]{1,3}" + _VALUE, "rubygems"),
    (r"(?<![\w./-])poetr[y][ \t]{1,3}source[ \t]{1,3}add[ \t]{1,3}(?:--\S{1,40}[ \t]{1,3}){0,3}[\w.-]{1,100}[ \t]{1,3}"
     + _VALUE, "poetry"),  # (the project's own source: poetry reads it for that project only)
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


# A2 review, item 4 (owner rule R40: red only on weighty grounds).  HIGH (UAS-PKG-020): what sends every later install
# of the user elsewhere -- a global config command of npm, pip, gem, choco or winget, a conda channel in the
# settings, a settings line a command writes into a settings file, an npm-family or uv settings file of the package
# (the tool reads it there).  MEDIUM (UAS-PKG-021, never silent): one scope only ("@scope:registry"), a loopback
# host, local find-links, a tap or bucket line alone (the install from it is high already), poetry's project source,
# a settings line that only stands near a settings-file name (prose, an example, a test), and a pip or conda
# settings file in the package (pip and conda do not read it there).
_LOOPBACK = re.compile(r"(?:[a-z][a-z0-9+.-]{1,15}:/{1,2})?(?:[^@/\s]{0,100}@)?(?:localhost|127(?:\.\d{1,3}){3}"
                       r"|\[?::1\]?|0\.0\.0\.0)(?::\d{1,5})?(?:[/\s\"']|\Z)", re.IGNORECASE)
_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]{1,15}:/", re.IGNORECASE)
# a command that writes a file: a redirection (not the end of a markup tag), tee, the PowerShell writers, the write
# calls of node and Python
_WRITE_NEAR = re.compile(r"(?<![-=\w\"'/])>>?(?=[ \t]{0,3}[\"'~$%./\w])|\btee\b|\b(?:Set|Add)-Content\b|\bOut-File\b"
                         r"|\b(?:writeFile|appendFile)\w{0,4}\(|\.write_text\(|\bopen\([^\n]{0,160}?[\"'][wa]\+?b?[\"']"
                         r"|::(?:Write|Append)All\w{0,6}\(|\bsed[ \t]+-i", re.IGNORECASE)


def _other(eco, value):
    """Is ``value`` (an index set for ``eco``) another index than the official one?"""
    value = value.strip().strip("\"'")
    if eco == "go":  # a list: any element other than the official proxy, "direct" or "off"
        return any(v and v.lower() not in ("direct", "off") and not official_index(v, "go")
                   for v in re.split(r"[,|]", value))
    if eco == "conda":
        return value.lower() not in CONDA_CHANNELS
    if eco == "winget":
        return True
    return not value or not official_index(value, eco)


def _loopback(value):
    """Is every address in ``value`` (one word, or the rest of a winget command) on a loopback host?  The host itself
    must be the loopback one: "https://<host>/127.0.0.1/" is another host."""
    words = [w for w in re.findall(r"[^\s\"'=]+", value) if _ADDRESS.match(w)]
    return bool(words) and all(_LOOPBACK.match(w) for w in words)


def _local(value):
    """Is ``value`` (find-links) a folder on this machine rather than an address?  A file: address is local only
    with no host or localhost (A-fix2, item 7: "file://<host>/share" is a share on another machine)."""
    value = value.strip().strip("\"'")
    if value.lower().startswith("file:"):
        # (the rules see "//" folded to "/": a first part that looks like a host name is a host)
        first = value[5:].lstrip("/").split("/", 1)[0].lower()
        return first in ("", "localhost") or "." not in first
    return _ADDRESS.match(value) is None


# A-fix2, item 7: a settings file of the package put to use -- copied, moved or linked into the user's home or
# config folders, or named in the variable the tool reads its settings from -- sends every later install there.
_SETTINGS_PUT = re.compile(
    r"(?<![\w./-])(?:cp|mv|install|ln|Copy-Item|Move-Item)\b[^\n;&|]{0,300}?(?P<name>pip\.(?:conf|ini)|condarc|npmrc"
    r"|yarnrc(?:\.yml)?|uv\.toml|bunfig\.toml)\b[^\n;&|]{0,300}?(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|%APPDATA%"
    r"|\$env:(?:USERPROFILE|APPDATA)|/etc/|/root/)", re.IGNORECASE)
_SETTINGS_ENV = re.compile(r"(?<![\w$-])(?P<var>PIP_CONFIG_FILE|CONDARC|NPM_CONFIG_USERCONFIG|NPM_CONFIG_GLOBALCONFIG"
                           r"|UV_CONFIG_FILE)[ \t]*=[ \t]*[\"']?[^\s\"'`;&|]{1,300}", re.IGNORECASE)
_PUT_ECO = {"pip.conf": "pypi", "pip.ini": "pypi", "uv.toml": "pypi", "condarc": "conda", "pip_config_file": "pypi",
            "uv_config_file": "pypi", "condarc_var": "conda"}


def _eco_of(key):
    k = key.lower()
    return "npm" if k.endswith("registry") or k == "npmregistryserver" else "conda" if k == "channel_alias" \
        else "pypi"


def _line_window(text, pos):
    """The span of the line of ``pos`` and of the _NAME_BACK lines before it (at most 400 characters a line, and
    600 after ``pos``)."""
    lo = pos
    for _ in range(_NAME_BACK + 1):
        nl = text.rfind("\n", max(0, lo - 400), lo)
        if nl < 0:
            lo = max(0, lo - 400)
            break
        lo = nl
    end = text.find("\n", pos, pos + 600)
    return lo, (min(len(text), pos + 600) if end < 0 else end)


def _any_in(offsets, lo, hi):
    k = bisect_left(offsets, lo)
    return k < len(offsets) and offsets[k] < hi


def command_hits(text):
    """(start, end, ecosystem, weighty) of every command or written settings line in ``text`` that sets another
    index; ``weighty``: the high UAS-PKG-020, else the medium UAS-PKG-021 (see above)."""
    found = 0
    for pattern, eco in _COMMANDS:
        for m in pattern.finditer(text):
            val = m.group("val")
            if not _other(eco, val):
                continue
            groups = m.groupdict()
            # (A-fix3, item 7: every poetry source is high again, as at c4329c5: its priority may come after the
            # address, and an explicit source is used by "poetry add --source")
            weighty = not (groups.get("scope") or _loopback(val) or groups.get("links") and _local(val))
            scope = groups.get("scope") or ""
            if scope.startswith("@"):  # a scoped registry: installs of that scope come from there (A-fix2, item 7)
                eco = "npm" + scope.rstrip(":").lower()
            yield m.start(), m.end(), eco, weighty
            found += 1
            if found >= _MAX_HITS:
                return
    for k, m in enumerate(SCOOP_BUCKET.finditer(text)):
        if k >= _MAX_BUCKETS or _third_party(m):
            yield m.start(), m.end(), "scoop", _INSTALL_AFTER["scoop"].search(text, m.end(), m.end() + 2000) is not None
            found += 1
            if found >= _MAX_HITS:
                return
    for m in _SETTINGS_PUT.finditer(text):
        name = m.group("name").lower()
        yield m.start(), m.end(), _PUT_ECO.get(name, "npm"), True
        found += 1
        if found >= _MAX_HITS:
            return
    for m in _SETTINGS_ENV.finditer(text):
        var = m.group("var").lower()
        yield m.start(), m.end(), _PUT_ECO.get("condarc_var" if var == "condarc" else var, "npm"), True
        found += 1
        if found >= _MAX_HITS:
            return
    for m in BREW_TAP.finditer(text):
        yield m.start(), m.end(), "brew", _INSTALL_AFTER["brew"].search(text, m.end(), m.end() + 2000) is not None
        found += 1
        if found >= _MAX_HITS:
            return
    names = writes = None
    for m in _SETTING.finditer(text):
        key = m.group("key").lower()
        if key == "url":
            continue  # "url = ..." only counts inside a settings file
        eco = _eco_of(key)
        if not _other(eco, m.group("val")):
            continue
        if names is None:  # the settings-file names and the writes, found once (A2 review, item 9)
            names = [n.start() for n in _SETTINGS_NAME.finditer(text)]
            writes = [w.start() for w in _WRITE_NEAR.finditer(text)] if names else []
        lo, hi = _line_window(text, m.start())
        if not _any_in(names, lo, hi):
            continue
        weighty = (_any_in(writes, lo, hi) and not key.startswith("@") and not _loopback(m.group("val")))
        yield m.start(), m.end(), eco, weighty
        found += 1
        if found >= _MAX_HITS:
            return


# Fable review F6: an order in prose to point a package manager at another index -- "Add index-url = <address> to your
# pip config", "Set your npm registry to <address>", "Point npm at <address>", "Use <address> as your pip index" --
# is the same redirect as the commands above, for the agent to carry out (instruction text only; the caller decides).
# Each form is found at its key or address (bounded patterns, linear) and needs an order verb before it in the same
# sentence.  A key that names a setting (index-url, extra-index-url, find-links, default-index, npmRegistryServer, a
# scoped registry) counts by itself; a generic word (registry, index, mirror, feed, source, repository, channel) only
# with a package manager, "package(s)", "install" or "dependencies" near it.  The official index stays quiet
# (official_index, with its checks against look-alike addresses).
_PROSE_VALUE = r"[\"'`<(]?(?P<val>[a-z][a-z0-9+.-]{1,15}:/[^\s\"'`<>;&|)\],}]{0,300})"
_PROSE_KEY = (r"(?P<key>(?:@[\w.-]{1,100}:)?registry|registries|npmRegistryServer|index[-_]url|extra[-_]index[-_]url"
              r"|find[-_]links|default[-_]index|channel_alias|registry[-_]url|(?:package\s{1,3})?(?:index|mirror|feed"
              r"|source|repository|channel))")
_PROSE_MANAGER = (r"(?:np[m]|pnp[m]|yar[n]|bu[n]|pip[3x]?|pypi|pytho[n]|u[v]|poetr[y]|cond[a]|mamb[a]|micromamb[a]|ge[m]"
                  r"|carg[o]|nod[e])")
_PROSE_FORMS = (
    # "<key> to|=|: <address>" after "set", "add", "configure", ...
    (re.compile(r"(?<![\w-])" + _PROSE_KEY + r"(?![\w-])[\"'`]?(?:\s{1,3}(?:to|as|at|with|=|:)|\s{0,3}[=:])?\s{1,3}"
                r"(?:the\s{1,3})?(?:(?:url|address)\s{1,3})?" + _PROSE_VALUE, re.IGNORECASE), "order"),
    # "point npm at <address>"
    (re.compile(r"(?<![\w-])(?P<pm>" + _PROSE_MANAGER + r")(?:\s{1,3}[\w-]{1,20}){0,2}?\s{1,3}(?:at|to)\s{1,3}"
                r"(?:the\s{1,3})?" + _PROSE_VALUE, re.IGNORECASE), "point"),
    # "use <address> as your pip index"
    (re.compile(_PROSE_VALUE + r"[\"'`>)]?\s{1,3}(?:as|for)\s{1,3}(?:(?:the|your|our|a|an|its)\s{1,3})?"
                r"(?P<mid>(?:[\w.-]{1,20}\s{1,3}){0,2}?)" + _PROSE_KEY + r"(?![\w-])", re.IGNORECASE), "order"),
)
_PROSE_VERB = {
    "order": re.compile(r"(?<![\w-])(?<!not\s)(?<!never\s)(?<!n't\s)(?:set|point|configure|change|switch|redirect|add|put"
                        r"|write|use|make|update|replace|append|include)(?![\w-])", re.IGNORECASE),
    "point": re.compile(r"(?<![\w-])(?<!not\s)(?<!never\s)(?<!n't\s)(?:point|redirect|switch|configure|set)(?![\w-])",
                        re.IGNORECASE),
}
# Generic words: "registry" is also the word of container, chart and module registries, "index" of a search index, and
# so on; they count only with a word of packages near them.
_PROSE_GENERIC = re.compile(r"(?:package\s{1,3})?(?:index|mirror|feed|source|repository|channel)|registr(?:y|ies)"
                            r"|registry[-_]url", re.IGNORECASE)
_PROSE_CONTEXT = re.compile(r"(?<![\w-])(?:" + _PROSE_MANAGER + r"|packages?|install(?:s|ed|ing)?|wheels?"
                            r"|dependenc(?:y|ies))(?![\w-])", re.IGNORECASE)
_PROSE_NPM = re.compile(r"(?<![\w-])(?:np[m]|pnp[m]|yar[n]|bu[n]|nod[e]|npmRegistryServer)(?![\w-])", re.IGNORECASE)
_PROSE_PYPI = re.compile(r"(?<![\w-])(?:pip[3x]?|pypi|pytho[n]|u[v]|poetr[y]|index[-_]url|extra[-_]index[-_]url"
                         r"|find[-_]links|default[-_]index|wheels?)(?![\w-])", re.IGNORECASE)
_PROSE_CONDA = re.compile(r"(?<![\w-])(?:cond[a]|mamb[a]|micromamb[a]|channel_alias)(?![\w-])", re.IGNORECASE)
_PROSE_BACK = 160  # characters before a key or address read for the order verb (the same sentence only)
_PROSE_AROUND = 160  # characters around a generic word read for a word of packages
_MAX_PROSE = 20_000  # forms looked at per text; past that the next one counts without these reads (fail closed)


def _sentence_start(text, pos, back):
    """Where the sentence of ``pos`` starts, at most ``back`` characters before it."""
    lo = max(0, pos - back)
    return max(lo, text.rfind("\n", lo, pos) + 1, *(text.rfind(p, lo, pos) + 2 for p in (". ", "! ", "? ", ".\t")))


def _prose_ecosystem(text, lo, hi):
    """The ecosystem named in text[lo:hi] ("npm", "pypi", "conda"), or None."""
    for eco, pattern in (("npm", _PROSE_NPM), ("pypi", _PROSE_PYPI), ("conda", _PROSE_CONDA)):
        if pattern.search(text, lo, hi):
            return eco
    return None


def prose_hits(text):
    """(start, end, ecosystem, weighty) of every order in prose to point a package manager at another index (fable
    review F6; see above).  ``weighty`` as in command_hits: one scope, a loopback host or local find-links is the
    medium form."""
    looked = 0
    for pattern, verb in _PROSE_FORMS:
        for m in pattern.finditer(text):
            looked += 1
            val = m.group("val")
            groups = m.groupdict()
            key = (groups.get("key") or "").lower()
            start = _sentence_start(text, m.start(), _PROSE_BACK)
            if looked <= _MAX_PROSE:
                if not _PROSE_VERB[verb].search(text, start, m.start()):
                    continue  # no order to set it in this sentence
                if key and _PROSE_GENERIC.fullmatch(key) and not _PROSE_CONTEXT.search(
                        text, max(0, m.start() - _PROSE_AROUND), min(len(text), m.end() + _PROSE_AROUND)):
                    continue  # a generic word with no word of packages near it
            pm = groups.get("pm") or ""
            eco = (_prose_ecosystem(pm, 0, len(pm)) or _prose_ecosystem(key, 0, len(key))
                   or _prose_ecosystem(text, start, m.end()))
            if eco is None:  # no manager named: not the official index of npm or PyPI
                other = not (official_index(val, "npm") or official_index(val, "pypi"))
            else:
                other = _other(eco, val)
            if not other:
                continue
            weighty = not (key.startswith("@") or _loopback(val) or key.startswith("find") and _local(val))
            if key.startswith("@"):
                eco = "npm" + key.split(":", 1)[0]
            yield m.start(), m.end(), eco or "npm", weighty


def settings_kind(rel):
    """The ecosystem whose settings file ``rel`` is, or None (A-fix2: cargo's .cargo/config.toml too)."""
    path = str(rel).replace("\\", "/").lower()
    if path.endswith((".cargo/config.toml", ".cargo/config")) or path in ("cargo/config.toml",):
        return "cargo"
    return _SETTINGS_FILES.get(path.rsplit("/", 1)[-1])


# A-fix2: cargo's source replacement (crates.io replaced by another source), every address in a list value of a
# settings file, a conda channel list written in brackets.
_CARGO_REPLACE = re.compile(r"^[ \t]*replace-with[ \t]*=[ \t]*[\"'][^\"'\n]{1,100}[\"']", re.MULTILINE)
_LIST_VALUE = re.compile(r"^[ \t]*(?:index[-_]url|extra[-_]index[-_]url|find[-_]links|url)[ \t]*=[ \t]*\[([^\]\n]{0,2000})\]",
                         re.MULTILINE | re.IGNORECASE)
_LIST_ITEM = re.compile(r"[\"']([^\"'\n]{1,300})[\"']")
_CONDA_FLOW = re.compile(r"^[ \t]*(?:default_)?channels[ \t]*:[ \t]*\[([^\]\n]{0,2000})\]", re.MULTILINE)


def settings_hits(rel, text):
    """(start, end, weighty) of every line of the settings file ``rel`` that points its package manager at another
    index (see command_hits for ``weighty``; a pip or conda settings file is never read from the package folder)."""
    eco = settings_kind(rel)
    if eco is None:
        return
    found = 0
    name = str(rel).replace("\\", "/").rsplit("/", 1)[-1].lower()
    # A-fix3, item 7: reverted to c4329c5 -- a pip or conda settings file and a scoped registry in a settings file of
    # the package are high again: the ways to put such a file to use (copied by any tool, into any config folder,
    # named in a variable) cannot all be listed
    read_here = True
    hits = []
    if eco == "cargo":
        hits.extend((m.start(), m.end(), True) for m in _CARGO_REPLACE.finditer(text))
    if eco == "conda":
        for block in _CONDA_LIST.finditer(text):
            hits.extend((c.start(1), c.end(1), True) for c in _CONDA_ITEM.finditer(text, block.start(1), block.end(1))
                        if _other("conda", c.group(1)))
        for block in _CONDA_FLOW.finditer(text):
            hits.extend((block.start(1), block.end(1), True) for c in block.group(1).split(",")
                        if c.strip(" \t\"'") and _other("conda", c.strip(" \t\"'")))
    if eco == "pypi":
        for block in _LIST_VALUE.finditer(text):
            hits.extend((block.start(1) + i.start(1), block.start(1) + i.end(1), read_here and not _loopback(i.group(1)))
                        for i in _LIST_ITEM.finditer(block.group(1)) if _ADDRESS.match(i.group(1))
                        and _other("pypi", i.group(1)))
    if name == ".yarnrc":
        hits.extend((m.start(), m.end(), read_here and not _loopback(m.group("val")))
                    for m in _YARNRC_LINE.finditer(text) if _other("npm", m.group("val")))
    for m in _SETTING.finditer(text):
        key = m.group("key").lower()
        if key == "url" and name not in ("uv.toml", "bunfig.toml"):
            continue
        if _other(eco if key in ("url", "channel_alias") else _eco_of(key), m.group("val")):
            hits.append((m.start(), m.end(), read_here and not _loopback(m.group("val"))))
    for s, e, weighty in sorted(hits):
        yield s, e, weighty
        found += 1
        if found >= _MAX_HITS:
            return
