"""The checks every install and uninstall makes before anything is written (rulings R25, R25a).

- The quarantine: a stored scan, unchanged files (its tree hash against the fetched hash and the
  scanned one), no link or special file, the verdict with the agent's raise applied, the name.
- A recorded copy that may be replaced or removed: not a link, spelled exactly as recorded, only
  plain files inside, directly in its resolved skills folder (for a plugin: the local marketplace's
  plugins folder), still where it was installed.
- A plugin's name, from its manifests (ruling R26.2).

Every refusal is an ``InstallError``; nothing here writes or deletes anything.
"""
import json
import os
import re
import unicodedata
from pathlib import Path

from . import frontmatter, quarantine
from .explain import NO_REPLY_INSTALL
from .ledger import UNCHECKED, InstallError, is_unchecked, not_checked, valid_name, verdict_of
from .models import Verdict
from .safefs import is_link, plain_tree, resolved, same_path
from .scanner.manifests import EXTENSION, PLUGIN_MANIFESTS
from .targets import tree_link
from .verdict import apply_raise


def unsafe(path, why: str) -> InstallError:
    return InstallError("unsafe_path", "%s: %s. Nothing was changed; check this folder yourself" % (path, why))


def check_parents(dest: Path) -> None:
    """The app and skills folders above ``dest`` (an app's folder may be two levels deep), when they exist, must
    be folders; they may be the user's own links to folders (R25a), but not dangling links or files."""
    for d in (dest.parent.parent.parent, dest.parent.parent, dest.parent):
        if os.path.lexists(d) and not d.is_dir():
            raise unsafe(d, "this is not a folder, or a link that leads to no folder")


def real_dest(dest: Path) -> Path:
    """Where ``dest`` is on disk: its name in the resolved skills folder (the folder must exist)."""
    try:
        return dest.parent.resolve(strict=True) / dest.name
    except (OSError, RuntimeError):
        raise unsafe(dest.parent, "this folder cannot be resolved") from None


def named_exactly(path: Path) -> bool:
    """Its folder lists an entry spelled exactly like ``path``. On a case-insensitive file system
    "xl" also finds "XL" -- a folder UltimateAISkill never creates, so never one of ours."""
    try:
        with os.scandir(path.parent) as it:
            return any(e.name == path.name for e in it)
    except OSError:
        return False


def check_ours(dest: Path, real_path=None, what: str = "skill") -> Path:
    """The resolved folder of a recorded copy that may be replaced or removed: ``dest`` is not a
    link, is spelled on disk exactly as recorded, holds only plain files and folders, sits directly
    in its resolved parent folder and, when ``real_path`` is given, is still the folder installed
    there. ``what`` ("skill" or "plugin") only names it in the messages."""
    if is_link(dest) or not dest.is_dir():
        raise unsafe(dest, "the %s folder is a link, a junction or not a folder" % what)
    if not named_exactly(dest):
        raise unsafe(dest, "the folder there is spelled in another case, so it is not the one "
                      "UltimateAISkill installed (it only creates lower-case names)")
    real = real_dest(dest)
    if not same_path(resolved(dest), real):
        raise unsafe(dest, "the %s folder is not inside its %s folder"
                     % (what, "skills" if what == "skill" else "parent"))
    if real_path is not None and not same_path(real, real_path):
        raise unsafe(dest, "it now leads to %s, not to the folder installed at %s: a linked folder "
                      "above it was changed, so this may be another program's or person's folder"
                      % (real, real_path))
    if not plain_tree(real):
        raise unsafe(dest, "there is a link, junction or special file inside the %s folder" % what)
    return real


def _origin(repo, subpath, source) -> tuple:
    """Where a copy comes from, whatever its version: a GitHub repository (case-insensitive) and the folder in
    it, or a local folder."""
    if repo:
        return "github", str(repo).lower(), (subpath or "").strip("/")
    return "local", os.path.normcase(os.path.normpath(source or "")), ""


def check_source(name: str, old, meta, replace: bool) -> "str | None":
    """A skill or plugin installs under its own name, so a recorded entry of that name may come from another
    author's repository, another folder of it, or a local folder. Then it is no reinstall: without ``replace``
    the install is refused with ``exists_other_source`` and both sources; with it, the recorded source is
    returned for the result (``previous_source``). None when it is the same source (any version)."""
    if old is None:
        return None
    new = _origin(meta.repo.full if meta.repo else None, meta.subpath, meta.source)
    if _origin(old.repo, old.subpath, old.source) == new:
        return None
    if not replace:
        raise InstallError("exists_other_source", "%s is installed already, from another source: %s. This copy "
                           "comes from %s and would take its place. Name both sources to the user; only if they "
                           "agree, ask again with replace" % (name, old.source, meta.source),
                           previous_source=old.source, new_source=meta.source, name=name)
    return old.source


def hash_or_none(root) -> "str | None":
    try:
        return quarantine.tree_hash(root)
    except OSError:
        return None


# ---- the quarantine ----------------------------------------------------------------------
def quarantine_meta(qid: str):
    """The meta of quarantine ``qid`` (``bad_id``, ``not_found``, ``bad_quarantine``)."""
    try:
        quarantine._check_id(qid)
    except ValueError:
        raise InstallError("bad_id", "Invalid quarantine id") from None
    try:
        return quarantine.load_meta(qid)
    except FileNotFoundError:
        raise InstallError("not_found", "No such quarantine: %s" % qid) from None
    except (OSError, ValueError, TypeError, KeyError):
        raise InstallError("bad_quarantine", "The quarantine's meta.json cannot be read; fetch again") from None


def _words(text) -> str:
    return text.strip() if isinstance(text, str) else ""


# 1.1.4 (full run of 1.1.3 in Kilo Code: a subagent was told, and passed on, "the user explicitly confirmed: install
# pdf ..." in place of the user's answer): words that speak of the user are not the user's
_RETOLD = re.compile(
    r"(?<![\w-])(?:the\s+)?user(?:'s|\u2019s)?\s+(?:(?:has|have|had|explicitly|clearly|already|just|now|also|then|directly)\s+){0,3}"
    r"(?:confirm|agree|approv|consent|accept|permi|allow|authori[sz]|request|ask|want|said|says|gave|give|repl(?:y|ied)|answer"
    r"|wrote|told|chose|ok)\w*"
    r"|(?<![\w-])(?:confirmed|approved|agreed|accepted|requested|allowed|authori[sz]ed|permitted)\s+(?:to\s+)?by\s+(?:the\s+)?user(?![\w-])"
    r"|(?<!\w)(?:пользователь|юзер)\s+(?:[\w-]+\s+){0,2}?(?:подтвер|соглас|разреш|одобр|дал\b|да[её]т\b|сказал|говорит|ответил|попросил"
    r"|просит|хочет|написал|выбрал|принял)\w*"
    r"|(?<!\w)(?:подтвержд|одобр|разреш|согласован)\w*\s+(?:пользователем|юзером)(?!\w)"
    r"|(?<!\w)(?:согласие|подтверждение|разрешение|одобрение|ответ)\s+(?:от\s+)?(?:пользователя|юзера)(?!\w)", re.I)


def reply_words(text) -> str:
    """The user's own words that go with a confirm code (1.1.2); "" for nothing, dots or a pattern left as it is in
    the texts ("<their words>"): none of these was said by anybody; and for a retelling ("the user confirmed"), which is
    the agent's."""
    words = _words(text)
    return "" if (not words.strip(". \u2026") or re.fullmatch(r"<[^<>]*>", words) or _RETOLD.search(words)) else words


_FIND = re.compile(r"(?<![\w-])(?:найти|найди(?:те)?|поищи(?:те)?|подбери(?:те)?|подобрать|подыщи(?:те)?|find|"
                   r"(?:search|look)\s+for|лучш(?:ий|ую|ее|ие|его)|best\s+one|the\s+best(?!\s+practice))(?![\w-])", re.I)
_PLACE = re.compile(r"[\w-]\.[a-z]{2,}/\w|(?<!\S)[\"'\u00ab]?(?:[a-z]:|~|\.{1,2})?[\\/]\w", re.I)


def answer_words(text) -> str:
    """The user's own words about this very one, for a first install; "" for ``reply_words``' reasons and for a request
    to find something or to take "the best" (runs of 1.1.3 in Kilo Code: subagents passed the user's "find and install
    a skill for CSV" and "install the best" as the answer about what they had found). A request that names a link or a
    folder is about that one."""
    words = reply_words(text)
    return "" if _FIND.search(words) and not _PLACE.search(words) else words


def need_answer(asked: bool) -> None:
    """1.1.3 (the owner, 2026-12-23): nothing is installed without the user's own words (``no_reply``). The last check
    before anything is written, so every other refusal comes first."""
    if not asked:
        raise InstallError("no_reply", NO_REPLY_INSTALL)


def checked_quarantine(qid: str, kind: str = "skill", no_check: "str | None" = None):
    """(meta, files folder, tree hash) of a scanned quarantine of ``kind`` whose files are unchanged
    (R25.1). ``no_check``: the user's words for an install without a check; they count only where there was none."""
    meta = quarantine_meta(qid)
    if meta.kind != kind:
        raise InstallError("not_a_%s" % kind, "This quarantine holds a %s, not a %s" % (meta.kind, kind))
    if not isinstance(meta.scan, dict) or "verdict" not in meta.scan:
        if meta.official:
            # an official source is not checked (spec 7.3: scan only says "skipped"), so it needs no scan: its
            # verdict is official, and the agent's raise still applies (stored_verdict); the hash is checked below
            meta.scan = {"verdict": Verdict.OFFICIAL.value}
        elif reply_words(no_check):
            meta.scan = {"verdict": Verdict.RED.value, "tree_hash": meta.tree_hash, "no_check": reply_words(no_check)}
        elif _words(no_check):
            raise InstallError("no_reply", NO_REPLY_INSTALL)
        else:
            raise InstallError("scan_required", "Run scan on this quarantine first: only a scanned copy is installed")
    fdir = quarantine.files_dir(qid)
    try:
        plain = fdir.is_dir() and plain_tree(fdir)
    except OSError:
        plain = False
    if not plain:
        raise InstallError("hash_mismatch", "The quarantine holds links or special files that were not "
                           "checked; nothing was installed")
    current = hash_or_none(fdir)
    if current is None or current != meta.tree_hash:
        raise InstallError("hash_mismatch", "The quarantined files changed after they were fetched, so "
                           "they are not the checked copy; fetch and scan again")
    if not meta.official and meta.scan.get("tree_hash") != current:
        raise InstallError("scan_required", "The files changed after the last scan; run scan again")
    return meta, fdir, current


def stored_verdict(meta) -> Verdict:
    """The stored verdict of the scan. 1.1.1: the colour is the plugin's alone; an agent's raise that an older version
    stored is not read."""
    try:
        return Verdict(meta.scan["verdict"])
    except (ValueError, TypeError):
        raise InstallError("scan_required", "The stored scan result cannot be read; run scan again") from None


def red_override(verdict: Verdict, override_red) -> "str | None":
    """The user's reason for installing despite a red verdict (recorded); None for any other verdict."""
    if verdict != Verdict.RED:
        return None
    reason = reply_words(override_red)
    if not reason:
        raise InstallError("red_requires_override", "The verdict is red: it is installed only if the "
                           "user explicitly overrides it and gives a reason; pass what they wrote, never a retelling "
                           "(\"the user confirmed\")")
    return reason


def accepted(meta, override_red) -> tuple:
    """(verdict, the user's reason) this copy is installed with: a red one needs their override."""
    if meta.scan.get("no_check"):
        return Verdict.RED, not_checked(meta.scan["no_check"])
    verdict = stored_verdict(meta)
    return verdict, red_override(verdict, override_red)


def to_record(verdict: Verdict, reason, old) -> tuple:
    """(verdict, reason) for the ledger entry when copies of the same files stay, recorded in ``old``: the stricter
    verdict and its override still apply to them, and a check that was made counts more than none."""
    if is_unchecked(old.override_red):
        return verdict, reason
    if is_unchecked(reason):
        return verdict_of(old), old.override_red
    try:
        verdict = apply_raise(verdict, verdict_of(old))
    except ValueError:
        pass
    return verdict, old.override_red if verdict == Verdict.RED and reason is None else reason


def told(verdict: Verdict, reason) -> str:
    """The verdict as an answer names it."""
    return UNCHECKED if is_unchecked(reason) else verdict.value


# Russian letters (and those of Ukrainian and Belarusian) in Latin ones, for the folder of an installed skill
_LATIN = dict(pair.split(":") for pair in (
    "а:a б:b в:v г:g д:d е:e ё:e ж:zh з:z и:i й:y к:k л:l м:m н:n о:o п:p р:r с:s т:t у:u ф:f х:kh ц:ts ч:ch ш:sh щ:shch "
    "ъ: ы:y ь: э:e ю:yu я:ya ґ:g є:ye і:i ї:yi ў:u").split(" "))
_MAX_SAID = 200
_TITLE_SIGNS = frozenset(" -_.,:&+()!#\u2013\u2014'\u2019\"\u00ab\u00bb\u2116")  # what may stand between the words of a name


def latin_name(text) -> "str | None":
    """A name of a folder made of what a skill calls itself ("Проверка договоров" -> "proverka-dogovorov"): lower case,
    Russian letters in Latin ones, a "-" between the words, cut after a word. None when the text is no name: another
    sign or alphabet in it, a word of mixed alphabets (a look-alike), nothing left, one word that is too long."""
    if not isinstance(text, str) or len(text) > _MAX_SAID:
        return None
    text = unicodedata.normalize("NFC", text).lower()
    if any(not (c.isalnum() or c in _TITLE_SIGNS) for c in text):
        return None
    words = []
    for word in re.findall(r"[^\W_]+", text):
        if any(c in _LATIN for c in word):
            if any(c not in _LATIN and not (c.isascii() and c.isdigit()) for c in word):
                return None
            word = "".join(_LATIN.get(c, c) for c in word)
        else:  # accents of other European languages
            word = "".join(c for c in unicodedata.normalize("NFKD", word) if unicodedata.category(c) != "Mn")
        if not word.isascii():
            return None
        words.append(word)
    name = "-".join(w for w in words if w)
    if len(name) > 64:
        name = name[:65].rpartition("-")[0]
    return name if valid_name(name) else None


def _east_asian(name) -> bool:
    """A name in Chinese, Japanese or Korean: no letter of theirs passes for a Latin one."""
    return isinstance(name, str) and not name.isascii() and all(c.isascii() and c.isalnum() or c in " -_" or unicodedata.name(
        c, "").startswith(("CJK UNIFIED", "HIRAGANA", "KATAKANA", "HANGUL SYLLABLE")) for c in name)


def skill_name(fdir: Path, subpath: str = "") -> tuple:
    """(the name to install the skill in ``fdir`` under, what its SKILL.md calls it when that is another one). The apps
    take a skill whose folder and name differ (looked at in Claude Code, Codex and Kilo Code on 2026-12-28), and its files stay
    as they were checked. A name in Chinese, Japanese or Korean gives way to the name of its folder ``subpath``."""
    try:
        fields_, _body = frontmatter.parse((fdir / "SKILL.md").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        fields_ = {}
    name = fields_.get("name")
    if valid_name(name):
        return name, ""
    made = latin_name(name)
    if made is None and _east_asian(name):
        made = latin_name(subpath.rsplit("/", 1)[-1])
    if made is None:  # candidate text is not echoed back
        raise InstallError("invalid_name", "The name in SKILL.md is not a valid skill name "
                           "(1-64 characters: a-z, 0-9 and '-'; not a device name like con or nul), and none can be made of it")
    return made, name.strip()


# A plugin's manifests, as manifests.detect_kind finds them. Each is small: a larger file is not a manifest.
# The last two also belong to other things: they count when they are JSON objects with a name.
_PLUGIN_MANIFESTS = tuple(rel for rel, _format in PLUGIN_MANIFESTS) + (EXTENSION, "plugin.json")
_OWN_PLACE = len(PLUGIN_MANIFESTS)
_MAX_MANIFEST = 1024 * 1024


def _manifest(path: Path):
    try:
        with open(path, "rb") as fh:
            raw = fh.read(_MAX_MANIFEST + 1)
        return None if len(raw) > _MAX_MANIFEST else json.loads(raw.decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None


def _manifests(fdir: Path) -> list:
    """(its JSON value or None, only Antigravity reads it) of every plugin manifest of the folder."""
    out = []
    for k, rel in enumerate(_PLUGIN_MANIFESTS):
        if not (fdir / rel).is_file():
            continue
        data = _manifest(fdir / rel)
        schema = isinstance(data, dict) and "agent-plugins" in str(data.get("$schema", ""))
        if k < _OWN_PLACE or schema or isinstance(data, dict) and isinstance(data.get("name"), str):
            out.append((data, k >= _OWN_PLACE and not schema))
    return out


# What a plugin loads besides its manifest (Claude Code, Codex, Antigravity): a folder with one of these is a
# plugin. (Antigravity also loads rules/, a common folder of skills too: what a skill reads from it, it names.)
_PLUGIN_PARTS = ("skills", "commands", "agents", "hooks", "output-styles", "bin", "monitors", "sidecars", ".mcp.json",
                 ".lsp.json", ".app.json", "hooks.json", "settings.json", "mcp_config.json", "sidecars.json")
# Manifest keys that only describe a plugin; any other key may load something.
_DESCRIPTIVE = frozenset({"$schema", "name", "version", "description", "author", "homepage", "repository",
                          "license", "keywords", "displayName", "category", "tags", "contextFileName", "logo"})


def one_skill_plugin(fdir: Path, names=None) -> bool:
    """A skill folder that also carries a plugin manifest and nothing a plugin loads: its own SKILL.md at the
    root, no component folder or file, manifests that only describe it. Neither app reads a skill at a
    plugin's root (the 3-PC test: Codex listed the plugin with no skill in it), so it is installed as the
    skill it is; the scan that judged it saw these same files. ``names``: what is in the folder, when ``fdir``
    holds only a part of it (the quick check)."""
    try:
        if not (fdir / "SKILL.md").is_file():
            return False
        names = {n.lower() for n in (names or (c.name for c in fdir.iterdir()))}  # a case-insensitive disk reads Skills/ as skills/
    except OSError:
        return False
    if any(p in names for p in _PLUGIN_PARTS):
        return False
    found = False
    for data, _own in _manifests(fdir):
        if not isinstance(data, dict) or not set(data) <= _DESCRIPTIVE:
            return False
        found = True
    return found


MAX_SKILLS_NAMED = 50


def skills_inside(meta, fdir: Path) -> dict:
    """``skills``: the folders of the skills in the quarantine; ``links``: the link to fetch each, from GitHub."""
    skills = sorted(p.parent.relative_to(fdir).as_posix() for p in fdir.rglob("SKILL.md"))[:MAX_SKILLS_NAMED]
    links = []
    if meta.repo is not None and meta.sha:
        links = [tree_link(meta.repo.full, "/".join(x for x in ((meta.subpath or "").strip("/"), s if s != "." else "") if x),
                           meta.sha) for s in skills]
    return {"skills": skills, "links": links}


_NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*", re.ASCII)
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?", re.ASCII)


def harness_package(fdir: Path) -> "dict | None":
    """``{"npm_package", "version"}`` of a plugin of DeepSeek Harness (an npm package that says so), else None.
    A name or a version npm would not take is None: it is a stranger's text that may end up in a command."""
    data = _manifest(fdir / "package.json")
    if not isinstance(data, dict):
        return None
    engines = data.get("engines")
    if not isinstance(data.get("dsh"), dict) and not (isinstance(engines, dict) and isinstance(engines.get("dsh"), str)):
        return None
    name, version = data.get("name"), data.get("version")
    return {"npm_package": name if isinstance(name, str) and len(name) <= 214 and _NPM_NAME.fullmatch(name) else None,
            "version": version if isinstance(version, str) and len(version) <= 64 and _VERSION.fullmatch(version) else None}


def plugin_name(fdir: Path, targets=()) -> str:
    """The plugin's name: every manifest present must give the same valid name (ruling R26.2). It
    names the plugin's folder in the local marketplace and goes into the app commands, so it is
    checked strictly, and candidate text is never echoed back. The manifests only Antigravity reads (a Gemini
    CLI extension's, a plugin.json at the root) count when it is one of the ``targets``, or when the plugin has
    no other."""
    read = _manifests(fdir)
    if "antigravity" not in targets:
        read = [r for r in read if not r[1]] or read
    names = [data.get("name") if isinstance(data, dict) else None for data, _own in read]
    if not names or any(n != names[0] for n in names) or not valid_name(names[0]):
        raise InstallError("invalid_name", "The plugin's name in its plugin.json is missing, differs between "
                           "its manifests, or is not a valid name (1-64 characters: a-z, 0-9 and '-'; "
                           "not a device name like con or nul)")
    return names[0]
