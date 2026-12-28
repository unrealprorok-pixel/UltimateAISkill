"""The answers of ``search`` and of ``meta`` for a page of links as the agent reads them: what says something, short enough to come in one piece.

Claude Code puts an answer of more than 30,000 bytes into a file and shows only its start; the agent then
writes programs to read the rest, and each of them asks the user for permission (the self-test of 0.3.0).  So the
texts are shortened, in steps, until the whole answer fits; a candidate of the list is never dropped for that
(only fewer of the hidden ones are named: they are counted, and a search with other words finds them).
"""
from __future__ import annotations

from .. import apps, jsonout
from ..models import Candidate, to_jsonable
from ..why_ru import plural
from ..targets import parse_target, tree_link
from . import RELEVANCE, TIERS, SearchResult, card
from .registry import valid_repo

MAX_BYTES = jsonout.MAX_BYTES
PAGE = 5  # the first page: its descriptions are the last ones to be shortened
# each step: the longest description of the rest of the list, of the hidden ones, and of the candidate's own
# description and readme (a quick-checked one), and how many hidden ones are named in each list
STEPS = ((300, 160, 1024, 1500, 20), (300, 120, 700, 500, 20), (200, 100, 600, 400, 15), (140, 80, 500, 300, 10),
         (100, 80, 400, 200, 8), (80, 60, 300, 100, 5), (60, 40, 200, 0, 3),
         (40, 30, 150, 0, 3), (30, 20, 100, 0, 3),  # 1.0.2: for the cards
         (20, 10, 50, 0, 3))  # 1.4.2: for texts in Russian


# The last field of a list: agents do what an answer itself says, and a rule read long before it less (Codex showed
# finds without their marks). ASCII: Windows PowerShell garbles the circles.
HOW_TO_SHOW = (
    "The user asked to see what the catalogs offer: show this list even when a tool they already have covers the task, "
    "and never pick one or two for them. Show a numbered list, up to 5 on a page, in their language, never a table "
    "and never grouped under headings of your own. Each one checked here is in that list, also one you found yourself "
    "and ran meta on. The circles and check marks are safety marks the user relies on, not decoration: keep each one, "
    "also where your app's style avoids emoji. What you found and did not check here (your app's own catalog, the "
    "web) goes after the list, apart, never merged into it. Each one is its "
    "card in the user's language (ru, else en), every line word for word, the number first, and after its first line "
    "1-2 short paragraphs of your own on what it does (from description and about; an official one with neither: "
    "from its meta). The card holds the mark (a "
    "circle: green, yellow, orange, red; white: could not be checked; or a check mark for an official source), the url "
    "with the skills.sh and SkillsLLM pages, and under "
    "yellow, orange and red explanation.plain.short (why) and explanation.plain.warning: never drop a line of it. Never "
    "one without a mark: one without a card has none yet, so run meta first and show the card of meta, with the "
    "SkillsLLM page of its flags. A tool they have already goes in one line "
    "after the list, never instead of it. Then mcp_servers, if any (one whose meta says mcp_server joins them), the "
    "same way under the heading MCP servers, and mcp_note word for word; one chosen gets the deep check, and then "
    "mcp_install of its scan says how it is installed. On \"risky\", "
    "show risky the same way, from this answer, with no new search. Close the list with closing (under the hidden, risky or "
    "other apps list: its closing_after, less the words of lists shown before), right under it and before "
    "anything of your own, word for word in the user's language (a later page: that of its search): it is the only "
    "question (drop its \"more\" part once no more remain); to a bare yes, ask which one they mean. The shape: "
    "references/verdict-guide.md, Lists.")
# 1.1.4: added to it when a page of meta has the field (closing of a search holds the sentence itself)
SAY_RATINGS = " Say ratings_note, in the user's language, under the list and before closing."
# The last line of a list, ready in both languages (self-test of 0.3.5: lists ended with «Показать ещё 5?», «скрыто
# N — показать?» and «Какой проверить и установить?» at once, and a bare yes could answer any of them): one question,
# and the words that show more, which no yes answers.
ASK = {"ru": "Какой проверить и установить?", "en": "Which one should I check and install?"}
ALSO = {"ru": " Ещё можно написать: ", "en": " You can also say: "}
NONE_POPULAR = {"ru": "Скиллов с заметной популярностью не нашлось. Можно написать: ",
                "en": "No skill with noticeable popularity was found. You can say: "}
NONE_HERE = {"ru": "Для этого приложения подходящего не нашлось. Можно написать: ",
             "en": "Nothing found fits this app. You can say: "}
NOTHING = {"ru": "Ничего подходящего не нашлось.", "en": "Nothing suitable was found."}  # 1.5.2: only a warning in English was left
AND = {"ru": "и", "en": "and"}
# 0.4.0: under the MCP servers of a list (owner, 2026-12-15: in plain words, what one is); 1.0 (owner, 2026-12-17):
# the agent installs one the way its author says, after our check and the user's yes (explain.MCP_INSTALL)
MCP_NOTE = {"ru": "MCP-серверы — программы на вашем компьютере, которые дают агенту новые инструменты. "
                  "Плагин проверяет их код, а ставит их ваш агент по инструкции автора.",
            "en": "MCP servers are programs on your computer that give the agent new tools. "
                  "This plugin checks their code; your agent installs one the way its author says."}


# 1.1.4 (full run of 1.1.3): a skill that SkillsLLM rates badly turned green in the next search, because the rating could
# not be read, and nothing said so
RATING_NAMES = {"skills_sh_audit": "skills.sh", "skillselion": "skillselion", "skillsllm": "SkillsLLM",
                "claudepluginhub": "claudepluginhub"}


def _unread(warnings) -> dict | None:
    """The sentence on the ratings of other services that could not be read, in Russian and English; None: all were."""
    failed = [w.get("source") for w in warnings if isinstance(w, dict) and w.get("code") == "third_party_lookup_failed"]
    names = [name for source, name in RATING_NAMES.items() if source in failed]
    if not failed:
        return None
    if not names:
        return {"ru": "Оценки риска других сервисов сейчас не удалось прочитать.",
                "en": "The risk ratings of other services could not be read right now."}
    return {"ru": "%s риска %s сейчас не удалось прочитать." % ("Оценку" if len(names) == 1 else "Оценки", ", ".join(names)),
            "en": "The risk rating%s of %s could not be read right now." % ("" if len(names) == 1 else "s", ", ".join(names))}


# 1.5.2 (full run of 1.5.1): two catalogs had not been asked, and the line under the list told only of a rating
CATALOG_NAMES = {"github": "GitHub", "skills_sh": "skills.sh", "skillsllm": "SkillsLLM", "skillsmp": "SkillsMP", "skillselion": "skillselion",
                 "claudepluginhub": "claudepluginhub", "claude_plugins_dev": "claude-plugins.dev", "aitmpl": "aitmpl",
                 "claudeskills_info": "claudeskills.info", "hol": "hol.org"}


def not_asked(missing, warnings) -> dict | None:
    """The sentence on the catalogs that did not answer or whose requests of the day are spent, in Russian and English:
    the known ones by name, a marketplace or a curated list only counted. None: all were asked."""
    ids = list(dict.fromkeys(list(missing or ()) + [w.get("source") for w in warnings or () if isinstance(w, dict)
                                                    and w.get("code") == "source_budget_exhausted"]))
    if not ids:
        return None
    names = [name for source, name in CATALOG_NAMES.items() if source in ids]
    n = len(ids) - len(names)
    small = {"ru": "%d %s" % (n, plural(n, "каталог", "каталога", "каталогов")), "en": "%d%s catalog%s" % (n, " more" if names else "",
                                                                                                         "" if n == 1 else "s")}
    said = {"ru": ", ".join(names) + (" и ещё " if names and n else "") + (small["ru"] if n else ""),
            "en": ", ".join(names) + (" and " if names and n else "") + (small["en"] if n else "")}
    return {"ru": "Сейчас не удалось спросить: %s. Список может быть неполным." % said["ru"],
            "en": "Could not be asked right now: %s. The list may be incomplete." % said["en"]}


def ratings_note(results) -> dict | None:
    """``_unread`` of a page of ``meta`` results."""
    return _unread([w for r in results if isinstance(r, dict) for w in r.get("warnings") or ()])


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…" if limit else ""


def _matched(matched) -> dict:
    """The phrases under the best field each one matched: {"name": ["excel"], "keywords": ["csv"]}."""
    best: dict[str, str] = {}
    for m in matched if isinstance(matched, list) else []:
        query, fld = m.get("query"), m.get("field")
        if not isinstance(query, str) or fld not in TIERS:
            continue
        rank = (TIERS[fld], -RELEVANCE[fld])
        if query not in best or rank < (TIERS[best[query]], -RELEVANCE[best[query]]):
            best[query] = fld
    out: dict[str, list] = {}
    for query, fld in best.items():
        out.setdefault(fld, []).append(query)
    return out


def _check(check: dict) -> dict:
    """The quick check with what a list shows: the mark, the reason, the kinds of danger, the short sentence and
    the warning. The detailed ``why`` and ``plain.letter`` come with the verdict (``scan``) and with ``meta``."""
    out = dict(check, reason=_cut(check.get("reason") or "", 120))
    said = out.get("explanation")
    if isinstance(said, dict) and isinstance(said.get("plain"), dict):
        shown = {"short": said.get("short") or said["plain"].get("short")}
        if said["plain"].get("warning"):
            shown["warning"] = said["plain"]["warning"]
        out["explanation"] = {"categories": said.get("categories"), "warning": said.get("warning"), "plain": shown}
    return out


def _checkable(url: str, repo: str, subpath: str) -> "tuple[str, str]":
    """``(url, page)``: a url that ``meta`` checks, and the catalog page it replaced ("" when none was replaced).
    A page of SkillsLLM or aitmpl is no target of meta (DeepSeek Harness test of 0.3.4: the find stayed without a
    mark), so the row links the candidate's own repository and names the page next to it."""
    if parse_target(url).kind in ("repo", "plugin_ref") or not valid_repo(repo):
        return url, ""
    own = tree_link(repo, subpath)
    return (own, url) if parse_target(own).kind == "repo" else (url, "")


def _row(c: Candidate, description: int, own: "tuple[int, int] | None", unproven: bool = False) -> dict:
    """One candidate, empty fields left out, with its ``card`` when it has a mark.  ``own`` None: a hidden one,
    without how it was found; ``unproven``: one of the new or little-known ones."""
    raw = to_jsonable(c)
    about = {}
    if own is not None and isinstance(raw["about"], dict):
        about = {k: _cut(raw["about"].get(k) or "", n) for k, n in zip(("description", "readme"), own)}
        about = {k: v for k, v in about.items() if v}
    text = raw["description"]
    said = (raw["about"] or {}).get("description") or "" if about else ""
    if text and said and said.startswith(text.rstrip("…").rstrip()):  # the same text, said once
        text = ""
    url, page = _checkable(raw["url"], raw["repo"], raw["subpath"])
    if page and page == (raw["flags"] or {}).get("skillsllm_page"):
        page = ""  # named in flags already
    out = {"name": raw["name"], "kind": raw["kind"], "repo": raw["repo"], "subpath": raw["subpath"],
           "url": url, "page": page, "official": raw["official"], "description": _cut(text, description),
           "installs": raw["installs"], "stars": raw["stars"], "updated_at": (raw["updated_at"] or "")[:10],
           "flags": {k: v for k, v in raw["flags"].items() if v not in (None, "", False, [], {})}}
    if own is not None:
        out["sources"] = raw["sources"]
        out["matched"] = _matched(raw["matched"])
    out["quick_check"] = _check(raw["quick_check"]) if raw["quick_check"] else None
    out["about"] = about
    out = {k: v for k, v in out.items() if v is not False and v not in (None, "", [], {})}
    if raw["formats"] and set(raw["fits"]) != set(apps.IDS):  # named only when some app is left out
        out["fits"] = raw["fits"]
    shown = card.of_row(out, unproven=unproven)
    if isinstance(out.get("quick_check"), dict):
        out["quick_check"].pop("rated", None)  # said in the card
        out["quick_check"].pop("not_asked", None)
    if shown:
        out["card"] = shown
        said = (out.get("quick_check") or {}).get("explanation")
        if isinstance(said, dict):  # the why and the warning are in the card, in both languages: said once (size)
            out["quick_check"] = dict(out["quick_check"], explanation={"categories": said.get("categories")})
    return out


MAX_SKILLS_NAMED = 12  # folders with a SKILL.md that a page names of one repository
_SEVERITIES = ("critical", "high", "medium", "low")
MAX_FOUND = 8  # kinds of findings that a page names of one candidate
# each step: the longest description and readme of a candidate of the page
PAGE_STEPS = ((1024, 1500), (700, 600), (500, 300), (300, 100), (200, 0))


def _found(findings) -> list:
    """The findings, one entry for each rule (and for each service that rated it), the most severe first: the first
    file and how many places."""
    groups: dict[tuple, dict] = {}
    for f in to_jsonable(findings or []):
        rating = f.get("rating") if isinstance(f.get("rating"), dict) else None
        key = (f["rule"], rating.get("service") if rating else None)
        if key in groups:
            groups[key]["places"] = groups[key].get("places", 1) + 1
            continue
        row = {"rule": f["rule"], "severity": f["severity"], "message": f["message"], "file": f.get("file"),
               "rating": rating}
        groups[key] = {k: v for k, v in row.items() if v}
    return sorted(groups.values(), key=lambda g: _SEVERITIES.index(g["severity"]))[:MAX_FOUND]


def _checked(result: dict, own: "tuple[int, int]") -> dict:
    """One ``meta`` result of a page: the same names, the long lists shortened. An error stays as it is."""
    if "error" in result:
        return result
    shown = card.of_meta(to_jsonable(result))  # before the findings are grouped: it names the skill a rating is of
    out = {k: v for k, v in to_jsonable(result).items() if k not in ("formats", "official_alternative") or v}
    out["target"] = {k: v for k, v in out["target"].items() if k in ("repo", "subpath", "sha", "plugin", "marketplace") and v}
    inventory = {k: v for k, v in (out.get("inventory") or {}).items() if v}
    if len(inventory.get("skills") or ()) > MAX_SKILLS_NAMED:
        inventory.update(skills_count=len(inventory["skills"]), skills=inventory["skills"][:MAX_SKILLS_NAMED])
    out["inventory"] = inventory
    out["findings"] = _found(out.get("findings"))
    about = out.get("about") or {}
    out["about"] = {k: _cut(about.get(k) or "", n) for k, n in zip(("description", "readme"), own)}
    if out.get("explanation"):
        out["explanation"] = _check(out)["explanation"]
    if shown:
        out["card"] = shown
    return out


def page(results: list) -> list:
    """The results of ``meta`` for several targets, the longest texts that keep the whole within ``MAX_BYTES``,
    with all that ``meta`` says after them."""
    out: list = []
    said = {"mcp_note": MCP_NOTE, "ratings_note": ratings_note(results), "how_to_show": HOW_TO_SHOW + SAY_RATINGS}
    for own in PAGE_STEPS:
        out = [_checked(r, own) for r in results]
        if jsonout.size({"ok": True, "results": out, **said}) <= MAX_BYTES:
            break
    return out


def _joined(names: list, lang: str) -> str:
    return names[0] if len(names) == 1 else "%s %s %s" % (", ".join(names[:-1]), AND[lang], names[-1])


_MORE = ("hidden", "risky", "other_apps")  # the words that show a list of this answer apart from the main one


def _of(listed: int, n: int, lang: str) -> str:
    """"5 из 260 " when only the first ``listed`` of ``n`` hidden ones are in this answer, else "260 "."""
    return ("%d %s %d " % (listed, "из" if lang == "ru" else "of", n)) if 0 < listed < n else "%d " % n


def closing(result: SearchResult, shown=(), named=None) -> dict | None:
    """The list's last line in Russian and English (see ``ASK``): which one to check, and the words that show the
    next page, the hidden new or little-known ones, the hidden risky ones and the finds for other apps, but those of
    ``shown`` (full run of 1.0.3: after «скрытые» the line offered the same «скрытые — 260» again). A hidden list of
    which this answer names only the first ``named`` says so: «5 из 260» (the same run: «скрытые — 260», 20 shown).
    None when there is nothing to show at all."""
    cap = named if isinstance(named, int) else len(result.unproven) + len(result.other_app)
    parts = {"ru": [], "en": []}

    def add(ru, en):
        parts["ru"].append(ru)
        parts["en"].append(en)
    if len(result.candidates) > PAGE:
        add("«ещё» — следующие %d" % PAGE, '"more" for the next %d' % PAGE)
    if result.hidden_unproven and "hidden" not in shown:  # run of 1.0.0: «1 скрытых»; 1, 21: «новый», «скрытый»
        n, listed = result.hidden_unproven, min(len(result.unproven), cap)
        add("«скрытые» — %s%s (мало установок и оценок)" % (_of(listed, n, "ru"), "новых или малоизвестных" if 0 < listed < n
                                                         else plural(n, "новый или малоизвестный", "новых или малоизвестных",
                                                                     "новых или малоизвестных")),
            '"hidden" for %snew or little-known %s (few installs and ratings)' % (_of(listed, n, "en"),
                                                                                 "one" if n == 1 else "ones"))
    if result.hidden_red and "risky" not in shown:
        n = result.hidden_red
        add("«с риском» — %d %s с признаками риска" % (n, plural(n, "скрытый", "скрытых", "скрытых")),
            '"risky" for %d hidden with risk signs' % n)
    if result.hidden_other_app and "other_apps" not in shown:
        names = [apps.short(a) for a in apps.IDS if any(a in (c.fits or ()) for c in result.other_app)]
        n, listed = result.hidden_other_app, min(len(result.other_app), cap)
        add("«другие приложения» — %s" % _of(listed, n, "ru").rstrip() + (" для %s" % _joined(names, "ru") if names else ""),
            '"other apps" for %s' % _of(listed, n, "en").rstrip() + (" made for %s" % _joined(names, "en") if names else ""))
    if result.candidates:
        return {lang: ASK[lang] + (ALSO[lang] + "; ".join(parts[lang]) + "." if parts[lang] else "")
                for lang in ("ru", "en")}
    if not parts["ru"]:
        return None
    start = NONE_POPULAR if result.hidden_unproven else NONE_HERE
    return {lang: start[lang] + "; ".join(parts[lang]) + "." for lang in ("ru", "en")}


def answer(result: SearchResult, for_apps) -> dict:
    """The fields ``search`` prints, the longest texts that keep the whole within ``MAX_BYTES``."""
    out: dict = {}
    for rest, hidden, own_description, own_readme, named in STEPS:
        own = (own_description, own_readme)
        out = {"candidates": [_row(c, 300 if i < PAGE else rest, own) for i, c in enumerate(result.candidates)],
               "missing_sources": result.missing_sources, "warnings": result.warnings,
               "hidden_red": result.hidden_red, "hidden_unproven": result.hidden_unproven,
               "unproven": [_row(c, hidden, None, True) for c in result.unproven[:named]], "for_apps": for_apps,
               "hidden_other_app": result.hidden_other_app,
               "other_app": [_row(c, hidden, None) for c in result.other_app[:named]]}
        if result.risky:
            out["risky"] = [_row(c, hidden, None) for c in result.risky[:named]]
        if result.mcp_servers:
            out.update(mcp_servers=[_row(c, rest, own) for c in result.mcp_servers], mcp_note=MCP_NOTE)
        last, unread = closing(result, named=named), _unread(result.warnings)
        nothing = NOTHING if last is None and not result.mcp_servers else None
        lines = [line for line in (nothing, not_asked(result.missing_sources, result.warnings), last and unread, last) if line]
        if lines:
            last = {lang: " ".join(line[lang] for line in lines) for lang in ("ru", "en")}
        if last:
            out["closing"] = last
        more = {key: closing(result, (key,), named) for key, n in zip(_MORE, (
            result.hidden_unproven, result.hidden_red, result.hidden_other_app)) if n}
        more = {key: line for key, line in more.items() if line}
        if more:  # the line under each of those lists without its own words; full run of 1.1.0 (3.3): it was added
            out["closing_after"] = more  # after this loop and dropped from a big list, so the descriptions go first
        if result.candidates or result.mcp_servers:
            out["how_to_show"] = HOW_TO_SHOW
        if jsonout.size(dict(out, ok=True)) <= MAX_BYTES:
            break
    else:  # even the shortest texts do not fit: closing is said under those lists too
        out.pop("closing_after", None)
    return out
