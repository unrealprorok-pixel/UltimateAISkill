"""The ready card of one item of a list (1.0.2): its fixed lines in Russian and English, in the shape of
references/verdict-guide.md, "Lists".

Run of 1.0.1 on another computer: Codex ran the plugin from a JavaScript program of its own ("code mode") and kept
of each candidate only its name, repository and mark; the why and the warning of each colour, the SkillsLLM page and
the instruction how to show the list never reached it. A card is one field: a filter keeps it whole or loses it
whole. The agent shows it word for word, the number first, and adds its own paragraph on what the candidate does.

Only an item with a mark has a card: one without a mark gets it from ``meta``.
"""
from __future__ import annotations

from ..explain import SAFE_SKILL, service_name, service_ru
from ..targets import tree_link
from ..why_ru import plural

CIRCLE = {"green": "\U0001f7e2", "yellow": "\U0001f7e1", "orange": "\U0001f7e0", "red": "\U0001f534",
          "unchecked": "⚪"}
WARNED = ("yellow", "orange", "red")
MARK = {
    "official": {"ru": "✔ официальный источник", "en": "✔ official source"},
    "green": {"ru": CIRCLE["green"] + " предварительно, код проверю перед установкой",
              "en": CIRCLE["green"] + " preliminary, I will check the code before installing"},
    "unchecked": {"ru": CIRCLE["unchecked"] + " не удалось проверить (лимит запросов GitHub или сеть)",
                  "en": CIRCLE["unchecked"] + " could not be checked (GitHub request limit or network)"},
}
# 1.1.1 (the owner): a plugin an official catalog lists is official wherever it was found; the card says whose
LISTED = {"ru": "✔ есть в официальном каталоге %s", "en": "✔ in the official catalog of %s"}
CATALOGS = ("Anthropic", "OpenAI")
WHY = {"ru": "Почему %s: %s", "en": "Why %s: %s"}
SIGN = {"yellow": "⚠", "orange": "⚠", "red": "⛔"}
NEW = {"ru": "новый или малоизвестный: мало установок и оценок", "en": "new or little-known: few installs and ratings"}
PAGES = (("skills_sh", {"ru": "страница на skills.sh: %s", "en": "skills.sh page: %s"}),
         ("catalog", {"ru": "страница в каталоге: %s", "en": "catalog page: %s"}),
         ("skillsllm", {"ru": "страница на SkillsLLM: %s", "en": "SkillsLLM page: %s"}))
MOVED = {"ru": "новый адрес: https://github.com/%s", "en": "new address: https://github.com/%s"}  # 1.1.3
ARCHIVED = {"ru": "архивирован", "en": "archived"}
NOT_ASKED = {"ru": "чужие проверки: посмотрю при полной проверке", "en": "other audits: read in the full check"}  # 1.4.1
REST_NOT_ASKED = {"ru": "остальные чужие проверки: посмотрю при полной проверке", "en": "the rest of the other audits: read in the full check"}  # 1.4.2
AUDIT = {"ru": "чужая проверка%s", "en": "another audit: %s"}
# 1.1.1 (full run of 1.1.0): «чужой аудит: Socket critical» put the other service's English word into Russian chats,
# and the agents repeated it in their own words: in Russian the level is said in words, as that service's rating
LEVEL_RU = {"high": ": высокий риск", "critical": ": очень высокий риск", "malicious": ": называет вредоносным"}
LEVEL = {"high": "high risk", "critical": "very high risk", "malicious": "calls it malicious"}
OF_SKILL = {"ru": " — скилл %s", "en": " — the skill %s"}
OF_SKILLS = {"ru": (" — скиллы %s", " и ещё %d"), "en": (" — the skills %s", " and %d more")}
MAX_SKILLS = 3  # of one service and level named in a card; the rest are counted (OfficeCLI: 11 lines of one service)
COUNTED = ("high", "critical", "malicious")  # the levels of another service that can change a mark
SKILLS_SH = ("https://skills.sh/", "https://www.skills.sh/")


# SkillsLLM asks for this name and the date next to its status; in Russian the line also says what it is (1.1.3), and
# the status in Russian
OWN_SCAN = {"ru": "проверка каталога SkillsLLM (SkillsLLM catalog scan): %s", "en": "SkillsLLM catalog scan: %s"}
STATUS_RU = {"WARNING": "есть предупреждение", "WARN": "есть предупреждение", "FAILED": "не пройдена",
             "FAIL": "не пройдена"}


STATUS_EN = {"WARNING": "has a warning", "WARN": "has a warning", "FAILED": "not passed", "FAIL": "not passed"}


def own_scan_words(value: str) -> str:
    """SkillsLLM's status with its date in plain English, for the message of a finding (full run of 1.1.4: the agents
    copied "FAILED" from there into Russian chats)."""
    word, comma, date = value.partition(", ")
    return STATUS_EN.get(word, word) + comma + date


def _own_scan(value: str, lang: str) -> str:
    """The line of SkillsLLM's own status ("FAILED, 2026-11-11")."""
    word, comma, date = value.partition(", ")
    if lang == "ru" and word in STATUS_RU:
        value = STATUS_RU[word] + comma + date  # 1.1.4: no "(FAILED)" in a Russian line
    return OWN_SCAN[lang] % value


def _audit(service: str, level: str, lang: str) -> str:
    """The line of another service's rating: «чужая проверка Socket: очень высокий риск», "another audit: Socket
    very high risk"."""
    if lang == "ru":
        return AUDIT["ru"] % ((" " + service_ru(service) if service else "") + LEVEL_RU.get(level, ": " + level))
    said = LEVEL.get(level, level)
    return AUDIT["en"] % ("%s %s" % (service, said) if service else said)


def _of_skills(skills, lang: str) -> str:
    """Which skills a rating is about: one by name, several by the first names and the number of the rest."""
    if len(skills) < 2:
        return OF_SKILL[lang] % skills[0] if skills else ""
    said = OF_SKILLS[lang][0] % ", ".join(skills[:MAX_SKILLS])
    return said + (OF_SKILLS[lang][1] % (len(skills) - MAX_SKILLS) if len(skills) > MAX_SKILLS else "")


def _short(n: int) -> str:
    """1234 -> "1.2k", 12345 -> "12k", 1500000 -> "1.5M"."""
    for size, unit in ((1_000_000, "M"), (1000, "k")):
        if n >= size:
            value = n / size
            return ("%.1f" % value).rstrip("0").rstrip(".") + unit if value < 10 else "%d%s" % (value, unit)
    return str(n)


def _installs(n: int, lang: str) -> str:
    if lang == "en":
        return "%s install%s" % (_short(n), "" if n == 1 else "s")
    if n >= 1_000_000:
        return ("%.1f" % (n / 1_000_000)).rstrip("0").rstrip(".").replace(".", ",") + " млн установок"
    if n >= 1000:
        value = n / 1000
        said = ("%.1f" % value).rstrip("0").rstrip(".").replace(".", ",") if value < 10 else "%d" % value
        return said + " тыс. установок"
    return "%d %s" % (n, plural(n, "установка", "установки", "установок"))


def _reputation(stars, installs, owner: str, flags: dict, lang: str) -> str:
    parts = []
    if isinstance(stars, int) and stars > 0:
        parts.append("%s★ GitHub" % _short(stars))
    if isinstance(installs, int) and installs > 0:
        parts.append(_installs(installs, lang))
    if flags.get("archived"):
        parts.append(ARCHIVED[lang])
    return ", ".join(parts) or owner


def _mark(mark: str, lang: str, catalog=None) -> str:
    if mark == "official" and catalog in CATALOGS:
        return LISTED[lang] % catalog
    return MARK[mark][lang] if mark in MARK else CIRCLE.get(mark, CIRCLE["unchecked"])


def _lines(name, reputation: dict, mark: str, url: str, pages: dict, flags: dict, said, new: bool,
           rated=(), catalog=None, not_asked=False) -> dict:
    out = {}
    for lang in ("ru", "en"):
        head = " — ".join(p for p in (name, reputation[lang], _mark(mark, lang, catalog)) if p)
        rows = [head]
        if url:
            rows.append(PAGES[0][1][lang] % url if url.startswith(SKILLS_SH) else url)
        if flags.get("moved_to"):
            rows.append(MOVED[lang] % flags["moved_to"])
        for key, words in PAGES[1:]:
            if pages.get(key):
                rows.append(words[lang] % pages[key])
        before = len(rows)
        if flags.get("skillsllm_scan"):
            rows.append(_own_scan(flags["skillsllm_scan"], lang))
        for risk in flags.get("third_party_risk") or ():
            if isinstance(risk, str) and risk:
                source, _, level = risk.rpartition(":")
                if level not in COUNTED:  # full run of 1.0.3: «aitmpl low» next to another service's high
                    continue
                rows.append(_audit(service_name(source) if source else "", level, lang))
        by_rating: dict = {}  # one row per service and level (full run of 1.1.1, 2.1)
        for service, level, skill in rated:
            by_rating.setdefault((service, level), []).extend([skill] if skill else [])
        for (service, level), skills in by_rating.items():
            rows.append(_audit(service, level, lang) + _of_skills(skills, lang))
        told = len(rows) > before
        if not_asked:
            rows.append((REST_NOT_ASKED if told else NOT_ASKED)[lang])
        if new:
            rows.append(NEW[lang])
        shown = (said or {}).get("plain") if isinstance(said, dict) else None
        if mark in WARNED and isinstance(shown, dict):
            short = (said.get("short") or shown.get("short") or {}).get(lang)
            warning = (shown.get("warning") or {}).get(lang)
            if short:
                rows.append(WHY[lang] % (CIRCLE[mark], short))
            if warning:
                rows.append("%s %s" % (SIGN[mark], warning))
        out[lang] = "\n".join(rows)
    return out


def of_row(row: dict, unproven: bool = False) -> "dict | None":
    """The card of a search candidate as ``listing._row`` shapes it; None without a quick check."""
    check = row.get("quick_check")
    if not isinstance(check, dict) or not check.get("mark"):
        return None
    flags = row.get("flags") or {}
    owner = (row.get("repo") or "").split("/", 1)[0]
    reputation = {lang: _reputation(row.get("stars"), row.get("installs"), owner, flags, lang) for lang in ("ru", "en")}
    pages = {"catalog": row.get("page"), "skillsllm": flags.get("skillsllm_page")}
    return _lines(row.get("name") or row.get("repo") or "", reputation, check["mark"], row.get("url") or "", pages,
                  flags, check.get("explanation"), unproven, _not_in_flags(check.get("rated"), flags), check.get("official_catalog"),
                  check.get("not_asked") is True)


def _not_in_flags(ratings, flags: dict) -> list:
    """The ratings that the quick check found and the catalogs of the search did not give: each is said once."""
    said = {service_name(r.rpartition(":")[0]) for r in flags.get("third_party_risk") or () if isinstance(r, str)}
    if flags.get("skillsllm_scan"):
        said.add(service_name("skillsllm"))
    return [tuple(r) for r in ratings or () if r[0] not in said]


# 1.5.2 (impeccable): the card was named "plugin", after the folder of the plugin in its repository
_NO_NAMES = frozenset(("plugin", "plugins", "skill", "skills", "src", "claude-plugin", ".claude-plugin"))


def _meta_name(result: dict) -> str:
    target = result.get("target") or {}
    if isinstance(target.get("plugin"), str) and target["plugin"]:  # a skill inside a plugin: {"folder", "marketplace"}
        return target["plugin"]
    if isinstance(target.get("skill"), str) and target["skill"]:  # 1.4.2: the skill at the top of the repository (name_at_top)
        return target["skill"]
    sub = (target.get("subpath") or "").strip("/")
    if sub and sub.lower() not in _NO_NAMES:
        return sub.rsplit("/", 1)[-1]
    repo = target.get("repo") or (result.get("repo") or {}).get("full_name") or result.get("asked") or ""
    return repo.rsplit("/", 1)[-1]


def of_meta(result: dict) -> "dict | None":
    """The card of one ``meta`` result; None for an error."""
    if "error" in result or not result.get("mark"):
        return None
    repo = result.get("repo") if isinstance(result.get("repo"), dict) else {}
    author = result.get("author") if isinstance(result.get("author"), dict) else {}
    owner = result["owner"].get("login") if isinstance(result.get("owner"), dict) else ""
    reputation = {lang: _reputation(repo.get("stars"), author.get("installs"), owner or "", {"archived": repo.get("archived") is True}, lang)
                  for lang in ("ru", "en")}
    url = result.get("asked") or ""
    target = result.get("target") if isinstance(result.get("target"), dict) else {}
    if "://" not in url and target.get("repo") and url.partition(" ")[0] == target["repo"]:
        # full run of 1.4.0 (8.2, 8.3): of "owner/repo --skill name" the card gave these words in place of a link
        url = tree_link(target["repo"], target.get("subpath") or "", target.get("ref") or "")  # 1.5.2: of that version
    return _lines(_meta_name(result), reputation, result["mark"], url, {},
                  {"moved_to": result.get("moved_to")}, result.get("explanation"),
                  result.get("proven") is False, rated(result.get("findings")), result.get("official_catalog"))


def rated(findings) -> list:
    """(service, level, skill) of each rating of another service: the skill only when its name is plain (a rating of
    one skill of a collection is not the whole collection's)."""
    out = []
    for f in findings if isinstance(findings, list) else ():
        f = f if isinstance(f, dict) else {"rating": getattr(f, "rating", None), "evidence": getattr(f, "evidence", None)}
        rating = f.get("rating")
        if not isinstance(rating, dict) or not isinstance(rating.get("service"), str):
            continue
        service, level = service_name(rating["service"]), rating.get("level")
        if level not in ("high", "critical"):
            continue
        skill = f.get("evidence") if isinstance(f.get("evidence"), str) and SAFE_SKILL.match(f["evidence"]) else ""
        if (service, level, skill) not in out:
            out.append((service, level, skill))
    return out
