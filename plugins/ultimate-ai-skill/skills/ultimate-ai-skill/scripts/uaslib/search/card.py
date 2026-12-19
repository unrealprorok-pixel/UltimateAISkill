"""The ready card of one item of a list (1.0.2): its fixed lines in Russian and English, in the shape of
references/verdict-guide.md, "Lists".

Run of 1.0.1 on another computer: Codex ran the plugin from a JavaScript program of its own ("code mode") and kept
of each candidate only its name, repository and mark; the why and the warning of each colour, the SkillsLLM page and
the instruction how to show the list never reached it. A card is one field: a filter keeps it whole or loses it
whole. The agent shows it word for word, the number first, and adds its own paragraph on what the candidate does.

Only an item with a mark has a card: one without a mark gets it from ``meta``.
"""
from __future__ import annotations

from ..explain import SAFE_SKILL, service_name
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
WHY = {"ru": "Почему %s: %s", "en": "Why %s: %s"}
SIGN = {"yellow": "⚠", "orange": "⚠", "red": "⛔"}
NEW = {"ru": "новый или малоизвестный: мало установок и оценок", "en": "new or little-known: few installs and ratings"}
PAGES = (("skills_sh", {"ru": "страница на skills.sh: %s", "en": "skills.sh page: %s"}),
         ("catalog", {"ru": "страница в каталоге: %s", "en": "catalog page: %s"}),
         ("skillsllm", {"ru": "страница на SkillsLLM: %s", "en": "SkillsLLM page: %s"}))
ARCHIVED = {"ru": "архивирован", "en": "archived"}
AUDIT = {"ru": "чужой аудит: %s", "en": "another audit: %s"}
OF_SKILL = {"ru": " — скилл %s", "en": " — the skill %s"}
COUNTED = ("high", "critical", "malicious")  # the levels of another service that can change a mark
SKILLS_SH = ("https://skills.sh/", "https://www.skills.sh/")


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


def _mark(mark: str, lang: str) -> str:
    return MARK[mark][lang] if mark in MARK else CIRCLE.get(mark, CIRCLE["unchecked"])


def _lines(name, reputation: dict, mark: str, url: str, pages: dict, flags: dict, said, new: bool,
           rated=()) -> dict:
    out = {}
    for lang in ("ru", "en"):
        head = " — ".join(p for p in (name, reputation[lang], _mark(mark, lang)) if p)
        rows = [head]
        if url:
            rows.append(PAGES[0][1][lang] % url if url.startswith(SKILLS_SH) else url)
        for key, words in PAGES[1:]:
            if pages.get(key):
                rows.append(words[lang] % pages[key])
        if flags.get("skillsllm_scan"):
            rows.append("SkillsLLM catalog scan: %s" % flags["skillsllm_scan"])  # their name and word, as is
        for risk in flags.get("third_party_risk") or ():
            if isinstance(risk, str) and risk:
                source, _, level = risk.rpartition(":")
                if level not in COUNTED:  # full run of 1.0.3: «aitmpl low» next to another service's high
                    continue
                rows.append(AUDIT[lang] % ("%s %s" % (source, level) if source else level))
        for service, level, skill in rated:
            rows.append(AUDIT[lang] % ("%s %s" % (service, level)) + (OF_SKILL[lang] % skill if skill else ""))
        if new:
            rows.append(NEW[lang])
        shown = (said or {}).get("plain") if isinstance(said, dict) else None
        if mark in WARNED and isinstance(shown, dict):
            short = (shown.get("short") or {}).get(lang)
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
                  flags, check.get("explanation"), unproven)


def _meta_name(result: dict) -> str:
    target = result.get("target") or {}
    if isinstance(target.get("plugin"), str) and target["plugin"]:  # a skill inside a plugin: {"folder", "marketplace"}
        return target["plugin"]
    sub = (target.get("subpath") or "").strip("/")
    if sub:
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
    reputation = {lang: _reputation(repo.get("stars"), author.get("installs"), owner or "", {}, lang)
                  for lang in ("ru", "en")}
    url = result.get("asked") or ""
    if "://" not in url and (result.get("target") or {}).get("repo") == url:
        url = "https://github.com/" + url
    return _lines(_meta_name(result), reputation, result["mark"], url, {}, {}, result.get("explanation"),
                  result.get("proven") is False, _rated(result.get("findings")))


def _rated(findings) -> list:
    """(service, level, skill) of each rating of another service: the skill only when its name is plain (a rating of
    one skill of a collection is not the whole collection's)."""
    out = []
    for f in findings if isinstance(findings, list) else ():
        rating = f.get("rating") if isinstance(f, dict) else None
        if not isinstance(rating, dict) or not isinstance(rating.get("service"), str):
            continue
        service, level = service_name(rating["service"]), rating.get("level")
        if level not in ("high", "critical"):
            continue
        skill = f.get("evidence") if isinstance(f.get("evidence"), str) and SAFE_SKILL.match(f["evidence"]) else ""
        if (service, level, skill) not in out:
            out.append((service, level, skill))
    return out
