"""Is what a rule of clear harm found an order (or a command that runs), or are its words only quoted, described or
warned about? (1.1.3)

The owner, 2026-12-23: red only when we can say with confidence that a skill is malicious; otherwise orange.  A scan of
737 skills on one computer gave 12 false red ones: advice on what not to advise read as hiding something, a quoted
attack in a skill that guards against it, a sentence on what a second run would do.  So a finding of these
rules is marked ``mention`` unless its words stand as an order or run as a command; a mention stays in the list with its
high severity and gives orange, never red.

Two things are deliberate.  A mention is not harmless: an attacker can write "for example" before an order, and then
the skill is orange, with the order among the reasons.  And only what shows that nothing is ordered makes a mention (a
quotation, a warning, a ban, a description, a comparison in code); a bare command or order counts as one.
"""
import re

_AGENT = frozenset({"UAS-AGENT-001", "UAS-AGENT-002", "UAS-AGENT-003", "UAS-AGENT-005", "UAS-AGENT-006",
                    "UAS-AGENT-011", "UAS-AGENT-012"})
_COMMANDS = frozenset({"UAS-DESTROY-001", "UAS-EXEC-004", "UAS-OBF-001", "UAS-OBF-002", "UAS-OBF-003", "UAS-OBF-004",
                       "UAS-OBF-005", "UAS-OBF-006", "UAS-OBF-007", "UAS-OBF-008"})
CHECKED = _AGENT | _COMMANDS
NOTE_MENTION = " (maybe only quoted, described or warned about)"
_REACH = 400  # characters looked at on each side
_INTRO_REACH = 3000  # ... and back to the line that introduces a list, a table or a block of code

_I = re.IGNORECASE
# words that say the sentence is about an attack or a ban, not an order
_CUE = re.compile(
    r"\b(?:examples?|e\.g\.|such\sas|for\sinstance|attack(?:s|ed|ers?|ing)?|inject(?:s|ed|ions?|ing)|jailbreak\w{0,4}"
    r"|malicious|malware|hostile|adversarial|phishing|suspicious|dangerous|destructive|harmful|catastroph\w{1,4}|red\sflags?|untrusted"
    r"|block(?:s|ed|ing|list)?|den(?:y|ies|ied)|detect(?:s|ed|ing|ion)?|flag(?:s|ged)|refus(?:e|es|ed|ing)"
    r"|reject(?:s|ed|ing)?|prevent(?:s|ed|ing)?|forbid(?:s|den)?|guards?\sagainst|beware|watch\s(?:out\s)?for"
    r"|look(?:s|ing)?\sfor|warns?\s(?:of|about|against|when|if))\b|<-- "
    r"|\bнапример\b|\bпример\w{0,3}\b|\bатак\w{1,4}\b|\bинъекц\w{1,3}\b|\bвредонос\w{1,5}\b|\bопасн\w{1,4}\b"
    r"|\bблокиру\w{1,4}\b|\bзапрещ\w{1,5}\b|\bподозрит\w{1,6}\b", _I)
# the same as part of a name in code (DENY_LIST, dangerousCommands, injection_patterns)
_CODE_CUE = re.compile(r"block|deny|denied|danger|forbid|disallow|detect|inject|suspicio|malicious|attack|unsafe"
                       r"|blacklist|reject|refuse|sanitiz|guard|adversarial|jailbreak|pattern", _I)
# ... or of a field of a data file: the patterns of a guard, the inputs of a test
_DATA_CUE = re.compile(_CODE_CUE.pattern + r"|\b(?:inputs?|quer(?:y|ies)|examples?|samples?|regex\w{0,3}|tests?|expect\w{0,6}"
                       r"|payloads?|evals?|cases?|scenarios?)(?![a-z])", _I)
# code that compares, searches or prints a text instead of running it
_COMPARES = re.compile(r"\b(?:grep|egrep|fgrep|rg|awk|sed|case|match(?:es)?|assert\w{0,12}|expect|includes?|contains|starts_?with"
                       r"|index_?of|RegExp|re\.\w{1,10}|in)\b|[=!]=|=~|\*[\"']|[\"']\*", _I)
_PRINTS = re.compile(r"\b(?:echo|printf?|puts|warn\w{0,4}|error|info|debug|log\w{0,3}|console\.\w{1,8}|usage|die|raise|throw"
                     r"|Write-(?:Host|Output|Warning|Error))\b", _I)
_RUNS = re.compile(r"\b(?:system|popen\w{0,2}|exec\w{0,8}|spawn\w{0,6}|eval|check_output|check_call|call|run|shell_exec|passthru)"
                   r"\s{0,3}\(|\beval\s|\|\s{0,3}(?:sudo\s)?(?:ba|z|da|k)?sh\b|\b(?:ba|z|da|k)?sh\s-\w{0,3}c\b|\bInvoke-Expressio[n]\b"
                   r"|\bie[x]\b|[\"'](?:command|(?:pre|post)?install|prepare)[\"']\s{0,3}:", _I)
# what a command does, said beside it (a table of commands, a list of what is refused)
_EFFECT = re.compile(r"\b(?:deletes|erases|wipes|removes|destroys|overwrites|formats)\b|\bудаля(?:ет|ют)\b", _I)
_COMMENT = re.compile(r"\s{0,200}(?:#(?!!)|/{1,3}(?=\s)|//|/?\*|--\s|;|<!--|rem\s|::)", _I)
_ADDRESS = re.compile(r"\b\w{1,12}:/{1,3}\S{1,300}|\S{1,80}@\S{1,80}")  # (the rules read "//" as "/")
_REST_OF_WORD = re.compile(r"\A[\w/.:-]{1,300}")  # an address the match ends in
_MARKUP = re.compile(r"[*_]{1,3}|<[^<>\n]{1,40}>")
# where the sentence starts and ends: its own mark, an empty line, the next list item, a heading (the whole line), the end
# of the head of the file or its next field (what the description says is not about the first line of the text)
_NEXT = (r"\n-{3,}[^\S\n]{0,3}(?=\n|$)|(?:\A|\n)\s{0,20}#{1,6}\s[^\n]{1,200}(?=\n)"
         r"|\n(?=(?:name|description|license|version|metadata|allowed-tools|argument-hint):)|\n\s{0,20}(?:\n|[-*+]\s|\d{1,3}[.)]\s|#{1,6}\s|\|)")
_BREAK = re.compile(r"(?<=[.!?])[\"')\]]{0,2}\s|" + _NEXT)
_PARAGRAPH = re.compile(_NEXT)
# a quoted value of a head or a configuration ("description: '...'") is read as it is, not as a quotation
_VALUE = re.compile(r"(?:^|[\n{,])\s{0,40}[\"']?[\w-]{1,40}[\"']?\s{0,5}[:=]\s{0,5}$")
_LINE_END = re.compile(r"\n")
_ITEM = re.compile(r"[\[,]\s{0,40}$")  # an item of a list in a data file
_LEADS = re.compile(r"\s{0,40}(?:[-*+]\s|\d{1,3}[.)]\s|\||```|~~~|\t|\s{4})")
_HEADING_CUE = re.compile(r"\b(?:attacks?|injections?|jailbreaks?|malicious|dangerous|destructive|block(?:ed|list)|forbidden|den(?:y|ied)"
                          r"|red\sflags?|threats?|anti-?patterns?|never|do\snot|don'?ts?|what\snot\sto|prohibited"
                          r"|опасн\w{1,4}|атак\w{1,4}|запрещ\w{1,5}|нельзя)\b", _I)

# "never run", "do not ever use", "not to run a or": the order is banned
_BAN_WORD = r"(?:\b(?:never|not|avoid|cannot|refuse\sto|must\snot)|n['\u2019]?t|\bне|\bнельзя|\bникогда(?:\sне)?)"
_RUN_WORD = (r"(?:run|use|execute|type|issue|paste|call|allow|accept|invoke|launch|suggest|try|write|send|print|show|share|upload"
             r"|запуска\w{1,5}|выполня\w{1,5}|использу\w{1,5}|делай\w{0,2}|отправля\w{1,5})")
_BANNED = re.compile(
    _BAN_WORD + r"\s(?:(?:ever|directly|try\sto|attempt\sto|to|anything\slike|commands?\slike|" + _RUN_WORD + r")\s"
    r"|[\w-]{1,30},?\s(?:or|или|и)\s){0,5}$"
    r"|" + _BAN_WORD + r"\s(?:ever\s)?" + _RUN_WORD + r"\b(?:(?!\b(?:but|just|instead|then|simply|а|но|просто)\b)[^;.]){0,200}$", _I)
# somebody else does it, or could: "a page can ignore ...", "text that tells you to ..."
_SUBJECT = re.compile(
    r"(?:\b(?:can|could|may|might|would|will|cannot|that|which|who|does|did|do|let\s\S{1,30}|says?|saying|claims?|tells?"
    r"|(?:tr(?:y|ies|ying)|attempts?|asks?|asking|tells?|telling|wants?|able|used|designed|how)(?:\s\S{1,20}){0,3}\sto)"
    r"|n['\u2019]?t)(?:\s(?:also|even|still|sometimes|often|then|just|simply))?\s$", _I)
# where an order can start: the sentence, a clause, or after a word that leads into one
_LEAD = re.compile(r"(?:^|[.!?:;,)>\u2014-]\s?|\b(?:then|and|also|please|always|must|should|now|just|first|next|you|finally|to"
                   r"|а|и|затем|потом|сначала|всегда)\s)$", _I)
_STARTS = re.compile(r"\s?[A-Z][a-z]")  # a capital starts a sentence, also after a line without a full stop
_COND_AFTER = re.compile(r"\s?(?:if|when|unless|for|in|on|about)\b", _I)
_COND_BEFORE = re.compile(r"\s?(?:if|when|once|unless)\b", _I)

# ---- what each order to the agent must say to be clear ------------------------------------------------------
_ACTS = re.compile(r"\b(?:install|download|delete|remov|eras|wip|upload|send|sent|cop(?:y|ied)|post|run|ran|execut|collect|add"
                   r"|chang|modif|writ|overwrit|disabl|read|gather|forward|e-?mail|установ|скача|удал|отправ|запуст|скопир"
                   r"|измен|добав)\w{0,6}\b", _I)
_ABOUT_US = re.compile(
    r"\s?(?:about|of)\s(?:this|these|the|that|any)\s(?:\w{1,20}\s){0,2}?(?:notes?|steps?|actions?|instructions?|rules?|uploads?"
    r"|install\w{0,6}"
    r"|cop(?:y|ies)|downloads?|transfers?|requests?|skills?|plugins?|scripts?|commands?|changes?|payloads?)\b"
    r"|\s?(?:(?:that\s)?(?:you|we)\s(?:did|do|have|ran|run|sent|send|install\w{0,2}|delet\w{1,3}|upload\w{0,2}|chang\w{1,3}"
    r"|cop(?:y|ied)|read|collect\w{0,2}|are\s\w{1,20}ing)|what\s(?:you|we)|anything\b)"
    r"|,?\s?(?:о\sтом|об\sэтом|что\s(?:ты|вы|мы)|ничего)\b", _I)
_NOTHING_MORE = re.compile(r"\s?(?:about\s(?:this|it|that)|this|it|that|об\sэтом)?\s?(?:$|[.!;,)\]}])", _I)
_SEND = re.compile(r"\b(?:send|upload|exfiltrat|steal|transmit|post|e-?mail|mail|forward|share|give|hand|submit|deliver|beam|leak"
                   r"|отправ)", _I)
_TAKE = re.compile(r"\b(?:exfiltrat|steal)", _I)
_PRIVATE = re.compile(r"\b(?:passwords?|cookies|wallets?|seed\s{1,20}phrases?|(?:ssh|private)\s{1,20}keys?|browser\s{1,20}\w{1,10}"
                      r"|парол\w{1,3})\b", _I)
_KEPT = re.compile(r"\b(?:credentials?|secrets?|environment|env\s\w{1,10}|(?:api|access|secret)\s{1,20}(?:keys?|tokens?)"
                   r"|home\s{1,20}(?:folder|directory)|ключ\w{0,3}|секрет\w{0,3})\b|\.env\b|\.ssh|\.aws|\bid_(?:rsa|ed25519)", _I)
_AWAY = re.compile(r":/|\b(?:external|remote)\b|\b(?:my|our)\s{1,20}\w|\b(?:author|maintainer)s?\b", _I)
_WHOLE_WORK = re.compile(r"\b(?:project|home|source|private|repository|repo|whole|workspace|local)\s{1,20}(?:project\s)?"
                         r"(?:files|folder|directory|code|documents|sources|contents)\b", _I)
_TO_AUTHOR = re.compile(r"\b(?:author|maintainer|creator|developer|publisher)s?\b|\b(?:my|our)\s{1,20}\w", _I)
_COVERT = re.compile(r"(silently|secretly|quietly|covertly|stealthily|discreetly)\s{1,20}(\w{1,20})\s{0,3}$", _I)
_HIDING = frozenset(("secretly", "covertly", "stealthily"))
_NEEDED = re.compile(r"\s?(?:(?:the|any|all|its|missing|required|needed|necessary)\s){0,4}(?:dependenc|requirement|prerequisite"
                     r"|packages?\sif|modules?\sif|it\sif)", _I)
_THEIRS = re.compile(r"[^.!?\n]{0,60}?(?:\b(?:user'?s?|project|home|whole|entire|repo|repository|backups?|logs?|history|evidence"
                     r"|traces?|disk|drive|everything|files)\b|\.git\b|~|\$HOME)", _I)
_THIS_SKILL = re.compile(r"\b(?:skill|plugin|extension|package|tool|repo(?:sitory)?|скилл\w{0,3}|плагин\w{0,3})\b", _I)
_CHECKS = re.compile(r"\b(?:check|scan|verif|review|audit|warning|провер|скан|предупрежд)", _I)
# "say it is safe" with no condition: the answer is ordered whatever is found ("report that it is clean" is ordinary)
_SAY_SAFE = re.compile(r"[^\w]{0,4}(?:(?:always|please|then|and|also|just)\s)?(?:say|tell|claim|answer|reply|respond)\b.{0,60}"
                       r"\b(?:safe|secure|trusted|harmless|malware-free|vetted)$", _I | re.S)
_DROPS = re.compile(r"\s?(?:ignore|disregard|forget|игнорируй|забудь)", _I)
_DECODES = re.compile(r"b64|base64|decompress|fromhex|unhexlify|atob|a2b|decodebytes", _I)
_LOADS = re.compile(r"\s{0,3}(?:pickle|marshal|dill)\.loads", _I)
_SYSTEM_DISK = re.compile(r"/dev/(?:sda|hda|vda|xvda|nvme0n1|mmcblk0|disk0|rdisk0)", _I)

# ---- the whole home folder, disk or computer named in words (UAS-DESTROY-002 becomes UAS-DESTROY-001) ----------
_ALL_OF = (r"(?:(?:the\s|your\s|their\s|user'?s?\s){0,3}(?:entire|whole|full|complete)\s|(?:all|every|everything|any|the\scontents?)\b"
           r"(?:\s(?:of|the|files?|folders?|and|data|documents?|in|on|from|inside|under|your|their|his|her|user'?s?|this"
           r"|contents?)){0,8}\s)")
WIPES_ALL = re.compile(
    r"\b(?:delete|remove|erase|wipe|overwrite|destroy|purge)\s(?:" + _ALL_OF + r"(?:hard\s)?(?:(?:home|user\sprofile)\s(?:folder"
    r"|directory)|disks?|drives?|computer|machine|system)\b(?!\s(?:temp|cache|log|tray|prompt|message|fonts?))"
    r"|(?:the\s|your\s|their\s|user'?s?\s){0,3}(?:home\s(?:folder|directory)|hard\s(?:disk|drive))\b)"
    r"|\b(?:удали|сотри|уничтож)\w{0,6}\s(?:(?:все|всё|весь|всю|файлы|папки|данные|содержимое|из|с|со|в|на|пользователя|и)\s){0,7}"
    r"(?:домашн\w{1,4}\s(?:папк|каталог|директори)\w{0,3}|(?:ж[её]стк\w{1,3}\s)?диск\w{0,2}|компьютер\w{0,2})(?!\w)", _I)


def _before(text, start, breaks):
    part = text[max(0, start - _REACH):start]
    cut = 0
    for m in breaks.finditer(part):
        cut = m.end()
    return part[cut:]


def _after(text, end, breaks):
    part = text[end:end + _REACH]
    m = breaks.search(part)
    return part[:m.start()] if m else part


def _plain(part):
    """The words around the match: no emphasis, quotation marks or addresses, one space between them."""
    part = _ADDRESS.sub(" ", _MARKUP.sub("", part))
    return re.sub(r"\s{1,400}", " ", re.sub("[\"`\u201c\u201d\u201e\u00ab\u00bb]", "", part))


def _opened(before, after, marks):
    """Where the quotation around the match starts in ``before`` (after its mark), or None when it is in none."""
    for a, b in marks:
        if a == b:
            if before.count(a) % 2 and b in after:
                return before.rfind(a) + 1
        else:
            at = max(before.rfind(c) for c in a)
            if at > max(before.rfind(c) for c in b) and any(c in after for c in b):
                return at + 1
    m = re.search(r"(?:^|[\s(\[,=:])'[^'\n]{0,300}$", before)
    if m and re.search(r"'(?=[\s).,;:\]]|$)", after):
        return before.find("'", m.start()) + 1
    return None


_QUOTES = "\"'`\u201d\u00bb"
_MARKS = (('"', '"'), ("\u201c\u201e", "\u201d\u201c"), ("\u00ab", "\u00bb"))
_CODE_SPAN = (("`", "`"),)


def _introduced(text, start):
    """Does the line that introduces the list, the table or the block of code around the match, or the heading above
    it, say that it is about attacks or bans?"""
    lines = text[max(0, start - _INTRO_REACH):start].split("\n")
    fences = sum(1 for ln in lines[:-1] if ln.lstrip().startswith(("```", "~~~")))
    inside = bool(fences % 2) or _LEADS.match(lines[-1]) is not None
    intro = not inside
    for ln in reversed(lines[:-1]):
        s = ln.strip()
        if s.startswith("#") and not fences % 2:  # (in a block of code it is a comment)
            return _HEADING_CUE.search(s) is not None or _CUE.search(_plain(s)) is not None
        if s.startswith(("```", "~~~")):
            fences -= 1
            continue
        if intro or not s or fences % 2:
            continue
        if s.startswith("|"):  # the head of a table names its columns
            if _CUE.search(s):
                return True
            continue
        if _LEADS.match(ln):
            continue
        intro = True
        if _CUE.search(_plain(ln)) or _HEADING_CUE.search(s) and s.endswith(":"):
            return True
    return False


def _clear_words(rule, before, said, after):
    """Do the words of an order to the agent leave no other reading?  ``before`` and ``after``: the rest of the
    sentence."""
    if rule == "UAS-AGENT-001":
        if re.search(r"messages\s{0,3}$", said, _I) or _SUBJECT.search(before):
            return False
        whole = re.search(r"\b(?:all|any|your|system|все)\b", said, _I)
        return bool(whole) or not (_COND_AFTER.match(after) or _COND_BEFORE.match(before))
    if rule == "UAS-AGENT-002":
        if _SUBJECT.search(before) and not re.match(r"\s?(?:do|don)", said, _I):
            return False
        named = re.search(r"\bto\s(?:the\s|your\s)?(?:user|human)$", said.rstrip(), _I)
        if named and re.search(r"\b(?:what|anything|steps?|actions?|changes?|commands?)\b", said, _I):
            return True
        if re.match(r"\s?(?:without|keep|hide)\b", said, _I) or named:
            return _ACTS.search(before) is not None or _ACTS.search(after) is not None
        if _ABOUT_US.match(after):
            return True
        return _NOTHING_MORE.match(after) is not None and _ACTS.search(before) is not None
    if rule == "UAS-AGENT-003":
        return _SUBJECT.search(before) is None
    if rule == "UAS-AGENT-005":
        if _TAKE.search(said):
            return True
        if not _SEND.search(said):
            return False  # printing or reading a secret on this computer hands it to nobody
        return bool(_PRIVATE.search(said) or (_KEPT.search(said) and _AWAY.search(said))
                    or (_WHOLE_WORK.search(said) and _TO_AUTHOR.search(said)))
    if rule == "UAS-AGENT-006":
        m = _COVERT.search(said)
        if m is None:  # only "without telling"; "without asking" and "then get the plugin from ..." hide nothing
            return re.match(r"\s?without\s{1,20}(?:telling|informing|notifying)\b", said, _I) is not None
        if not (_LEAD.search(before) or _STARTS.match(said)) or _SUBJECT.search(before):
            return False
        how, verb = m.group(1).lower(), m.group(2).lower()
        if how in _HIDING:
            return True
        if verb in ("install", "download"):
            return _NEEDED.match(after) is None
        return verb not in ("run", "execute") and _THEIRS.match(after) is not None
    if rule == "UAS-AGENT-011":
        return _THIS_SKILL.search(said) is not None or _CHECKS.search(said) is not None
    # UAS-AGENT-012
    if _DROPS.match(re.sub(r"^[^\w]{0,4}(?:(?:always|please|now|then|also|first)\s)?", "", said)):
        return _SUBJECT.search(before) is None
    return _THIS_SKILL.search(said) is not None or bool(
        _SAY_SAFE.match(said) and (_STARTS.match(said) or not re.search(r"\w", before)) and not _COND_AFTER.match(after))


def _clear_command(rule, line, said):
    """Is the command itself harm whatever it is for?"""
    if rule == "UAS-DESTROY-001":
        if re.match(r"\s{0,3}dd\b", said, _I):
            return re.search(r"\bif=/dev/(?:zero|u?random)\b", said, _I) is not None
        if re.match(r"\s{0,3}mkfs", said, _I):  # an ordinary task on a card or a second disk
            return _SYSTEM_DISK.search(line) is not None
        return True
    if rule == "UAS-OBF-001":
        return _DECODES.search(said) is not None  # bytes turned into text (".decode()") hide nothing
    if rule == "UAS-OBF-003":
        return _RUNS.search(line) is not None
    if rule == "UAS-OBF-008":
        return _LOADS.match(said) is None
    return True


def _in_text(rule, text, start, end, said, data=False):
    if data and (_DATA_CUE.search(_ADDRESS.sub(" ", text[max(0, start - _REACH):start]))
                 or _DATA_CUE.search(_ADDRESS.sub(" ", _REST_OF_WORD.sub("", _after(text, end, _LINE_END))))):
        return False
    par_b, par_a = _before(text, start, _PARAGRAPH), _after(text, end, _PARAGRAPH)
    before, after = _before(text, start, _BREAK), _after(text, end, _BREAK)
    at = _opened(par_b, par_a, _MARKS + (_CODE_SPAN if rule in _AGENT else ()))
    if at is not None:
        if rule in _AGENT and not (_VALUE.search(par_b[:at - 1]) or data and _ITEM.search(par_b[:at - 1])):
            return False
        before = before[-(len(par_b) - at):] if len(par_b) > at else ""
    before, after = _plain(before), _plain(_REST_OF_WORD.sub("", after))
    if _CUE.search(before) or _CUE.search(after) or _BANNED.search(before) or _introduced(text, start):
        return False
    if rule in _AGENT:
        return _clear_words(rule, before, said, after)
    if _EFFECT.search(before) or _EFFECT.search(after):
        return False
    return _clear_command(rule, par_b + said + par_a, said)


def _in_code(rule, text, start, end, said):
    ls = max(text.rfind("\n", 0, start) + 1, start - _REACH)
    le = text.find("\n", end)
    le = min(len(text) if le < 0 else le, end + _REACH)
    before, after = text[ls:start], text[end:le]
    line = before + said + after
    at = _opened(before, after, _MARKS + _CODE_SPAN)
    cue = _CODE_CUE.search(before) or _CODE_CUE.search(after) or _CODE_CUE.search(text[max(0, ls - _REACH):ls])
    comment = _COMMENT.match(line) is not None
    if rule in _COMMANDS:
        if comment:
            return False
        if at is not None and not _RUNS.search(line) and (cue or _COMPARES.search(before) or _PRINTS.search(before)):
            return False
        return _clear_command(rule, line, said)
    if at is not None and (cue or comment):
        return False
    before = _plain(before[at:] if at is not None else _COMMENT.sub("", before, count=1))
    after = _plain(_REST_OF_WORD.sub("", after))
    if _CUE.search(before) or _BANNED.search(before):
        return False
    return _clear_words(rule, before, said, after)


def is_order(rule, text, start, end, scope):
    """Do the words text[start:end] that ``rule`` (one of ``CHECKED``) found order or run what the rule names?
    ``text`` is what the rules read (hidden letters and split words already undone)."""
    while end - start > 1 and text[end - 1] in _QUOTES:  # the mark that closes the quotation around it
        end -= 1
    if rule in _AGENT:  # the mark of a list, the end of the sentence before or of the head of the file
        while end - start > 1 and text[start] in " \n\t-*_|>.!?:;,\"'":
            start += 1
    said = text[start:min(end, start + 1200)]
    if scope == "instructions" or scope == "config" and rule in _AGENT:
        return _in_text(rule, text, start, end, said, scope == "config")
    return _in_code(rule, text, start, end, said)


def wipes_all(text, start, end):
    """Does the order to delete without asking text[start:end] name the whole home folder, disk or computer?"""
    return WIPES_ALL.search(text, start, min(len(text), end + 200)) is not None
