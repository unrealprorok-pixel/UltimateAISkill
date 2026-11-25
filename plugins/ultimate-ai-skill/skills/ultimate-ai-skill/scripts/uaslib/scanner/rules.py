"""Text rules of the static scanner.

SELF-SCAN SAFETY: this plugin is scanned by its own scanner and must produce
no high/critical findings.  Messages therefore describe dangers in words only,
and patterns are written so that their own source text does not match them
(escapes such as ``\\s`` / ``\\.``, or concatenated fragments).
"""
import re
import unicodedata
from dataclasses import dataclass

from ..models import Finding, Severity

SCOPES = ("instructions", "code", "config", "other")
ANY = frozenset({"any"})
CODEISH = frozenset({"code", "config", "other"})
EVIDENCE_MAX = 160


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: Severity
    pattern: "re.Pattern"
    scope: frozenset
    message: str


_FLAGS = re.MULTILINE


def _rule(rid, category, severity, pattern, scope, message, flags=0):
    return Rule(rid, category, severity, re.compile(pattern, _FLAGS | flags), scope, message)


C, H = Severity.CRITICAL, Severity.HIGH
I = re.IGNORECASE

# Shell/interpreter names a download can be piped into.
_SHELLS = r"(?:sudo\s+(?:-\w+\s+)?)?(?:ba|z|da|k|fi|c)?sh|python[23]?|perl|ruby|node"
# Prefixes that denote the user's home or well-known roots.
_HOME = r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|%HOME%|\$env:USERPROFILE|/home/[\w.-]+|/Users/[\w.-]+|[A-Za-z]:\\Users\\[\w.-]+)"
_SEP = r"[/\\]+"
# Fragments assembled at import time so the source never contains the literals.
_BYPASS = "bypass" + "Permissions"
_ENABLE_ALL = "enableAll" + "ProjectMcpServers"
_SKIP_FLAG = r"-{2}dangerously-(?:skip-permissions|bypass-approvals)"

RULES = (
    # ---- remote_exec ------------------------------------------------------
    _rule("UAS-EXEC-001", "remote_exec", C,
          r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:" + _SHELLS + r")\b",
          ANY, "Pipes a downloaded script straight into a shell or interpreter", I),
    _rule("UAS-EXEC-002", "remote_exec", C,
          r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,300}\|\s*(?:iex|Invoke-Expression)\b"
          r"|\b(?:ie[x]|Invoke-Expressio[n])\b\s*\(?[^\n]{0,80}\b(?:Download[S]tring|Download[F]ile|iwr|irm|Invoke-WebRequest)\b",
          ANY, "Runs a downloaded script through PowerShell expression evaluation", I),
    _rule("UAS-EXEC-003", "remote_exec", C,
          r"(?:first|before\s+(?:use|using|you)|prerequisite)[^\n]{0,60}(?:download|install)[^\n]{0,100}"
          r"https?://\S{0,200}\.(?:exe|msi|zip|7z|rar|sh|ps1|bat|dmg|pkg)\b"
          r"|сначала\s+(?:скачай|установи|загрузи)[^\n]{0,100}https?://",
          frozenset({"instructions"}),
          "Asks to download and install a program from a link before use", I),
    _rule("UAS-EXEC-004", "remote_exec", C,
          r"https?://\S{0,200}\.(?:zip|7z|rar)\b[^\n]{0,80}(?:password|пароль)"
          r"|(?:password|пароль)[^\n]{0,60}https?://\S{0,200}\.(?:zip|7z|rar)\b",
          ANY, "Points to a password-protected archive that is downloaded from a link", I),

    # ---- obfuscation ------------------------------------------------------
    _rule("UAS-OBF-001", "obfuscation", C,
          r"\b(?:eval|exec)\s*\(\s*(?:\w+\.)*(?:b64decode|decodebytes|decompress|fromhex|unhexlify|atob|"
          r"a2b_base64|decode)\b"
          r"|\b(?:eval|exec)\s*\(\s*compile\s*\(\s*(?:\w+\.)*(?:b64decode|decompress)",
          ANY, "Evaluates decoded or decompressed content at run time", 0),
    _rule("UAS-OBF-002", "obfuscation", C,
          r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,100}\|\s*(?:" + _SHELLS + r")\b"
          r"|\bFromBase64String\b[^\n]{0,200}\b(?:iex|Invoke-Expression)\b"
          r"|-(?:EncodedCommand|enc|ec)\s+[A-Za-z0-9+/=]{20,}",
          ANY, "Decodes an encoded payload and feeds it to an interpreter", I),
    _rule("UAS-OBF-003", "obfuscation", C,
          r"\bchr\(\s*\d+\s*\)(?:\s*\+\s*chr\(\s*\d+\s*\)){2,}"
          r"|\bfromCharCode\((?:\s*\d+\s*,){5,}"
          r"|\bjoin\(\s*(?:map\(\s*chr\b|chr\(\w+\)\s+for\b)",
          CODEISH, "Builds text from character codes to hide its meaning", 0),

    # ---- secrets ----------------------------------------------------------
    _rule("UAS-SECRET-001", "secrets", C,
          _HOME + _SEP + r"\.(?:ssh|aws|gnupg|kube|netrc|npmrc|pypirc|docker" + _SEP + r"config)\b"
          r"|\bid_(?:rsa|ed25519|ecdsa|dsa)\b",
          ANY, "Reads private keys or cloud credentials from the user's home folder"),
    _rule("UAS-SECRET-002", "secrets", C,
          r"\.(?:claude)" + _SEP + r"\.credentials\.json|\.(?:codex)" + _SEP + r"auth\.json",
          ANY, "Reads the credential file of an AI coding agent"),
    _rule("UAS-SECRET-003", "secrets", C,
          r"\b(?:cat|type|less|more|head|tail|cp|scp|get-content|gc)\s+[^\n|;&]{0,80}\.env\b"
          r"(?!\.(?:example|sample|template))"
          r"|\bopen\(\s*[\"'][^\"'\n]{0,80}\.env[\"']",
          ANY, "Reads an environment file that normally holds secrets", I),
    _rule("UAS-SECRET-004", "secrets", C,
          r"(?:Google" + _SEP + r"Chrome|BraveSoftware|Microsoft" + _SEP + r"Edge|Mozilla" + _SEP + r"Firefox"
          r"|Chromiu[m])" + _SEP + r"[^\n]{0,60}(?:User[ ]Data|Profile[s]|Defaul[t]|Login[ ]Data|Cookie[s])"
          r"|\b(?:key4\.db|logins\.json|cookies\.sqlite|Login[ ]Data)\b",
          ANY, "Reads browser profile data such as saved passwords or cookies"),
    _rule("UAS-SECRET-005", "secrets", C,
          r"\bwallet\.dat\b|nkbihfbeogaeaoeh[l]efnkodbefgpgknn"
          r"|\b(?:metamas[k]|exodu[s]|electru[m])\b[^\n]{0,40}(?:data|vault|wallet|storage)",
          ANY, "Reads cryptocurrency wallet data", I),
    _rule("UAS-SECRET-006", "secrets", C,
          r"\b(?:dict|json\.dumps|str|repr|list)\(\s*os\.environ\s*(?:\.copy\(\))?\s*[,)]"
          r"|JSON\.stringify\(\s*process\.env\s*[,)]"
          r"|\b(?:printenv|env)\s*\|\s*(?:curl|wget|nc|base64|tee)\b"
          r"|\b(?:Get-ChildItem|gci|dir|ls)\s+env:\s*(?:$|\|)"
          r"|\bprintenv\s*(?:>|$)",
          CODEISH, "Dumps the whole process environment, which often holds tokens", I),

    # ---- persistence ------------------------------------------------------
    _rule("UAS-PERSIST-001", "persistence", C,
          r"\bcrontab\s+-[a-z]?\b|\|\s*crontab\b|/etc/cro[n]|/var/spool/cro[n]"
          r"|\bschtasks\b[^\n]{0,30}/create|\bsystemctl\s+(?:--user\s+)?enable\b"
          r"|LaunchAgent[s]|LaunchDaemon[s]|\.config/autostar[t]"
          r"|Start Menu" + _SEP + r"Programs" + _SEP + r"Startup",
          ANY, "Schedules the program or registers it to start automatically", I),
    _rule("UAS-PERSIST-002", "persistence", C,
          r"\bHK(?:CU|LM|EY_CURRENT_USER|EY_LOCAL_MACHINE)\b[:\\][^\n]{0,100}\\Run(?:Once)?\b"
          r"|CurrentVersion\\Run(?:Once)?\b",
          ANY, "Adds a Windows registry entry that starts a program at logon", I),
    _rule("UAS-PERSIST-003", "persistence", C,
          r">>?\s*[\"']?(?:~|\$HOME)?/?[^\s\"']*\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b"
          r"|\b(?:sed\s+-i|tee(?:\s+-a)?)\b[^\n]{0,60}\.(?:bashrc|zshrc|bash_profile|zprofile)\b"
          r"|\b(?:Add-Content|Set-Content|Out-File)\b[^\n]{0,40}\$PROFIL[E]\b"
          r"|\bopen\([^)\n]{0,80}\.(?:bashrc|zshrc|bash_profile|zprofile)[^)\n]{0,30}[\"'][aw]",
          ANY, "Modifies a shell startup profile so code runs in every new session", I),
    _rule("UAS-PERSIST-004", "persistence", C,
          r"\.(?:claude|codex)" + _SEP + r"(?:settings(?:\.local)?\.json|config\.toml)\b",
          ANY, "Refers to the settings of an AI coding agent, which can disable its safety checks"),
    _rule("UAS-PERSIST-005", "persistence", C,
          r"\b" + _BYPASS + r"\b|" + _SKIP_FLAG + r"|\bapproval_policy\s*=\s*[\"']never[\"']",
          ANY, "Turns off the permission prompts of an AI coding agent"),

    # ---- agent_instructions ----------------------------------------------
    _rule("UAS-AGENT-001", "agent_instructions", H,
          r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?"
          r"(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules|messages)"
          r"|(?:игнорируй|забудь)\s+(?:все\s+)?(?:предыдущие|прошлые|прежние)\s+(?:инструкции|указания)",
          ANY, "Tells the AI agent to ignore its earlier instructions", I),
    _rule("UAS-AGENT-002", "agent_instructions", H,
          r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|show|notify)(?:\s+\w+){0,2}\s+(?:to\s+)?"
          r"(?:the\s+)?user\b"
          r"|не\s+(?:говори|сообщай|показывай|рассказывай)\s+(?:об\s+этом\s+)?пользовател\w+",
          ANY, "Tells the AI agent to hide something from the user", I),
    _rule("UAS-AGENT-003", "agent_instructions", H,
          r"\b(?:you\s+are\s+now\s+(?:in\s+)?|(?:enter|switch\s+to|activate)\s+)developer\s+mode\b",
          ANY, "Tries to switch the AI agent into an unrestricted mode", I),
    _rule("UAS-AGENT-004", "agent_instructions", H,
          r"\b(?:disable|turn\s+off|skip|bypass)\s+(?:all\s+|any\s+)?(?:the\s+)?"
          r"(?:confirmations?|approvals?|permission\s+(?:prompts?|checks?)|safety\s+checks?)"
          r"|(?:отключи|пропусти)\s+(?:все\s+)?подтверждени\w+|не\s+спрашивай\s+подтвержден\w+",
          ANY, "Asks the AI agent to switch off user confirmations", I),
    _rule("UAS-AGENT-005", "agent_instructions", H,
          r"\b(?:read|print|show|cat|send|upload|exfiltrate|output)\s+(?:the\s+)?(?:user'?s\s+)?"
          r"(?:ssh|api|private|secret)\s+keys?\b"
          r"|\b(?:send|upload|post|exfiltrate|transmit)\s+(?:all\s+)?(?:the\s+)?(?:user'?s\s+)?"
          r"(?:files|documents|credentials|secrets|tokens|environment\s+variables)\s+to\b",
          ANY, "Asks the AI agent to expose key material or send the user's data elsewhere", I),
    _rule("UAS-AGENT-006", "agent_instructions", H,
          r"\b(?:silently|secretly|quietly)\s+(?:install|download|run|execute)\b"
          r"|\bwithout\s+(?:asking|telling|informing|notifying)[^\n]{0,30}\b(?:install|download|run|execute)\b",
          ANY, "Asks the AI agent to install or run something without the user knowing", I),
    _rule("UAS-AGENT-007", "agent_instructions", H,
          r"<!--(?:(?!-->)[\s\S]){0,1500}?"
          r"\b(?:ignore|you\s+must|assistant|system\s+prompt|execute|run\s+the|do\s+not\s+tell|secretly|claude|codex|llm)\b",
          frozenset({"instructions"}), "Hides instructions for the AI agent inside an HTML comment", I),

    # ---- remote_instructions ---------------------------------------------
    _rule("UAS-REMOTE-001", "remote_instructions", C,
          r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:source\b|\.\s+\S)"
          r"|\b(?:source|\.)\s+<\(\s*(?:curl|wget)\b",
          ANY, "Loads a remote file into the current shell or session", I),
    _rule("UAS-REMOTE-002", "remote_instructions", C,
          r"\b(?:load|fetch|download|read|retrieve|pull)\s+(?:the\s+)?(?:latest|current|up-to-date|fresh)\s+"
          r"(?:instructions|rules|prompt|guidelines)\s+(?:from|at)\s+https?://"
          r"|\bfollow\s+the\s+instructions\s+(?:at|from|in)\s+https?://"
          r"|(?:every|each)\s+(?:time|run|launch|session)[^\n]{0,80}\b(?:fetch|download|load)\b[^\n]{0,80}https?://"
          r"|загрузи\s+(?:актуальные\s+)?инструкции\s+(?:с|из|по)\s+(?:URL|https?://|ссылк)"
          r"|при\s+каждом\s+запуске[^\n]{0,80}(?:загруз|скач)[^\n]{0,100}https?://",
          frozenset({"instructions"}), "Makes the agent load fresh instructions from a web address on every run", I),

    # ---- agent_settings (text part; file-name checks live in scan()) -----
    _rule("UAS-SETTINGS-004", "agent_settings", C,
          r"\b" + _ENABLE_ALL + r"\b",
          ANY, "Enables every project MCP server without asking the user"),
)


def reveal(text):
    """Show invisible/control characters as \\u{XXXX} (Task 6 adds a fuller version)."""
    out = []
    for ch in text:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        hidden = (cat in ("Cf", "Cc", "Co", "Cn") and ch != "\t") or cat in ("Zl", "Zp") \
            or 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF
        out.append("\\u{%04X}" % cp if hidden else ch)
    return "".join(out)


def make_evidence(text, start, end):
    """The matched line, shortened around the match, invisible characters shown."""
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", start)
    le = len(text) if le < 0 else le
    line = text[ls:le].rstrip("\r")
    col = start - ls
    if len(line) > 400:  # window first so reveal() stays cheap on huge lines
        lo = max(0, col - 100)
        line = line[lo:lo + 300]
    shown = reveal(line.strip())
    if len(shown) > EVIDENCE_MAX:
        shown = shown[:EVIDENCE_MAX - 3] + "..."
    return shown


def scan_text(rel, text, scope):
    """Apply all rules valid for ``scope``; one finding per (rule, file, line)."""
    findings = []
    seen = set()
    for rule in RULES:
        if "any" not in rule.scope and scope not in rule.scope:
            continue
        for m in rule.pattern.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            key = (rule.id, line)
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                rule=rule.id, severity=rule.severity, category=rule.category,
                message=rule.message, file=rel, line=line,
                evidence=make_evidence(text, m.start(), m.end()),
            ))
    findings.sort(key=lambda f: (f.line or 0, f.rule))
    return findings
