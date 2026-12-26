"""Shared data types used across UltimateAISkill modules."""
from dataclasses import dataclass, field, fields, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, Enum):
    OFFICIAL = "official"
    GREEN = "green"
    YELLOW = "yellow"
    ORANGE = "orange"  # 0.4.0: risky powers; 1.1.3: every serious finding that is no clear harm (verdict.HARM_RULES)
    RED = "red"


@dataclass
class Finding:
    rule: str  # "UAS-EXEC-001"
    severity: Severity
    category: str
    message: str  # English, one line
    file: str | None = None  # relative path, "/" separator
    line: int | None = None
    evidence: str = ""  # <= 160 chars, invisible characters shown as \u{XXXX}
    # Only for a third-party security rating (UAS-EXT-001/002), set by our code and never read back from the
    # message: {"service": "skills_sh_audit/snyk", "level": "critical", "malicious": False} (R34)
    rating: dict | None = None
    # 1.1.3: the words of a rule of clear harm that order and run nothing here (a quotation, an example, a warning, a
    # description; scanner/order.py): never red by itself
    mention: bool = False
    # 1.2.0: names a key file in a part of a bundled program that holds no outside address (scanner/bundle.py)
    apart: bool = False


@dataclass
class Capabilities:
    network: list[str] = field(default_factory=list)  # hosts
    runs_programs: list[str] = field(default_factory=list)
    reads_outside_project: list[str] = field(default_factory=list)
    autorun: list[dict] = field(default_factory=list)  # {"type","name","command"}
    # tools a SKILL.md or command pre-approves in allowed-tools (the user is not asked; R35); not Read/Grep/Glob
    pre_approved_tools: list[str] = field(default_factory=list)


@dataclass
class RepoRef:
    owner: str
    repo: str
    ref: str | None = None  # branch/tag/sha from the link
    subpath: str = ""  # "skills/xlsx"

    @property
    def full(self) -> str:
        return f"{self.owner}/{self.repo}"


@dataclass
class PackageRef:
    """1.4.0: a package named by itself ("npm:<name>@<version>"), with no repository."""
    ecosystem: str | None  # "npm" | "pypi"; None: the user did not say which
    name: str
    version: str | None = None  # a version or a tag
    extras: str = ""  # "[cli]" of a Python package

    @property
    def full(self) -> str:
        return "%s:%s%s%s" % (self.ecosystem or "package", self.name, self.extras, "@" + self.version if self.version else "")


@dataclass
class Target:
    kind: str  # "repo" | "plugin_ref" | "package" | "local" | "unknown"
    repo: RepoRef | None = None
    plugin: str | None = None  # for "name@marketplace"
    marketplace: str | None = None
    path: str | None = None  # for "local"
    raw: str = ""
    package: PackageRef | None = None


@dataclass
class ScanReport:
    verdict: Verdict
    findings: list[Finding]
    capabilities: Capabilities
    text_only: bool
    stats: dict  # {"files": int, "bytes": int}
    # The copy holds code (or binaries, archives, files of unknown type) or something starts by itself; None when
    # the scan could not tell.  Not the same as ``not text_only``: a shell grant alone is no code (fix round F4).
    has_code: bool | None = None


@dataclass
class Candidate:
    name: str
    kind: str  # "skill" | "plugin"
    repo: str  # "owner/repo"
    subpath: str = ""
    url: str = ""
    description: str = ""
    sources: list[str] = field(default_factory=list)
    installs: int | None = None
    stars: int | None = None
    updated_at: str | None = None  # ISO 8601
    official: bool = False
    categories: list[str] = field(default_factory=list)
    # "curated": [...], "community_marketplace": "...", "third_party_risk": [...], "archived": bool
    flags: dict = field(default_factory=dict)
    quick_check: dict | None = None  # result of meta: {"mark","reason"}
    # which search phrase matched which field: [{"query", "field"}] (search.matching.FIELDS), capped
    matched: list = field(default_factory=list)
    # R48: what the candidate says about itself, from its quick check ({"description", "readme"}); None when it
    # was not quick-checked. Never taken from a provider.
    about: dict | None = None
    # what it holds by the sources, then by its files once quick-checked: "skill" or plugin formats (apps.FORMATS),
    # and the apps that take it (worked out by the search, never taken from a provider)
    formats: list[str] = field(default_factory=list)
    fits: list[str] = field(default_factory=list)


def to_jsonable(obj: Any) -> Any:
    """Convert dataclasses / Enums / Paths (recursively) into JSON-compatible values."""
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        # a Finding shows ``rating`` only when it is a third-party rating, ``mention`` and ``apart`` only when true
        return {f.name: to_jsonable(getattr(obj, f.name)) for f in fields(obj)
                if not (isinstance(obj, Finding) and (f.name == "rating" and obj.rating is None
                                                      or f.name in ("mention", "apart") and not getattr(obj, f.name)))}
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [to_jsonable(v) for v in obj]
    return obj
