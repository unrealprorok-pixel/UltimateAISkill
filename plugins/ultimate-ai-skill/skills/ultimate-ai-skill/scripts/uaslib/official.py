"""Official-source detection. Matching is exact (case-insensitive), never fuzzy."""
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .models import RepoRef
from .paths import data_dir

OFFICIAL_REASON = "Official source %s: not checked by design"  # why an official one has no other mark


@dataclass
class OfficialList:
    repos: set = field(default_factory=set)  # lowercase "owner/repo"
    marketplaces: dict = field(default_factory=dict)  # {"claude": set, "codex": set}
    marketplace_repos: dict = field(default_factory=dict)  # marketplace name -> lowercase "owner/repo"


def load_official(path: Optional[Path] = None) -> OfficialList:
    p = Path(path) if path is not None else data_dir() / "official.json"
    raw = json.loads(p.read_text("utf-8"))
    repos = {str(r).strip().lower() for r in raw.get("repos", [])}
    mk = {"claude": set(), "codex": set()}
    for app, names in (raw.get("marketplaces") or {}).items():
        mk[str(app)] = {str(n) for n in names}
    homes = {str(k): str(v).strip().lower() for k, v in (raw.get("marketplace_repos") or {}).items()}
    return OfficialList(repos=repos, marketplaces=mk, marketplace_repos=homes)


def is_official_repo(ref: RepoRef, lst: OfficialList) -> bool:
    full = f"{ref.owner}/{ref.repo}"
    if not full.isascii():  # Unicode case-folding must never create a look-alike match
        return False
    return full.lower() in lst.repos


def is_official_marketplace(app: str, name: str, lst: OfficialList) -> bool:
    return name in lst.marketplaces.get(app, set())


def official_marketplace_repo(name: str, lst: OfficialList) -> Optional[str]:
    """The official repository of an official marketplace, or None.

    Spec 6.1: the marketplace name alone proves nothing (anyone can call a marketplace
    "claude-plugins-official"); it is official only when the name is listed AND its home
    repository is one of the official repositories."""
    if not any(is_official_marketplace(app, name, lst) for app in lst.marketplaces):
        return None
    home = lst.marketplace_repos.get(name)
    return home if home and home in lst.repos else None
