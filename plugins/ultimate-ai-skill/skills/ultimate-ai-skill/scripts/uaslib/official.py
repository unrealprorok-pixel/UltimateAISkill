"""Official-source detection. Matching is exact (case-insensitive), never fuzzy."""
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .models import RepoRef
from .paths import data_dir


@dataclass
class OfficialList:
    repos: set = field(default_factory=set)  # lowercase "owner/repo"
    marketplaces: dict = field(default_factory=dict)  # {"claude": set, "codex": set}


def load_official(path: Optional[Path] = None) -> OfficialList:
    p = Path(path) if path is not None else data_dir() / "official.json"
    raw = json.loads(p.read_text("utf-8"))
    repos = {str(r).strip().lower() for r in raw.get("repos", [])}
    mk = {"claude": set(), "codex": set()}
    for app, names in (raw.get("marketplaces") or {}).items():
        mk[str(app)] = {str(n) for n in names}
    return OfficialList(repos=repos, marketplaces=mk)


def is_official_repo(ref: RepoRef, lst: OfficialList) -> bool:
    full = f"{ref.owner}/{ref.repo}"
    if not full.isascii():  # Unicode case-folding must never create a look-alike match
        return False
    return full.lower() in lst.repos


def is_official_marketplace(app: str, name: str, lst: OfficialList) -> bool:
    return name in lst.marketplaces.get(app, set())
