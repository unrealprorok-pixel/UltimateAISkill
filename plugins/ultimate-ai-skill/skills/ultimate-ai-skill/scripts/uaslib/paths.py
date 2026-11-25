"""Locations: UltimateAISkill home, user home, skill data folder."""
import os
from pathlib import Path


def uas_home() -> Path:
    override = os.environ.get("UAS_HOME")
    if override:
        return Path(override)
    return Path.home() / ".ultimateaiskill"


def user_home() -> Path:
    override = os.environ.get("UAS_USER_HOME")
    if override:
        return Path(override)
    return Path.home()


def data_dir() -> Path:
    # <skill>/scripts/uaslib/paths.py -> <skill>/data
    return Path(__file__).resolve().parent.parent.parent / "data"
