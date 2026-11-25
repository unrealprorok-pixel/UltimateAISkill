import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "ultimate-ai-skill"
SKILL_DIR = PLUGIN / "skills" / "ultimate-ai-skill"
SKILL_MD = SKILL_DIR / "SKILL.md"
SCRIPTS = SKILL_DIR / "scripts"
UAS = SCRIPTS / "uas.py"


def run_cli_raw(*args, env=None):
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    proc = subprocess.run(
        [sys.executable, str(UAS), *args],
        capture_output=True,
        env=full_env,
        shell=False,
    )
    return proc.returncode, proc.stdout


def run_cli(*args, env=None):
    code, raw = run_cli_raw(*args, env=env)
    return code, json.loads(raw.decode("utf-8"))


def make_tree(root, files):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
    return root
