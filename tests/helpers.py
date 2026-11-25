import io
import json
import os
import subprocess
import sys
import tarfile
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


def make_tar(files, *, symlinks=None, hardlinks=None, fifo=None):
    """Build an in-memory .tar.gz; entry names are written exactly as given."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)
        for name, target in (hardlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.LNKTYPE
            info.linkname = target
            tf.addfile(info)
        for name in fifo or []:
            info = tarfile.TarInfo(name)
            info.type = tarfile.FIFOTYPE
            tf.addfile(info)
    return buf.getvalue()


class FakeHttp:
    """In-memory stand-in for uaslib.http.Http (same read interface)."""

    github_remaining = None

    def __init__(self, routes):
        self.routes = dict(routes)
        self.requests = []

    def get_bytes(self, url, *, use_cache=True, max_bytes=50_000_000):
        self.requests.append(url)
        if url not in self.routes:
            raise KeyError("FakeHttp: no route for " + url)
        value = self.routes[url]
        if isinstance(value, Exception):
            raise value
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            return value.encode("utf-8")
        return json.dumps(value).encode("utf-8")

    def get_text(self, url, **kw):
        return self.get_bytes(url, **kw).decode("utf-8")

    def get_json(self, url, **kw):
        return json.loads(self.get_text(url, **kw))
