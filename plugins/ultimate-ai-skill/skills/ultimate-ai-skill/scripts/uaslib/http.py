"""The single HTTP layer: User-Agent, disk cache, per-host throttling, scoped GitHub token."""
from __future__ import annotations

import email.utils
import hashlib
import http.client
import json
import math
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from typing import Any

from . import PROJECT_URL, __version__
from .paths import data_dir, uas_home
from .procrun import find_program, is_batch

GITHUB_API_HOST = "api.github.com"
BUILTIN_MIN_INTERVAL = {"habr.com": 10.0}
BACKOFF_SECONDS = 60  # after HTTP 403 or 429 without a Retry-After
GITHUB_RESERVE = 10  # requests that lists leave of the hour's limit: two full checks of what the user chooses
CACHE_META_MAX_BYTES = 64 * 1024  # a cache meta file: the address, a stamp, a size and a digest


RETRY_PAUSE = 2.0  # seconds before a dropped connection is asked again
# A host's pause is kept across processes too (agents run reviews of several candidates at once): the start of its
# last request is stamped in the cache folder under a lock file; a lock older than PACE_LOCK_STALE seconds was left
# by a stopped process. Waiting for the lock longer than PACE_LOCK_WAIT seconds, or a folder that cannot be
# written, keeps the pause in this process only.
PACE_LOCK_STALE = 30.0
PACE_LOCK_WAIT = 15.0
PACE_POLL = 0.05
PACE_QUEUE = 20  # a stamp more pauses ahead than this is from a clock set back, or planted: it is ignored
POST_HOSTS = frozenset(("api.osv.dev",))  # the only host that is asked with a body (Http.post_json)
# A connection the other side dropped (the 3-PC test: "Connection reset by peer" once, then fine). A
# certificate, name lookup, refusal or timeout is not asked again: a second try would end the same way.
_DROPPED = (ConnectionResetError, ConnectionAbortedError, http.client.RemoteDisconnected, http.client.IncompleteRead)


def _dropped(e: BaseException) -> bool:
    reason = e.reason if isinstance(e, urllib.error.URLError) else e
    return isinstance(reason, _DROPPED)


class HttpError(Exception):
    def __init__(self, message: str, status: int | None = None, url: str = ""):
        super().__init__(message)
        self.status = status
        self.url = url
        self.retry_after: float | None = None  # seconds of a Retry-After that came with a 403 or 429, at most a day


class TooLarge(HttpError):
    """The response is larger than the caller's ``max_bytes`` (a size limit, not a network failure)."""


class RateLimited(HttpError):
    def __init__(self, message: str, status: int | None = None, url: str = "",
                 reset_at: int | None = None):
        super().__init__(message, status, url)
        self.reset_at = reset_at


class LimitReserved(RateLimited):
    """Not asked: only the requests kept for the chosen skill are left (``Http.github_floor``)."""


class NotAsked(HttpError):
    """The answer is not kept, and no request was made for it (``KeptAnswers``)."""


class KeptAnswers:
    """The kept answers of an ``Http`` and never a request: for the candidates of a search that are past its share of
    questions to other services (1.4.1; full run of 1.4.0: a rating read a minute before was left out without a word)."""

    def __init__(self, http):
        self._http = http

    def cached_text(self, url: str) -> "str | None":
        read = getattr(self._http, "cached_text", None)
        return read(url) if read is not None else None

    def get_text(self, url: str, *, use_cache: bool = True, **_kw) -> str:
        text = self.cached_text(url) if use_cache else None
        if text is None:
            raise NotAsked("no kept answer, and nothing was asked", None, str(url)[:200])
        return text

    def get_bytes(self, url: str, **kw) -> bytes:
        return self.get_text(url, **kw).encode("utf-8")

    def get_json(self, url: str, **kw) -> Any:
        try:
            return json.loads(self.get_text(url, **kw))
        except (ValueError, RecursionError) as e:
            raise HttpError("invalid JSON: %s" % e, None, url) from None

    def post_json(self, url: str, _body: Any, **_kw) -> Any:
        raise NotAsked("nothing was asked", None, str(url)[:200])


def _retry_after_seconds(value, now: float, most: int = 3600) -> float:
    """Seconds to wait from a Retry-After header (a number or an HTTP date), clamped to 1..``most``;
    absent or unparseable gives ``BACKOFF_SECONDS``."""
    try:  # a hostile header never raises: whatever fails gives the default
        if not isinstance(value, str) or not value.strip() or len(value) > 200:
            return BACKOFF_SECONDS
        text = value.strip()
        if text.isascii() and text.isdigit():
            return most if len(text) > 10 else min(max(int(text), 1), most)
        when = email.utils.parsedate_to_datetime(text).timestamp()
        return min(max(when - now, 1), most)
    except (TypeError, ValueError, IndexError, OverflowError, OSError, AttributeError):
        return BACKOFF_SECONDS


def _write_replace(path: Path, data: bytes) -> None:
    """``path`` holds ``data`` in full or keeps what it had: a temporary file next to it, then a rename."""
    fd, tmp = tempfile.mkstemp(prefix=".uas-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _odd_netloc(netloc) -> bool:
    """True when the host part of an address carries a user name or password ("@") or an escape ("%", so
    "%40" is no way around it): no address we ask for, or follow a redirect to, has either."""
    return "@" in netloc or "%" in netloc


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _int_or_none(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _token_allowed(url: str, github_host: str) -> bool:
    """True only for https, exactly the GitHub API host, no userinfo, default port."""
    try:
        parts = urllib.parse.urlsplit(url)
        return (parts.scheme == "https" and (parts.hostname or "").lower() == github_host.lower()
                and "@" not in parts.netloc and parts.port in (None, 443))
    except ValueError:
        return False


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse https->http downgrades; never carry Authorization anywhere but the API host."""

    def __init__(self, github_host: str = GITHUB_API_HOST):
        self.github_host = github_host

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            odd = _odd_netloc(urllib.parse.urlsplit(newurl).netloc)
        except (ValueError, TypeError, AttributeError):
            odd = True
        if odd:  # issue #22: a redirect may not bring a name, a password or an escape into the host part
            if fp is not None:
                fp.close()
            raise HttpError("refusing a redirect to an address with a user name, password or escape before "
                            "its path", code, req.full_url)
        if urllib.parse.urlsplit(req.full_url).scheme == "https" \
                and urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            if fp is not None:
                fp.close()
            raise HttpError("refusing redirect from https to a non-https URL", code, req.full_url)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and not _token_allowed(newurl, self.github_host):
            for name in list(new.headers):
                if name.lower() == "authorization":
                    del new.headers[name]
            for name in list(new.unredirected_hdrs):
                if name.lower() == "authorization":
                    del new.unredirected_hdrs[name]
        return new


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """For callers that must not be sent elsewhere (skills.sh): any 30x is an ``HttpError`` with its status."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            fp.close()
        raise HttpError("redirect refused", code, req.full_url)


# The system's own certificate bundles: macOS (and BSD), Debian and Ubuntu, Fedora and RHEL.
_SYSTEM_CA_BUNDLES = ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt")


def system_ca_file(platform: str, paths, isfile=os.path.isfile, listdir=os.listdir) -> str | None:
    """The system's certificate bundle when this Python has no certificates of its own, else None.

    Python from python.org on macOS has none until "Install Certificates.command" runs, and then every
    https request fails with CERTIFICATE_VERIFY_FAILED (macOS test, 2026-12-08). ``paths`` is
    ``ssl.get_default_verify_paths()``: a certificate file that exists, or a folder with files in it, is kept
    as it is (``SSL_CERT_FILE`` included). Windows reads its own certificate store."""
    if platform.startswith("win"):
        return None
    if paths.cafile and isfile(paths.cafile):
        return None
    if paths.capath:
        try:
            if listdir(paths.capath):
                return None
        except OSError:
            pass
    for bundle in _SYSTEM_CA_BUNDLES:
        if isfile(bundle):
            return bundle
    return None


def ssl_context() -> ssl.SSLContext:
    """The default context (certificates and host names checked), plus the system's bundle when this Python
    has no certificates of its own (``system_ca_file``)."""
    ctx = ssl.create_default_context()
    bundle = system_ca_file(sys.platform, ssl.get_default_verify_paths())
    if bundle:
        try:
            ctx.load_verify_locations(cafile=bundle)
        except (OSError, ssl.SSLError):
            pass
    return ctx


class Http:
    def __init__(self, *, cache_dir: Path | None, user_agent: str, github_token: str | None,
                 min_interval: dict[str, float], timeout: float = 20.0, ttl: int = 86400,
                 monotonic=time.monotonic, sleep=time.sleep, now=time.time,
                 github_host: str = GITHUB_API_HOST, plain_http_hosts=()):
        # plain_http_hosts: hosts that may be asked over plain http. Empty outside the tests of this
        # class, which talk to a server on the loopback address.
        self.plain_http_hosts = frozenset(h.lower() for h in plain_http_hosts)
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.user_agent = user_agent
        self.github_token = github_token
        self.github_host = github_host
        self.min_interval = dict(min_interval)
        self.timeout = timeout
        self.ttl = ttl
        self.github_remaining: int | None = None  # of the hour's limit; the searches have their own
        self.github_floor = 0  # with a reserve (GITHUB_RESERVE): ask nothing more when only that many are left
        self._monotonic = monotonic
        self._sleep = sleep
        self._now = now
        self._last: dict[str, float] = {}  # host -> when its last request may start (taken under _pace)
        self._pace = threading.Lock()
        self._blocked: dict[str, tuple[float, int]] = {}  # host -> (until, status): back off after 403/429
        context = ssl_context()
        self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),
                                                   _SafeRedirect(github_host))
        self._opener_no_redirect = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),
                                                               _NoRedirect())

    def _headers_for(self, url: str, accept: str | None = None) -> dict[str, str]:
        headers = {"User-Agent": self.user_agent, "Accept": accept or "*/*"}
        if _token_allowed(url, self.github_host):
            headers["Accept"] = "application/vnd.github+json"
            if self.github_token:
                headers["Authorization"] = "Bearer " + self.github_token
        return headers

    def _cache_paths(self, url: str) -> tuple[Path, Path] | None:
        if self.cache_dir is None:
            return None
        key = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return self.cache_dir / (key + ".bin"), self.cache_dir / (key + ".json")

    def _cache_read(self, url: str, max_bytes: int) -> bytes | None:
        """A cached body still fresh, or None. The meta file is read with a cap; its stamp must be a finite
        number not in the future (a clock set back, or a planted file, never makes an entry fresh for
        longer); the body's size is checked before it is opened, and its length and digest must be the
        ones the meta recorded (so a torn body, or a body and a meta from two different writes, is
        never served)."""
        paths = self._cache_paths(url)
        if paths is None:
            return None
        body_path, meta_path = paths
        try:
            with open(meta_path, "rb") as fh:
                raw = fh.read(CACHE_META_MAX_BYTES + 1)
            if len(raw) > CACHE_META_MAX_BYTES:
                return None
            meta = json.loads(raw.decode("utf-8"))
            stamp, size, digest = meta["fetched_at"], meta["size"], meta["sha256"]
            if (isinstance(stamp, bool) or not isinstance(stamp, (int, float)) or not math.isfinite(stamp)
                    or type(size) is not int or not isinstance(digest, str) or meta.get("url") != url):
                return None
            if not 0 <= self._now() - stamp < self.ttl:
                return None
            if not 0 <= size <= max_bytes or os.stat(body_path).st_size != size:
                return None
            with open(body_path, "rb") as fh:
                data = fh.read(size + 1)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
            return None
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            return None
        return data

    def _cache_write(self, url: str, data: bytes) -> None:
        """Body first, then its meta (stamp, size, digest), each through a temporary file in the cache
        folder and ``os.replace``: a reader sees a whole old file or a whole new one. A failed write is
        ignored (it is only a cache) and leaves no temporary file."""
        paths = self._cache_paths(url)
        if paths is None:
            return
        body_path, meta_path = paths
        meta = json.dumps({"url": url, "fetched_at": self._now(), "size": len(data),
                           "sha256": hashlib.sha256(data).hexdigest()}).encode("utf-8")
        try:
            body_path.parent.mkdir(parents=True, exist_ok=True)
            _write_replace(body_path, data)
            _write_replace(meta_path, meta)
        except OSError:
            pass

    def _throttle(self, host: str) -> None:
        """Keep the host's pause between requests, also when quick checks ask it from several threads at once:
        each request takes its start time under a lock, then waits for it outside the lock. A host with a pause
        is paced across processes as well, through the cache folder (``_shared_wait``)."""
        interval = self.min_interval.get(host) or 0
        with self._pace:
            wait = self._shared_wait(host, interval) if interval else None
            now = self._monotonic()
            if wait is not None:
                start = now + wait
            else:
                last = self._last.get(host)
                start = now if last is None or not interval else max(now, last + interval)
            self._last[host] = start
        if start > now:
            self._sleep(start - now)

    def _shared_wait(self, host: str, interval: float) -> float | None:
        """Seconds to wait before a request to ``host`` so that requests from all processes keep its pause; the
        start is stamped at once (wall clock, which every process shares), so several waiting processes queue up;
        a stamp more than PACE_QUEUE pauses ahead is ignored. None when the cache folder is missing or cannot be written, or the lock stays taken."""
        if self.cache_dir is None:
            return None
        name = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in host.lower())
        folder = self.cache_dir / "pace"
        stamp_path, lock = folder / name, folder / (name + ".lock")
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError:
            return None
        denied = 0
        for _try in range(int(PACE_LOCK_WAIT / PACE_POLL) + 1):
            try:
                os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                break
            except FileExistsError:
                try:
                    if time.time() - os.stat(lock).st_mtime > PACE_LOCK_STALE:
                        os.unlink(lock)  # left by a stopped process
                        continue
                except OSError:
                    continue  # released meanwhile
            except PermissionError:  # a folder this process may not write, or (Windows) a lock being removed
                denied += 1
                if denied > 2:
                    return None
            except OSError:
                return None
            self._sleep(PACE_POLL)
        else:
            return None
        try:
            now = self._now()
            try:
                with open(stamp_path, "rb") as fh:
                    last = float(fh.read(64).decode("ascii"))
                if not math.isfinite(last):
                    raise ValueError
            except (OSError, ValueError, UnicodeDecodeError):
                last = None
            if last is None or last - now > interval * PACE_QUEUE:
                start = now
            else:
                start = max(now, last + interval)
            _write_replace(stamp_path, repr(start).encode("ascii"))
            return start - now
        except OSError:
            return None
        finally:
            try:
                os.unlink(lock)
            except OSError:
                pass

    def _counted(self, url: str, host: str) -> bool:
        """Whether GitHub takes this request from the hour's limit (a search has another one, 10 a minute)."""
        return host == self.github_host and not urllib.parse.urlsplit(url).path.startswith("/search/")

    def _note_headers(self, url: str, host: str, headers) -> None:
        if not self._counted(url, host):
            return
        remaining = _int_or_none(headers.get("X-RateLimit-Remaining"))
        if remaining is not None:
            self.github_remaining = remaining

    def get_bytes(self, url: str, *, use_cache: bool = True, max_bytes: int = 50_000_000,
                  follow_redirects: bool = True, accept: str | None = None) -> bytes:
        """The body of ``url`` (from the day cache when ``use_cache``). ``follow_redirects=False``: a 30x
        answer raises ``HttpError`` with its status instead of being followed. ``accept``: the form asked for, which may
        then come packed; only together with ``use_cache=False`` (the cache knows an address, not its forms).  Only https addresses are
        asked: any other scheme (http, file, ftp, ...), an address that is not text, and an address with a user
        name, a password or a "%" escape before its path, is refused before anything is read."""
        self._require_https(url)
        if use_cache:
            cached = self._cache_read(url, max_bytes)
            if cached is not None:
                return cached
        data = self._ask(url, max_bytes, follow_redirects, accept)
        if use_cache:
            self._cache_write(url, data)
        return data

    def post_json(self, url: str, body: Any, *, max_bytes: int = 5_000_000) -> Any:
        """The answer to the question ``body``: only for the hosts of ``POST_HOSTS`` (names and versions of packages go
        there), never kept, no redirect followed."""
        self._require_https(url)
        if urllib.parse.urlsplit(url).netloc.lower() not in POST_HOSTS:
            raise HttpError("no question with a body goes to this host", None, url)
        data = self._ask(url, max_bytes, False, "application/json", json.dumps(body).encode("utf-8"))
        try:
            return json.loads(data.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError) as e:
            raise HttpError("invalid JSON: %s" % e, None, url) from None

    def _ask(self, url: str, max_bytes: int, follow_redirects: bool, accept: str | None, body: bytes | None = None) -> bytes:
        """One request, with the pauses and the limits of its host."""
        host = _host(url)
        if (self.github_floor and self.github_remaining is not None
                and self.github_remaining <= self.github_floor and self._counted(url, host)):
            raise LimitReserved("the last requests of the limit are kept", None, url)
        blocked = self._blocked.get(host)
        if blocked is not None:
            if self._monotonic() < blocked[0]:
                raise HttpError("backing off after HTTP %d" % blocked[1], blocked[1], url)
            del self._blocked[host]
        self._throttle(host)
        for attempt in (1, 2):
            try:
                data = self._open(url, host, max_bytes, follow_redirects, accept, body)
                break
            except (urllib.error.HTTPError, HttpError):
                raise
            except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
                if attempt == 1 and _dropped(e):  # a dropped connection, once: asked again after a pause
                    self._sleep(RETRY_PAUSE)
                    continue
                raise HttpError("request failed: %s" % e, None, url) from None
        if len(data) > max_bytes:
            raise TooLarge("response too large", None, url)
        return data

    def _open(self, url: str, host: str, max_bytes: int, follow_redirects: bool, accept: str | None = None,
              body: bytes | None = None) -> bytes:
        headers = self._headers_for(url, accept)
        if body is not None:
            headers["Content-Type"] = "application/json"
        elif accept is not None:
            headers["Accept-Encoding"] = "gzip"  # a list of versions is ten times smaller so
        request = urllib.request.Request(url, data=body, headers=headers)
        try:
            opener = self._opener if follow_redirects else self._opener_no_redirect
            with opener.open(request, timeout=self.timeout) as resp:
                self._note_headers(url, host, resp.headers)
                length = _int_or_none(resp.headers.get("Content-Length"))
                if length is not None and length > max_bytes:
                    raise TooLarge("response too large", resp.status, url)
                data = resp.read(max_bytes + 1)
                if length is not None and len(data) < length:  # 1.3.0: read() with a limit does not say that it broke off
                    raise http.client.IncompleteRead(b"", length - len(data))
                if accept is not None and (resp.headers.get("Content-Encoding") or "").lower() == "gzip":
                    packed = zlib.decompressobj(31)
                    try:  # never more than the limit, however far it swells
                        data = packed.decompress(data, max_bytes + 1)
                    except zlib.error as e:
                        raise HttpError("a broken answer: %s" % e, None, url) from None
                    if not packed.eof and len(data) <= max_bytes:
                        raise http.client.IncompleteRead(b"")
                return data
        except urllib.error.HTTPError as e:
            e.close()
            self._note_headers(url, host, e.headers)
            remaining = _int_or_none(e.headers.get("X-RateLimit-Remaining"))
            if host == self.github_host and e.code in (403, 429) and remaining == 0:
                raise RateLimited("rate limit exceeded", e.code, url,
                                  _int_or_none(e.headers.get("X-RateLimit-Reset"))) from None
            retry_after = e.headers.get("Retry-After")
            # The host said stop: no more requests to it for a while. A plain 403 is a refusal of
            # one request (too large, blocked repository, forbidden path), never a reason to block the
            # host; on the GitHub API host only Retry-After (the secondary limit) counts, remaining == 0
            # was handled above.
            if e.code == 429 and host != self.github_host or e.code in (403, 429) and retry_after is not None:
                wait = _retry_after_seconds(retry_after, self._now())
                self._blocked[host] = (self._monotonic() + wait, e.code)
            error = HttpError("HTTP %d" % e.code, e.code, url)
            if e.code in (403, 429) and retry_after is not None:  # a source keeps it for its later runs
                error.retry_after = _retry_after_seconds(retry_after, self._now(), 86400)
            raise error from None

    def _require_https(self, url: str) -> None:
        if not isinstance(url, str):  # bytes, None, ...: never parsed as an address
            raise HttpError("not a web address", None, repr(url)[:200])
        try:
            parts = urllib.parse.urlsplit(url)
            scheme, host = parts.scheme.lower(), (parts.hostname or "").lower()
            odd = _odd_netloc(parts.netloc)
        except (ValueError, AttributeError, TypeError):
            raise HttpError("not a web address", None, url[:200]) from None
        if odd:  # a name or password before the host, or an escape ("%40"): never sent, whatever the scheme
            raise HttpError("refusing an address with a user name, password or escape before its path", None,
                            url[:200])
        if scheme == "https" and host:
            return
        if scheme == "http" and host in self.plain_http_hosts:
            return
        raise HttpError("refusing an address that is not https", None, url[:200])

    def cached_text(self, url: str) -> "str | None":
        """The kept answer of the day for ``url``, None when there is none: never a request."""
        self._require_https(url)
        data = self._cache_read(url, 50_000_000)
        return None if data is None else data.decode("utf-8", errors="replace")

    def get_text(self, url: str, **kw) -> str:
        return self.get_bytes(url, **kw).decode("utf-8", errors="replace")

    def get_json(self, url: str, **kw) -> Any:
        try:
            return json.loads(self.get_text(url, **kw))
        except (ValueError, RecursionError) as e:  # deeply nested untrusted JSON overflows the parser
            raise HttpError("invalid JSON: %s" % e, None, url) from None


def _source_intervals() -> dict[str, float]:
    result: dict[str, float] = {}
    try:
        doc = json.loads((data_dir() / "sources.json").read_text(encoding="utf-8"))
        for item in doc.get("sources", []):
            host = _host(item.get("url", ""))
            interval = item.get("min_interval")
            if host and isinstance(interval, (int, float)) and not isinstance(interval, bool):
                result[host] = float(interval)
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    return result


def _github_token() -> str | None:
    for var in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(var, "").strip()
        if value:
            return value
    return ask_gh()[1]


def ask_gh() -> "tuple[str, str | None]":
    """What the GitHub CLI says of its own sign-in: ("gh", the token), ("none", None) when it is not here or has no
    sign-in, ("unknown", None) when it cannot be asked: the sandbox of Codex does not let it start."""
    gh = _gh_program()
    if gh is None:
        return "none", None
    try:
        # pipes, not procrun's temporary files: the token must never be written to disk
        proc = subprocess.run([gh, "auth", "token"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=gh_environment(), timeout=5, shell=False, check=False)
    except (OSError, subprocess.SubprocessError):
        return "unknown", None
    value = proc.stdout.decode("utf-8", errors="replace").strip()
    return ("gh", value) if proc.returncode == 0 and value else ("none", None)


def gh_environment() -> dict:
    """For the GitHub CLI: without the token variables. With one set it repeats it instead of its own sign-in, and
    refuses to sign in or out."""
    env = {k: v for k, v in os.environ.items() if k.upper() not in ("GITHUB_TOKEN", "GH_TOKEN")}
    env.update(GH_TELEMETRY="false", GH_NO_UPDATE_NOTIFIER="1")
    return env


def github_token_source() -> str:
    """Where a GitHub token would come from, never the token: "env" (GITHUB_TOKEN or GH_TOKEN), "gh" (the GitHub CLI
    is here and signed in), "none", or "unknown" (the GitHub CLI is here and cannot be asked)."""
    if any(os.environ.get(var, "").strip() for var in ("GITHUB_TOKEN", "GH_TOKEN")):
        return "env"
    return ask_gh()[0]


def _gh_program() -> str | None:
    """The GitHub CLI by its absolute path, from the absolute folders of PATH only: never the current
    folder (the commands run in the user's project, where a planted ``gh.bat`` would otherwise run),
    and never a batch launcher (the real program is gh.exe; cmd.exe is not started for it): a launcher found first
    does not hide the program in a later folder (DeepSeek Harness test: an agent had put a gh.cmd on PATH)."""
    gh = find_program("gh", batch=False)
    if gh is None or is_batch(gh) or not os.path.isabs(gh):
        return None
    return gh


# Whether default_http found a GitHub token in this process (None: it was not asked). A limit reached with one is
# not cured by signing in, and the answer must not offer the sign-in (DeepSeek Harness test of 0.3.4).
_TOKEN_SEEN: "bool | None" = None

SIGNED_IN_HINTS = {
    "github_rate_limited": (
        "GitHub's hourly request limit is used up, although the user is already signed in to GitHub (or a token is "
        "set): signing in again does not help, so do not offer it. Say that GitHub's limit is used up for now; wait "
        "until it renews (within the hour) and try again"),
    "github_limit_reserved": (
        "Only the last requests of GitHub's hourly limit are left, although the user is already signed in to GitHub "
        "(or a token is set); they are kept for checking the one the user chooses. Signing in again does not help, "
        "so do not offer it: wait until the limit renews (within the hour) to check more"),
    "github_queries_capped": (
        "GitHub was searched for the first phrases only, to stay within its search limit; the user is already "
        "signed in, so do not offer the sign-in"),
    "quick_check_capped": (
        "The quick check was limited to the first candidates to stay within GitHub's request limit; the others are "
        "checked when the user chooses one. The user is already signed in, so do not offer the sign-in"),
}


def signed_in_hints(value):
    """``value`` (JSON data) with the message of every GitHub-limit warning or error replaced by the one for a user
    who is already signed in, when this process found a token; otherwise ``value`` as it is."""
    if _TOKEN_SEEN is not True:
        return value
    if isinstance(value, list):
        return [signed_in_hints(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {k: signed_in_hints(v) for k, v in value.items()}
    hint = SIGNED_IN_HINTS.get(out.get("code")) if isinstance(out.get("code"), str) else None
    if hint and isinstance(out.get("message"), str):
        out["message"] = hint
    return out


def forget_token_seen() -> None:
    """A command starts not knowing whether a token was found: the tests run many commands in one process."""
    global _TOKEN_SEEN
    _TOKEN_SEEN = None


def default_http() -> Http:
    global _TOKEN_SEEN
    intervals = dict(BUILTIN_MIN_INTERVAL)
    intervals.update(_source_intervals())
    token = _github_token()
    _TOKEN_SEEN = bool(token)
    return Http(cache_dir=uas_home() / "cache",
                user_agent="UltimateAISkill/%s (+%s)" % (__version__, PROJECT_URL),
                github_token=token, min_interval=intervals)
