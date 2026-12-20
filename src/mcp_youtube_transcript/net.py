#  net.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Hardened networking primitives: timeouts, size cap, rate limit, secret redaction (spec: tasks/todo.md P2)."""

from __future__ import annotations

import logging
import math
import re
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any, Final
from urllib.parse import quote, unquote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from youtube_transcript_api.proxies import WebshareProxyConfig

DEFAULT_TIMEOUT: Final = (5, 20)  # (connect, read) seconds
YTDLP_SOCKET_TIMEOUT: Final = 20
MAX_RESPONSE_BYTES: Final = 10 * 1024 * 1024
MAX_ERROR_CHARS: Final = 300
MIN_SECRET_LENGTH: Final = 6


class ResponseTooLargeError(requests.RequestException):
    """The upstream response exceeded MAX_RESPONSE_BYTES."""


class RateLimitedError(Exception):
    """No upstream capacity right now; retry after `retry_after` seconds."""

    def __init__(self, retry_after: float) -> None:
        self.retry_after = retry_after
        super().__init__(f"rate limited, retry in {max(1, math.ceil(retry_after))}s")


# --- size-capped, timeout-injecting transport -----------------------------------------------------


class _CappedRaw:
    """Wraps a urllib3 response and aborts once more than `limit` (decoded) bytes were read."""

    def __init__(self, raw: Any, limit: int) -> None:
        self._raw = raw
        self._limit = limit
        self._seen = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)

    def _count(self, chunk: bytes) -> bytes:
        self._seen += len(chunk)
        if self._seen > self._limit:
            self._raw.close()
            raise ResponseTooLargeError(f"response exceeded {self._limit} bytes")
        return chunk

    def stream(self, amt: int | None = 2**16, decode_content: bool | None = None) -> Iterator[bytes]:
        for chunk in self._raw.stream(amt, decode_content=decode_content):
            yield self._count(chunk)

    def read(self, *args: Any, **kwargs: Any) -> bytes:
        return self._count(self._raw.read(*args, **kwargs))


class TimeoutSizeAdapter(HTTPAdapter):
    """HTTPAdapter that injects a default timeout and enforces a response-size cap."""

    def __init__(self, *args: Any, max_bytes: int = MAX_RESPONSE_BYTES, **kwargs: Any) -> None:
        self._max_bytes = max_bytes
        super().__init__(*args, **kwargs)

    def send(  # type: ignore[no-untyped-def,override]
        self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None
    ) -> requests.Response:
        if timeout is None:
            timeout = DEFAULT_TIMEOUT
        resp = super().send(request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies)
        declared = resp.headers.get("Content-Length", "")
        if declared.isdigit() and int(declared) > self._max_bytes:
            resp.close()
            raise ResponseTooLargeError(f"declared response size {declared} exceeds {self._max_bytes} bytes")
        resp.raw = _CappedRaw(resp.raw, self._max_bytes)
        return resp


def harden_session(session: requests.Session) -> requests.Session:
    """Mount TimeoutSizeAdapter on http/https, preserving any retry policy already mounted."""
    for prefix in ("https://", "http://"):
        old = session.adapters.get(prefix)
        if isinstance(old, TimeoutSizeAdapter):
            continue
        retries = old.max_retries if isinstance(old, HTTPAdapter) else None
        session.mount(prefix, TimeoutSizeAdapter(max_retries=retries) if retries is not None else TimeoutSizeAdapter())
    return session


def build_session(ca_bundle: str | None) -> requests.Session:
    """Session that always verifies TLS (against `ca_bundle` when given)."""
    session = requests.Session()
    session.verify = ca_bundle or True
    return harden_session(session)


# --- rate limiting ------------------------------------------------------------------------------------


class RateLimiter:
    """Token bucket (default 30/min, burst 5) with exponential backoff after upstream 429s."""

    BACKOFF_BASE: Final = 2.0
    BACKOFF_MAX: Final = 300.0

    def __init__(self, per_minute: float = 30.0, burst: int = 5, clock: Callable[[], float] = time.monotonic) -> None:
        self._rate = per_minute / 60.0
        self._burst = float(burst)
        self._clock = clock
        self._tokens = float(burst)
        self._updated = clock()
        self._blocked_until = 0.0
        self._strikes = 0
        self._lock = threading.Lock()

    def acquire(self) -> None:
        with self._lock:
            now = self._clock()
            if now < self._blocked_until:
                raise RateLimitedError(self._blocked_until - now)
            self._tokens = min(self._burst, self._tokens + (now - self._updated) * self._rate)
            self._updated = now
            if self._tokens < 1.0:
                raise RateLimitedError((1.0 - self._tokens) / self._rate)
            self._tokens -= 1.0

    def penalize(self) -> None:
        """Record an upstream 429: block all fetches for BACKOFF_BASE * 2**(strikes-1) seconds."""
        with self._lock:
            self._strikes += 1
            delay = min(self.BACKOFF_MAX, self.BACKOFF_BASE * 2 ** min(self._strikes - 1, 30))
            self._blocked_until = self._clock() + delay

    def succeeded(self) -> None:
        with self._lock:
            self._strikes = 0


# --- secrets ----------------------------------------------------------------------------------------------

_USERINFO_RE: Final = re.compile(r"(\b[A-Za-z][A-Za-z0-9+.\-]*://)[^/\s]*@")
_secrets: set[str] = set()


def register_secret(value: str | None) -> None:
    """Remember a secret (raw and URL-encoded forms) so redact() masks it everywhere.

    Values shorter than MIN_SECRET_LENGTH are ignored: they would shred ordinary text. Usernames are covered
    by the URL-userinfo rule instead.
    """
    if value and len(value) >= MIN_SECRET_LENGTH:
        _secrets.add(value)
        _secrets.add(quote(value, safe=""))


def register_url_secrets(url: str | None) -> None:
    """Register the userinfo of a proxy URL, if any."""
    if not url:
        return
    parts = urlsplit(url)
    for part in (parts.username, parts.password):
        if part:
            register_secret(part)
            register_secret(unquote(part))


def clear_secrets() -> None:
    _secrets.clear()


def redact(text: str) -> str:
    """Mask URL userinfo (`scheme://user:pw@` -> `scheme://***@`) and every registered secret."""
    out = _USERINFO_RE.sub(r"\1***@", text)
    for secret in sorted(_secrets, key=len, reverse=True):
        out = out.replace(secret, "***")
    return out


class RedactingFormatter(logging.Formatter):
    """Formatter that redacts the fully rendered record, including tracebacks."""

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def proxy_url(scheme_host: str, user: str, password: str) -> str:
    """Build `scheme://user:password@host[:port]` with the userinfo percent-encoded."""
    scheme, sep, rest = scheme_host.partition("://")
    if not sep:
        raise ValueError("scheme_host must look like 'http://host:port'")
    return f"{scheme}://{quote(user, safe='')}:{quote(password, safe='')}@{rest}"


class SafeWebshareProxyConfig(WebshareProxyConfig):
    """WebshareProxyConfig whose URL percent-encodes the credentials (the stock one does not)."""

    @property
    def url(self) -> str:
        locations = "".join(f"-{code.upper()}" for code in self._filter_ip_locations)
        username = self.proxy_username.removesuffix("-rotate")
        return (
            proxy_url(
                f"http://{self.domain_name}:{self.proxy_port}", f"{username}{locations}-rotate", self.proxy_password
            )
            + "/"
        )
