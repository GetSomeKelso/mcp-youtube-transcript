#  audit.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Opt-in audit log (spec: tasks/todo.md P6).

This module is the ONLY place in the package that writes a file (an invariant exception: opt-in, the path is set by
the operator through `YTT_AUDIT_LOG` / `--audit-log`, never by a tool argument). `tests/test_audit.py` enforces that
with an AST scan.

One JSON object per line, ASCII only. A record carries metadata only: timestamp, tool, validated video id and
language, outcome, an exception *class name* (never its message), the integrity hash, warning counts per category,
truncation, duration, the next-page cursor and, for searches, `{"regex": bool, "query_len": int}`. It never carries
transcript/description/title text, error messages, raw arguments or URLs, proxy URLs, credentials, CA paths or the
search query.

File handling: opened once at startup with `O_WRONLY|O_APPEND|O_CREAT` (+ `O_NOFOLLOW` where the platform has it),
mode 0o600 on POSIX. On Windows the mode argument is ignored and the file inherits the default ACLs of its
directory, so put it in a directory only the operator can read. A directory or symlink path is rejected at startup.

Failure policy: a failing write (e.g. disk full) never breaks the tool response; one redacted warning is logged
(once per process) and serving continues. The file is bounded by `YTT_AUDIT_LOG_MAX_BYTES`: at the cap writing stops,
one warning is logged, and the file is NOT rotated.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import re
import stat
import threading
import weakref
from collections.abc import Callable
from datetime import UTC, datetime
from time import monotonic
from typing import Any, Final, TypeVar, cast

from .validate import InvalidInputError, parse_video_id, validate_lang

DEFAULT_MAX_BYTES: Final = 50 * 1024 * 1024
MIN_MAX_BYTES: Final = 1024 * 1024
MAX_MAX_BYTES: Final = 10 * 1024 * 1024 * 1024

_SHA256_RE: Final = re.compile(r"[0-9a-f]{64}")
_CATEGORY_RE: Final = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_F = TypeVar("_F", bound=Callable[..., Any])

logger = logging.getLogger(__name__)


class AuditLogError(ValueError):
    """The audit log could not be configured or opened; raised at startup, never swallowed."""


def check_max_bytes(max_bytes: int) -> int:
    if not MIN_MAX_BYTES <= max_bytes <= MAX_MAX_BYTES:
        raise AuditLogError(f"audit log max bytes must be between {MIN_MAX_BYTES} and {MAX_MAX_BYTES}")
    return max_bytes


def _open_append(path: str) -> int:
    if os.path.islink(path):
        raise AuditLogError("audit log path must not be a symlink")
    if os.path.isdir(path):
        raise AuditLogError("audit log path must not be a directory")
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except (OSError, ValueError) as exc:
        raise AuditLogError(f"cannot open audit log {path!r}: {type(exc).__name__}") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise AuditLogError("audit log path must be a regular file")
    return fd


class AuditLogger:
    """Thread-safe, size-bounded, append-only JSONL writer."""

    def __init__(self, path: str, max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self._max_bytes = check_max_bytes(max_bytes)
        self.path = os.path.abspath(path)  # resolved once, at startup
        self._fd: int | None = _open_append(self.path)
        self._finalizer = weakref.finalize(self, os.close, self._fd)
        self._size = os.fstat(self._fd).st_size
        self._lock = threading.Lock()
        self._capped = False
        self._write_warned = False

    def close(self) -> None:
        with self._lock:
            self._fd = None
            self._finalizer()

    def warn_once(self, why: str) -> None:
        if not self._write_warned:
            self._write_warned = True
            logger.warning("audit log disabled for this process: %s", why)

    def record(self, rec: dict[str, Any]) -> None:
        """Append one record. Never raises: a failure is reported once and serving continues."""
        try:
            line = (json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
        except (TypeError, ValueError) as exc:
            self.warn_once(f"record not serialisable ({type(exc).__name__})")
            return
        with self._lock:
            if self._fd is None or self._capped:
                return
            if self._size + len(line) > self._max_bytes:
                self._capped = True
                logger.warning(
                    "audit log reached its size cap (%d bytes); no further records are written", self._max_bytes
                )
                return
            try:
                view = memoryview(line)
                while view:
                    written = os.write(self._fd, view)
                    self._size += written
                    view = view[written:]
            except OSError as exc:
                self._capped = True  # stop retrying a broken sink; do not spam
                self.warn_once(f"write failed ({type(exc).__name__})")


def _safe_id(url: object) -> str | None:
    try:
        return parse_video_id(url) if isinstance(url, str) else None
    except InvalidInputError:
        return None


def _safe_lang(lang: object) -> str | None:
    try:
        return validate_lang(lang) if isinstance(lang, str) else None
    except InvalidInputError:
        return None


def _from_envelope(sc: object) -> dict[str, Any]:
    out: dict[str, Any] = {"sha256_raw": None, "warnings": {}, "truncated": False, "page": None}
    if not isinstance(sc, dict):
        return out
    integrity = sc.get("integrity")
    raw = integrity.get("sha256_raw") if isinstance(integrity, dict) else None
    if isinstance(raw, str) and _SHA256_RE.fullmatch(raw):
        out["sha256_raw"] = raw
    counts = sc.get("warning_counts")
    if isinstance(counts, dict):
        out["warnings"] = {
            k: v
            for k, v in counts.items()
            if isinstance(k, str) and _CATEGORY_RE.fullmatch(k) and isinstance(v, int) and not isinstance(v, bool)
        }
    out["truncated"] = sc.get("truncated") is True
    cursor = sc.get("next_cursor")
    out["page"] = cursor if isinstance(cursor, int) and not isinstance(cursor, bool) else None
    return out


def build_record(
    tool: str,
    kwargs: dict[str, Any],
    result: object,
    exc: BaseException | None,
    duration_ms: int,
    rejected: tuple[type[BaseException], ...],
) -> dict[str, Any]:
    """Assemble one record from the call's inputs and outcome, copying only the allowed metadata."""
    outcome = "ok" if exc is None else ("rejected" if isinstance(exc, rejected) else "error")
    query = kwargs.get("query")
    search = (
        {"regex": kwargs.get("regex") is True, "query_len": len(query) if isinstance(query, str) else 0}
        if tool == "search_transcript"
        else None
    )
    env = _from_envelope(getattr(result, "structured_content", None))
    return {
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
        "tool": tool,
        "video_id": _safe_id(kwargs.get("url")),
        "lang": _safe_lang(kwargs.get("lang")),
        "outcome": outcome,
        "error_kind": None if exc is None else type(exc).__name__,
        "sha256_raw": env["sha256_raw"],
        "warnings": env["warnings"],
        "truncated": env["truncated"],
        "duration_ms": duration_ms,
        "page": env["page"],
        "search": search,
    }


def audited(audit: AuditLogger | None, rejected: tuple[type[BaseException], ...] = ()) -> Callable[[_F], _F]:
    """Decorator logging each call of a tool function exactly once. Without a logger it returns the function itself.

    `functools.wraps` keeps the name, docstring, annotations and (through `__wrapped__`) the signature that
    MCPServer introspects.
    """

    def decorate(fn: _F) -> _F:
        if audit is None:
            return fn
        tool = fn.__name__

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            start = monotonic()
            result: object = None
            error: BaseException | None = None
            try:
                result = fn(*args, **kwargs)
                return result
            except BaseException as exc:
                error = exc
                raise
            finally:
                try:
                    audit.record(build_record(tool, kwargs, result, error, int((monotonic() - start) * 1000), rejected))
                except Exception as exc:  # noqa: BLE001 -- auditing must never break a tool response
                    audit.warn_once(f"record failed ({type(exc).__name__})")

        return cast(_F, wrapper)

    return decorate
