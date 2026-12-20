#  validate.py
#
#  Copyright (c) 2026 GetSomeKelso; derived from work Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Strict validation of untrusted tool inputs (spec: tasks/todo.md P1)."""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import urlsplit

MAX_URL_LENGTH: Final = 2048
MAX_LANG_LENGTH: Final = 35

_ID_RE: Final = re.compile(r"[A-Za-z0-9_-]{11}")
_LANG_RE: Final = re.compile(r"[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*")
_YOUTUBE_HOSTS: Final = frozenset(
    {
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "music.youtube.com",
        "youtube-nocookie.com",
        "www.youtube-nocookie.com",
    }
)
_SHORT_HOST: Final = "youtu.be"
_ID_PATH_PREFIXES: Final = frozenset({"shorts", "embed", "live", "v"})


class InvalidInputError(ValueError):
    """Raised when a tool argument fails validation."""


def _preview(value: str) -> str:
    return repr(value if len(value) <= 50 else value[:50] + "...")


def _reject(what: str, value: str) -> InvalidInputError:
    return InvalidInputError(f"invalid {what}: {_preview(value)}")


def _watch_id(query: str) -> str | None:
    """Return the single raw (undecoded) `v` value, or None if absent or repeated."""
    values = [part.partition("=")[2] for part in query.split("&") if part.partition("=")[0] == "v"]
    return values[0] if len(values) == 1 else None


def _extract_id(url: str) -> str | None:
    parts = urlsplit(url)
    if parts.scheme.lower() not in {"http", "https"}:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname or ""
    expected_netloc = host if port is None else f"{host}:{port}"
    if parts.netloc.lower() != expected_netloc or port not in {None, 80, 443}:
        return None  # userinfo, empty port, or malformed authority

    segments = parts.path.split("/")
    if host == _SHORT_HOST:
        return segments[1] if len(segments) == 2 and segments[0] == "" else None
    if host not in _YOUTUBE_HOSTS or segments[0] != "":
        return None
    if segments[1:] == ["watch"]:
        return _watch_id(parts.query)
    if len(segments) in {3, 4} and segments[1] in _ID_PATH_PREFIXES and (len(segments) == 3 or segments[3] == ""):
        return segments[2]
    return None


def parse_video_id(url: str) -> str:
    """Return the video ID from a YouTube URL or bare ID, or raise InvalidInputError."""
    if len(url) > MAX_URL_LENGTH or not url.isascii() or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url):
        raise _reject("url", url)
    if "\\" in url:
        raise _reject("url", url)
    video_id = url if _ID_RE.fullmatch(url) else _extract_id(url)
    if video_id is None or not _ID_RE.fullmatch(video_id):
        raise _reject("url", url)
    return video_id


def canonical_url(video_id: str) -> str:
    """Build the only URL form ever handed to yt-dlp."""
    if not _ID_RE.fullmatch(video_id):
        raise _reject("video id", video_id)
    return f"https://www.youtube.com/watch?v={video_id}"


def validate_lang(lang: str) -> str:
    """Return `lang` unchanged if it is a plausible BCP-47-style tag, else raise."""
    if len(lang) > MAX_LANG_LENGTH or not _LANG_RE.fullmatch(lang):
        raise _reject("lang", lang)
    return lang
