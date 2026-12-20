#  __init__.py
#
#  Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
from __future__ import annotations

import re
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime, time, timedelta
from functools import partial
from itertools import islice
from pathlib import Path
from typing import Any, Final, TypeVar, cast

import humanize
import requests
from mcp import ServerSession
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import AwareDatetime, BaseModel, Field
from youtube_transcript_api import (
    FetchedTranscriptSnippet,
    RequestBlocked,
    TranscriptList,
    YouTubeTranscriptApi,
    YouTubeTranscriptApiException,
)
from youtube_transcript_api.proxies import GenericProxyConfig, ProxyConfig
from yt_dlp import YoutubeDL
from yt_dlp.extractor.youtube import YoutubeIE
from yt_dlp.networking.exceptions import HTTPError as YtDlpHTTPError
from yt_dlp.utils import DownloadError

from .cache import DEFAULT_MAX_BYTES, DEFAULT_TTL, MAX_CACHE_BYTES, MAX_TTL, TTLBytesCache
from .net import (
    MAX_ERROR_CHARS,
    YTDLP_SOCKET_TIMEOUT,
    RateLimitedError,
    RateLimiter,
    SafeWebshareProxyConfig,
    build_session,
    harden_session,
    redact,
    register_secret,
    register_url_secrets,
)
from .validate import InvalidInputError, canonical_url, parse_video_id, validate_lang


_PER_SNIPPET_OVERHEAD: Final = 128  # measured ~2x real memory for tiny snippets at 64
_TRANSCRIPT_LIST_ESTIMATE: Final = 16 * 1024  # a TranscriptList keeps only small per-language metadata + URLs


def _sizeof(value: object) -> int:
    """Estimate a cached value's memory cost (all approximations).

    - transcript snippets `(title, snippets)`: UTF-8 bytes of the title and each snippet's text, plus a fixed
      overhead per snippet;
    - `VideoInfo`: the length of its JSON serialisation;
    - `TranscriptList`: a fixed estimate (it holds short per-language descriptors, not transcript text).
    """
    if isinstance(value, VideoInfo):
        return len(value.model_dump_json().encode())
    if isinstance(value, tuple):
        title, snippets = value
        return len(title.encode()) + sum(len(s.text.encode()) + _PER_SNIPPET_OVERHEAD for s in snippets)
    return _TRANSCRIPT_LIST_ESTIMATE


def new_cache(ttl: float = DEFAULT_TTL, max_bytes: int = DEFAULT_MAX_BYTES) -> TTLBytesCache[tuple[str, ...], Any]:
    """One per-process cache; `max_bytes` and the 64-entry cap are totals across all three kinds of entry."""
    return TTLBytesCache(sizeof=_sizeof, ttl=ttl, max_bytes=max_bytes)


def _check_cache_options(ttl: float, max_bytes: int) -> None:
    if not 0 <= ttl <= MAX_TTL:
        raise ValueError(f"cache_ttl must be between 0 and {MAX_TTL:g} seconds (0 disables caching)")
    if not 0 <= max_bytes <= MAX_CACHE_BYTES:
        raise ValueError(f"cache_max_bytes must be between 0 and {MAX_CACHE_BYTES}")


@dataclass(frozen=True)
class AppContext:
    ytt_api: YouTubeTranscriptApi
    dlp: YoutubeDL
    limiter: RateLimiter = field(default_factory=RateLimiter)
    # Keys are namespaced canonical ids -- ("list", id), ("info", id), ("snip", id, lang) -- never the AppContext or
    # the raw URL. Errors are never stored.
    cache: TTLBytesCache[tuple[str, ...], Any] = field(default_factory=new_cache)


@asynccontextmanager
async def _app_lifespan(
    _server: MCPServer,
    webshare_proxy_username: str | None = None,
    webshare_proxy_password: str | None = None,
    http_proxy: str | None = None,
    https_proxy: str | None = None,
    ca_bundle: str | None = None,
    cache_ttl: float = DEFAULT_TTL,
    cache_max_bytes: int = DEFAULT_MAX_BYTES,
) -> AsyncIterator[AppContext]:
    proxy_config: ProxyConfig | None = None
    ytdlp_params: dict[str, Any] = {
        "skip_download": True,
        "noplaylist": True,
        "quiet": True,
        "no_warnings": True,
        "socket_timeout": YTDLP_SOCKET_TIMEOUT,
        "extractor_args": {
            "youtube": {
                "player_client": ["visionos"],
                "skip": ["hls", "dash", "translated_subs"],
            },
        },
    }
    register_secret(webshare_proxy_password)
    register_url_secrets(http_proxy)
    register_url_secrets(https_proxy)
    if webshare_proxy_username and webshare_proxy_password:
        proxy_config = SafeWebshareProxyConfig(webshare_proxy_username, webshare_proxy_password)
    elif http_proxy or https_proxy:
        proxy_config = GenericProxyConfig(http_proxy, https_proxy)
    ytdlp_params.update(_proxy_config_to_ytdlp_params(proxy_config))

    # yt-dlp has no CA-bundle option: with `no-certifi` it loads the OS/OpenSSL default store, which honors
    # SSL_CERT_FILE (additively on Windows). Verification itself stays on.
    prior_cert_file = os.environ.get("SSL_CERT_FILE")
    if ca_bundle:
        os.environ["SSL_CERT_FILE"] = ca_bundle
        ytdlp_params["compat_opts"] = ["no-certifi"]
    try:
        with build_session(ca_bundle) as http_client, YoutubeDL(params=ytdlp_params, auto_init=False) as dlp:
            ytt_api = YouTubeTranscriptApi(http_client=http_client, proxy_config=proxy_config)
            harden_session(http_client)  # the library re-mounts plain adapters when it configures retries
            dlp.add_info_extractor(YoutubeIE())
            yield AppContext(ytt_api=ytt_api, dlp=dlp, cache=new_cache(cache_ttl, cache_max_bytes))
    finally:
        if ca_bundle:
            if prior_cert_file is None:
                os.environ.pop("SSL_CERT_FILE", None)
            else:
                os.environ["SSL_CERT_FILE"] = prior_cert_file


class Transcript(BaseModel):
    """Transcript of a YouTube video."""

    title: str = Field(description="Title of the video")
    transcript: str = Field(description="Transcript of the video")
    next_cursor: int | None = Field(description="Cursor to retrieve the next page of the transcript", default=None)


class TranscriptSnippet(BaseModel):
    """Transcript snippet of a YouTube video."""

    text: str = Field(description="Text of the transcript snippet")
    start: float = Field(description="The timestamp at which this transcript snippet appears on screen in seconds.")
    duration: float = Field(description="The duration of how long the snippet in seconds.")

    def __len__(self) -> int:
        return len(self.model_dump_json())

    @classmethod
    def from_fetched_transcript_snippet(
        cls: type[TranscriptSnippet], snippet: FetchedTranscriptSnippet
    ) -> TranscriptSnippet:
        return cls(text=snippet.text, start=snippet.start, duration=snippet.duration)


class TimedTranscript(BaseModel):
    """Transcript of a YouTube video with timestamps."""

    title: str = Field(description="Title of the video")
    snippets: list[TranscriptSnippet] = Field(description="Transcript snippets of the video")
    next_cursor: int | None = Field(description="Cursor to retrieve the next page of the transcript", default=None)


class VideoInfo(BaseModel):
    """Video information."""

    title: str = Field(description="Title of the video")
    description: str = Field(description="Description of the video")
    uploader: str = Field(description="Uploader of the video")
    upload_date: AwareDatetime = Field(description="Upload date of the video")
    duration: str = Field(description="Duration of the video")


def _parse_time_info(date: int, timestamp: int, duration: int) -> tuple[datetime, str]:
    parsed_date = datetime.strptime(str(date), "%Y%m%d").date()
    try:
        parsed_time = datetime.strptime(str(timestamp), "%H%M%S%f").time()
    except ValueError:
        # yt-dlp returns 0 when the upload time is unavailable.
        parsed_time = time(0, 0)
    upload_date = datetime.combine(parsed_date, parsed_time, UTC)
    duration_str = humanize.naturaldelta(timedelta(seconds=duration))
    return upload_date, duration_str


def _proxy_config_to_ytdlp_params(proxy_config: ProxyConfig | None) -> dict[str, str]:
    """
    Convert ProxyConfig to yt-dlp params format.

    Args:
        proxy_config: ProxyConfig object from youtube_transcript_api.proxies

    Returns:
        Dictionary with 'proxy' key if proxy is configured, empty dict otherwise.
    """
    if proxy_config is None:
        return {}

    # Get the requests-format proxy dict (format: {'http': '...', 'https': '...'})
    proxy_dict = proxy_config.to_requests_dict()

    # yt-dlp accepts a single 'proxy' parameter
    # Prefer HTTPS over HTTP since YouTube uses HTTPS
    if proxy_dict.get("https"):
        return {"proxy": proxy_dict["https"]}
    elif proxy_dict.get("http"):
        return {"proxy": proxy_dict["http"]}

    return {}


def _checked_id(url: str) -> str:
    """Validate `url` at the tool boundary, converting failures to ToolError."""
    try:
        return parse_video_id(url)
    except InvalidInputError as exc:
        raise ToolError(str(exc)) from exc


def _checked_lang(lang: str) -> str:
    try:
        return validate_lang(lang)
    except InvalidInputError as exc:
        raise ToolError(str(exc)) from exc


def _acquire(ctx: AppContext) -> None:
    try:
        ctx.limiter.acquire()
    except RateLimitedError as exc:
        raise ToolError(str(exc)) from exc


_HTTP_429_RE: Final = re.compile(r"\bHTTP Error 429\b")


def _is_rate_limited(exc: BaseException) -> bool:
    """Structural 429 detection (never a bare substring match: video ids may contain "429")."""
    if isinstance(exc, RequestBlocked):  # includes IpBlocked, which the library raises on HTTP 429
        return True
    seen: set[int] = set()
    pending: list[BaseException | None] = [exc]
    while pending:
        cur = pending.pop()
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, YtDlpHTTPError) and cur.status == 429:
            return True
        if isinstance(cur, requests.HTTPError) and cur.response is not None and cur.response.status_code == 429:
            return True
        if isinstance(cur, DownloadError) and cur.exc_info:
            pending.append(cur.exc_info[1])
        pending.extend((cur.__cause__, cur.__context__))
    return bool(_HTTP_429_RE.search(str(exc)))


def _upstream_error(ctx: AppContext, exc: Exception) -> ToolError:
    """Convert an upstream failure into a redacted, truncated ToolError; back off on 429/blocks."""
    if _is_rate_limited(exc):
        ctx.limiter.penalize()
    return ToolError(redact(str(exc))[:MAX_ERROR_CHARS])


_V = TypeVar("_V")


def _cached(cache: TTLBytesCache[tuple[str, ...], Any], key: tuple[str, ...], compute: Callable[[], _V]) -> _V:
    """Return the live cached value for `key`, else compute and store it. Exceptions propagate uncached."""
    hit = cache.get(key)
    if hit is not None:
        return cast(_V, hit)  # the namespaced key fixes the stored type
    value = compute()
    cache.put(key, value)
    return value


def _get_transcript_list(ctx: AppContext, video_id: str) -> TranscriptList:
    return _cached(ctx.cache, ("list", video_id), lambda: _fetch_transcript_list(ctx, video_id))


def _get_transcript_snippets(ctx: AppContext, video_id: str, lang: str) -> tuple[str, list[FetchedTranscriptSnippet]]:
    return _cached(ctx.cache, ("snip", video_id, lang), lambda: _fetch_transcript_snippets(ctx, video_id, lang))


def _get_video_info(ctx: AppContext, video_id: str) -> VideoInfo:
    return _cached(ctx.cache, ("info", video_id), lambda: _fetch_video_info(ctx, video_id))


def _fetch_transcript_list(ctx: AppContext, video_id: str) -> TranscriptList:
    _acquire(ctx)
    try:
        res = ctx.ytt_api.list(video_id)
    except (YouTubeTranscriptApiException, requests.RequestException) as exc:
        raise _upstream_error(ctx, exc) from None
    ctx.limiter.succeeded()
    return res


def _fetch_transcript_snippets(ctx: AppContext, video_id: str, lang: str) -> tuple[str, list[FetchedTranscriptSnippet]]:
    if lang == "en":
        languages = ["en"]
    else:
        languages = [lang, "en"]

    info = _get_video_info(ctx, video_id)
    transcript_list = _get_transcript_list(ctx, video_id)
    _acquire(ctx)
    try:
        transcripts = transcript_list.find_transcript(languages).fetch()
    except (YouTubeTranscriptApiException, requests.RequestException) as exc:
        raise _upstream_error(ctx, exc) from None
    ctx.limiter.succeeded()
    return info.title, transcripts.snippets


def _fetch_video_info(ctx: AppContext, video_id: str) -> VideoInfo:
    _acquire(ctx)
    try:
        res = ctx.dlp.extract_info(canonical_url(video_id), download=False)
    except (DownloadError, requests.RequestException) as exc:
        raise _upstream_error(ctx, exc) from None
    ctx.limiter.succeeded()
    upload_date, duration = _parse_time_info(res["upload_date"], int(res["timestamp"] or 0), res["duration"] or 0)
    return VideoInfo(
        title=res["title"] or "",
        description=res["description"] or "",
        uploader=res["uploader"] or "",
        upload_date=upload_date,
        duration=duration,
    )


def server(
    response_limit: int | None = None,
    webshare_proxy_username: str | None = None,
    webshare_proxy_password: str | None = None,
    http_proxy: str | None = None,
    https_proxy: str | None = None,
    ca_bundle: str | None = None,
    cache_ttl: float = DEFAULT_TTL,
    cache_max_bytes: int = DEFAULT_MAX_BYTES,
) -> MCPServer:
    """Initializes the MCP server."""
    _check_cache_options(cache_ttl, cache_max_bytes)
    if ca_bundle and not Path(ca_bundle).is_file():
        raise ValueError(f"CA bundle not found: {ca_bundle}")
    mcp = MCPServer(
        "YouTube Transcript",
        lifespan=partial(
            _app_lifespan,
            webshare_proxy_username=webshare_proxy_username,
            webshare_proxy_password=webshare_proxy_password,
            http_proxy=http_proxy,
            https_proxy=https_proxy,
            ca_bundle=ca_bundle,
            cache_ttl=cache_ttl,
            cache_max_bytes=cache_max_bytes,
        ),
    )

    @mcp.tool()
    async def get_transcript(
        ctx: Context[AppContext, ServerSession],
        url: str = Field(description="The URL of the YouTube video"),
        lang: str = Field(description="The preferred language for the transcript", default="en"),
        next_cursor: int | None = Field(
            description="Cursor to retrieve the next page of the transcript", default=None, ge=0
        ),
    ) -> Transcript:
        """Retrieves the transcript of a YouTube video."""

        title, snippets = _get_transcript_snippets(
            ctx.request_context.lifespan_context, _checked_id(url), _checked_lang(lang)
        )
        transcripts = (item.text for item in snippets)

        if response_limit is None or response_limit <= 0:
            return Transcript(title=title, transcript="\n".join(transcripts))

        res = ""
        cursor = None
        for i, line in islice(enumerate(transcripts), int(next_cursor or 0), None):
            if len(res) + len(line) + 1 > response_limit:
                cursor = i
                break
            res += f"{line}\n"

        return Transcript(title=title, transcript=res[:-1], next_cursor=cursor)

    @mcp.tool()
    async def get_timed_transcript(
        ctx: Context[AppContext, ServerSession],
        url: str = Field(description="The URL of the YouTube video"),
        lang: str = Field(description="The preferred language for the transcript", default="en"),
        next_cursor: int | None = Field(
            description="Cursor to retrieve the next page of the transcript", default=None, ge=0
        ),
    ) -> TimedTranscript:
        """Retrieves the transcript of a YouTube video with timestamps."""

        title, snippets = _get_transcript_snippets(
            ctx.request_context.lifespan_context, _checked_id(url), _checked_lang(lang)
        )

        if response_limit is None or response_limit <= 0:
            return TimedTranscript(
                title=title, snippets=[TranscriptSnippet.from_fetched_transcript_snippet(s) for s in snippets]
            )

        res = []
        size = len(title) + 1
        cursor = None
        for i, s in islice(enumerate(snippets), int(next_cursor or 0), None):
            snippet = TranscriptSnippet.from_fetched_transcript_snippet(s)
            if size + len(snippet) + 1 > response_limit:
                cursor = i
                break
            res.append(snippet)

        return TimedTranscript(title=title, snippets=res, next_cursor=cursor)

    @mcp.tool()
    def get_video_info(
        ctx: Context[AppContext, ServerSession],
        url: str = Field(description="The URL of the YouTube video"),
    ) -> VideoInfo:
        """Retrieves the video information."""
        return _get_video_info(ctx.request_context.lifespan_context, _checked_id(url))

    @mcp.tool()
    def get_available_languages(
        ctx: Context[AppContext, ServerSession],
        url: str = Field(description="The URL of the YouTube video"),
    ) -> list[str]:
        """Retrieves the available languages for the video."""
        return [str(t) for t in _get_transcript_list(ctx.request_context.lifespan_context, _checked_id(url))]

    return mcp


__all__: Final = ["TimedTranscript", "Transcript", "TranscriptSnippet", "VideoInfo", "server"]
