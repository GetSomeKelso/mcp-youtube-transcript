#  test_ratelimit.py
#
#  Copyright (c) 2026 GetSomeKelso; derived from work Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Process-wide token bucket + 429 backoff (spec: tasks/todo.md P2)."""

from __future__ import annotations

import io
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from yt_dlp.utils import DownloadError
from youtube_transcript_api import IpBlocked, RequestBlocked, TranscriptsDisabled, VideoUnavailable
from yt_dlp.networking.exceptions import HTTPError

import mcp_youtube_transcript as pkg
from mcp_youtube_transcript import AppContext, server
from mcp_youtube_transcript.net import RateLimitedError, RateLimiter


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_burst_then_refusal_with_retry_after() -> None:
    clock = Clock()
    limiter = RateLimiter(per_minute=30, burst=5, clock=clock)
    for _ in range(5):
        limiter.acquire()
    with pytest.raises(RateLimitedError) as exc:
        limiter.acquire()
    assert exc.value.retry_after == pytest.approx(2.0)
    assert str(exc.value) == "rate limited, retry in 2s"


def test_refill_over_time_and_cap_at_burst() -> None:
    clock = Clock()
    limiter = RateLimiter(per_minute=30, burst=5, clock=clock)
    for _ in range(5):
        limiter.acquire()
    clock.now += 2.0
    limiter.acquire()
    with pytest.raises(RateLimitedError):
        limiter.acquire()
    clock.now += 10_000  # long idle must not accumulate more than the burst
    for _ in range(5):
        limiter.acquire()
    with pytest.raises(RateLimitedError):
        limiter.acquire()


def test_429_backoff_is_exponential_and_blocks_acquire() -> None:
    clock = Clock()
    limiter = RateLimiter(per_minute=30, burst=5, clock=clock)
    limiter.penalize()
    with pytest.raises(RateLimitedError) as first:
        limiter.acquire()
    clock.now += first.value.retry_after
    limiter.acquire()  # backoff over, token available
    limiter.penalize()
    with pytest.raises(RateLimitedError) as second:
        limiter.acquire()
    assert second.value.retry_after == pytest.approx(2 * first.value.retry_after)


def test_success_resets_backoff() -> None:
    clock = Clock()
    limiter = RateLimiter(per_minute=30, burst=5, clock=clock)
    limiter.penalize()
    limiter.penalize()
    clock.now += 100
    limiter.acquire()
    limiter.succeeded()
    limiter.penalize()
    with pytest.raises(RateLimitedError) as exc:
        limiter.acquire()
    assert exc.value.retry_after == pytest.approx(RateLimiter.BACKOFF_BASE)


def test_backoff_is_capped() -> None:
    clock = Clock()
    limiter = RateLimiter(per_minute=30, burst=5, clock=clock)
    for _ in range(50):
        limiter.penalize()
    with pytest.raises(RateLimitedError) as exc:
        limiter.acquire()
    assert exc.value.retry_after <= RateLimiter.BACKOFF_MAX


# --- wiring through the tools -------------------------------------------------------------------


class CountingDlp:
    def __init__(self, error: Exception | None = None) -> None:
        self.calls = 0
        self.error = error

    def extract_info(self, url: str, download: bool = False) -> dict[str, Any]:
        self.calls += 1
        if self.error:
            raise self.error
        return {
            "title": "t",
            "description": "d",
            "uploader": "u",
            "upload_date": 20240102,
            "timestamp": 0,
            "duration": 5,
        }


@pytest.fixture(autouse=True)
def _clear_caches() -> Iterator[None]:
    for fn in (pkg._get_transcript_list, pkg._get_transcript_snippets, pkg._get_video_info):
        fn.cache_clear()
    yield
    for fn in (pkg._get_transcript_list, pkg._get_transcript_snippets, pkg._get_video_info):
        fn.cache_clear()


def _ctx(dlp: CountingDlp, limiter: RateLimiter) -> tuple[MCPServer, Context[Any, Any]]:
    mcp = server()
    app = AppContext(ytt_api=None, dlp=dlp, limiter=limiter)  # type: ignore[arg-type]
    return mcp, Context(request_context=SimpleNamespace(lifespan_context=app), mcp_server=mcp)  # type: ignore[arg-type]


def _vid(i: int) -> str:
    return f"https://www.youtube.com/watch?v=aaaaaaaaa{i:02d}"


@pytest.mark.anyio
async def test_tool_calls_beyond_burst_never_reach_upstream() -> None:
    dlp = CountingDlp()
    mcp, ctx = _ctx(dlp, RateLimiter(per_minute=30, burst=5, clock=Clock()))
    for i in range(5):
        await mcp.call_tool("get_video_info", {"url": _vid(i)}, ctx)
    with pytest.raises(ToolError, match=r"rate limited, retry in \d+s"):
        await mcp.call_tool("get_video_info", {"url": _vid(5)}, ctx)
    assert dlp.calls == 5


@pytest.mark.anyio
async def test_upstream_429_triggers_backoff() -> None:
    dlp = CountingDlp(DownloadError("ERROR: HTTP Error 429: Too Many Requests"))
    mcp, ctx = _ctx(dlp, RateLimiter(per_minute=30, burst=5, clock=Clock()))
    with pytest.raises(ToolError, match="429"):
        await mcp.call_tool("get_video_info", {"url": _vid(0)}, ctx)
    with pytest.raises(ToolError, match=r"rate limited, retry in \d+s"):
        await mcp.call_tool("get_video_info", {"url": _vid(1)}, ctx)
    assert dlp.calls == 1


@pytest.mark.anyio
async def test_cache_hits_do_not_consume_tokens() -> None:
    dlp = CountingDlp()
    limiter = RateLimiter(per_minute=30, burst=1, clock=Clock())
    mcp, ctx = _ctx(dlp, limiter)
    for _ in range(3):
        await mcp.call_tool("get_video_info", {"url": _vid(0)}, ctx)
    assert dlp.calls == 1


# --- F1: every upstream path acquires; F2: structural 429 detection -----------------------------------------


class _Snippets:
    def __init__(self, ytt: _Ytt) -> None:
        self.ytt = ytt

    def fetch(self) -> Any:
        self.ytt.fetches += 1
        return SimpleNamespace(snippets=[SimpleNamespace(text="hi", start=0.0, duration=1.0)])


class _TList:
    def __init__(self, ytt: _Ytt) -> None:
        self.ytt = ytt

    def find_transcript(self, languages: list[str]) -> _Snippets:
        return _Snippets(self.ytt)

    def __iter__(self) -> Iterator[str]:
        return iter(["en"])


class _Ytt:
    def __init__(self) -> None:
        self.lists = 0
        self.fetches = 0

    def list(self, video_id: str) -> _TList:
        self.lists += 1
        return _TList(self)


def _ctx2(ytt: Any, dlp: Any, limiter: RateLimiter) -> tuple[MCPServer, Context[Any, Any]]:
    mcp = server()
    app = AppContext(ytt_api=ytt, dlp=dlp, limiter=limiter)
    return mcp, Context(request_context=SimpleNamespace(lifespan_context=app), mcp_server=mcp)  # type: ignore[arg-type]


@pytest.mark.anyio
async def test_list_path_acquires_a_token() -> None:
    ytt = _Ytt()
    mcp, ctx = _ctx2(ytt, CountingDlp(), RateLimiter(per_minute=30, burst=0, clock=Clock()))
    with pytest.raises(ToolError, match="rate limited"):
        await mcp.call_tool("get_available_languages", {"url": _vid(0)}, ctx)
    assert ytt.lists == 0


@pytest.mark.anyio
async def test_list_step_of_transcript_acquires_a_token() -> None:
    ytt, dlp = _Ytt(), CountingDlp()
    mcp, ctx = _ctx2(ytt, dlp, RateLimiter(per_minute=30, burst=1, clock=Clock()))
    with pytest.raises(ToolError, match="rate limited"):
        await mcp.call_tool("get_transcript", {"url": _vid(0)}, ctx)
    assert dlp.calls == 1
    assert ytt.lists == 0


@pytest.mark.anyio
async def test_fetch_path_acquires_a_token() -> None:
    ytt, dlp = _Ytt(), CountingDlp()
    mcp, ctx = _ctx2(ytt, dlp, RateLimiter(per_minute=30, burst=2, clock=Clock()))
    with pytest.raises(ToolError, match="rate limited"):
        await mcp.call_tool("get_transcript", {"url": _vid(0)}, ctx)
    assert (dlp.calls, ytt.lists, ytt.fetches) == (1, 1, 0)


@pytest.mark.anyio
async def test_full_transcript_consumes_exactly_three_tokens() -> None:
    ytt, dlp = _Ytt(), CountingDlp()
    mcp, ctx = _ctx2(ytt, dlp, RateLimiter(per_minute=30, burst=3, clock=Clock()))
    await mcp.call_tool("get_transcript", {"url": _vid(0)}, ctx)
    assert (dlp.calls, ytt.lists, ytt.fetches) == (1, 1, 1)
    with pytest.raises(ToolError, match="rate limited"):
        await mcp.call_tool("get_video_info", {"url": _vid(1)}, ctx)


def _penalized(exc: Exception) -> bool:
    limiter = RateLimiter(per_minute=30, burst=5, clock=Clock())
    app = AppContext(ytt_api=None, dlp=None, limiter=limiter)  # type: ignore[arg-type]
    pkg._upstream_error(app, exc)
    try:
        limiter.acquire()
    except RateLimitedError:
        return True
    return False


def _yt_http_error(status: int) -> Exception:
    from yt_dlp.networking.common import Response
    from yt_dlp.networking.exceptions import HTTPError

    err: Exception = HTTPError(Response(io.BytesIO(b""), "https://x/", {}, status=status, reason="r"))
    return err


def _requests_http_error(status: int) -> Exception:
    import requests

    resp = requests.Response()
    resp.status_code = status
    return requests.HTTPError("boom", response=resp)


@pytest.mark.parametrize(
    "exc",
    [
        DownloadError("ERROR: [youtube] abc429defgh: Video unavailable"),
        TranscriptsDisabled("abc429defgh"),
        VideoUnavailable("abc429defgh"),
        _requests_http_error(500),
        DownloadError("ERROR: HTTP Error 4290: odd"),
    ],
)
def test_ids_containing_429_do_not_penalize(exc: Exception) -> None:
    assert _penalized(exc) is False


@pytest.mark.parametrize(
    "exc",
    [
        IpBlocked("abc429defgh"),
        RequestBlocked("abc429defgh"),
        _requests_http_error(429),
        DownloadError("ERROR: unable to download: HTTP Error 429: Too Many Requests"),
        DownloadError("wrapped", exc_info=(HTTPError, _yt_http_error(429), None)),
    ],
)
def test_real_429_penalizes(exc: Exception) -> None:
    assert _penalized(exc) is True
