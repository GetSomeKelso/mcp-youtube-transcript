#  test_cache.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""TTL + bytes + count bounded cache and its wiring through the tools (spec: tasks/todo.md P3)."""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from yt_dlp.utils import DownloadError

from mcp_youtube_transcript import AppContext, VideoInfo, new_cache, server
from mcp_youtube_transcript.cache import TTLBytesCache
from mcp_youtube_transcript.net import RateLimiter

VID = "dQw4w9WgXcQ"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def make(clock: Clock, *, ttl: float = 10, max_bytes: int = 100, max_entries: int = 64) -> TTLBytesCache[str, str]:
    return TTLBytesCache(sizeof=len, ttl=ttl, max_bytes=max_bytes, max_entries=max_entries, clock=clock)


# --- unit: eviction rules ------------------------------------------------------------------------------


def test_put_get_roundtrip_and_stats() -> None:
    cache = make(Clock())
    cache.put("a", "x" * 10)
    assert cache.get("a") == "x" * 10
    assert cache.get("missing") is None
    assert tuple(cache.stats) == (1, 10)


def test_eviction_by_bytes_drops_least_recently_used() -> None:
    cache = make(Clock(), max_bytes=100)
    cache.put("a", "x" * 40)
    cache.put("b", "x" * 40)
    cache.put("c", "x" * 40)  # 120 > 100 -> evict "a"
    assert cache.get("a") is None
    assert cache.get("b") is not None and cache.get("c") is not None
    assert cache.stats.bytes == 80


def test_get_touches_lru_order() -> None:
    cache = make(Clock(), max_bytes=100)
    cache.put("a", "x" * 40)
    cache.put("b", "x" * 40)
    assert cache.get("a") is not None  # "b" is now least recent
    cache.put("c", "x" * 40)
    assert cache.get("b") is None
    assert cache.get("a") is not None and cache.get("c") is not None


def test_eviction_by_ttl_with_fake_clock() -> None:
    clock = Clock()
    cache = make(clock, ttl=10)
    cache.put("a", "xx")
    clock.now += 9.9
    assert cache.get("a") == "xx"  # a get does not extend the lifetime
    clock.now += 0.2
    assert cache.get("a") is None
    assert tuple(cache.stats) == (0, 0)


def test_expired_entries_are_purged_on_put() -> None:
    clock = Clock()
    cache = make(clock, ttl=10)
    cache.put("old", "x" * 50)
    clock.now += 11
    cache.put("new", "x" * 10)
    assert tuple(cache.stats) == (1, 10)  # "old" reclaimed without ever being read


def test_eviction_by_entry_count() -> None:
    cache = make(Clock(), max_entries=3)
    for i in range(5):
        cache.put(str(i), "x")
    assert cache.stats.entries == 3
    assert cache.get("0") is None and cache.get("1") is None
    assert all(cache.get(str(i)) for i in (2, 3, 4))


def test_oversize_entry_not_cached_and_does_not_flush_others() -> None:
    cache = make(Clock(), max_bytes=100)
    cache.put("a", "x" * 10)
    cache.put("big", "x" * 101)
    assert cache.get("big") is None
    assert cache.get("a") is not None


def test_replacing_key_updates_bytes() -> None:
    cache = make(Clock())
    cache.put("a", "x" * 30)
    cache.put("a", "x" * 5)
    assert tuple(cache.stats) == (1, 5)


def test_oversize_replacement_drops_stale_value() -> None:
    cache = make(Clock(), max_bytes=100)
    cache.put("a", "x" * 10)
    cache.put("a", "x" * 200)
    assert cache.get("a") is None


def test_ttl_zero_disables_caching() -> None:
    cache = make(Clock(), ttl=0)
    cache.put("a", "x")
    assert cache.get("a") is None


def test_clear() -> None:
    cache = make(Clock())
    cache.put("a", "x")
    cache.clear()
    assert tuple(cache.stats) == (0, 0)


def test_concurrent_puts_keep_bytes_within_budget() -> None:
    cache: TTLBytesCache[str, str] = TTLBytesCache(sizeof=len, ttl=60, max_bytes=100, max_entries=64)
    errors: list[BaseException] = []

    def work(n: int) -> None:
        try:
            for i in range(300):
                cache.put(f"{n}-{i % 20}", "x" * 10)
                cache.get(f"{n}-{(i + 3) % 20}")
                assert cache.stats.bytes <= 100
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    stats = cache.stats
    assert stats.bytes <= 100 and stats.bytes == stats.entries * 10


# --- wiring: tools use the cache -----------------------------------------------------------------------


class FakeDlp:
    def __init__(self, fail_first: int = 0) -> None:
        self.urls: list[str] = []
        self.fail_first = fail_first

    def extract_info(self, url: str, download: bool = False) -> dict[str, Any]:
        self.urls.append(url)
        if len(self.urls) <= self.fail_first:
            raise DownloadError("ERROR: boom")
        return {
            "title": "t",
            "description": "d",
            "uploader": "u",
            "upload_date": 20240102,
            "timestamp": 0,
            "duration": 5,
        }


class FakeTranscript:
    def fetch(self) -> Any:
        return SimpleNamespace(snippets=[SimpleNamespace(text="hello", start=0.0, duration=1.0)])

    def __str__(self) -> str:
        return "en (fake)"


class FakeTranscriptList:
    def find_transcript(self, languages: list[str]) -> FakeTranscript:
        return FakeTranscript()

    def __iter__(self) -> Iterator[FakeTranscript]:
        return iter([FakeTranscript()])


class FakeYtt:
    def __init__(self) -> None:
        self.ids: list[str] = []

    def list(self, video_id: str) -> FakeTranscriptList:
        self.ids.append(video_id)
        return FakeTranscriptList()


def _setup(dlp: FakeDlp, **kw: Any) -> tuple[MCPServer, Context[Any, Any], FakeYtt]:
    mcp = server()
    ytt = FakeYtt()
    app = AppContext(ytt_api=ytt, dlp=dlp, limiter=RateLimiter(per_minute=600, burst=100), **kw)  # type: ignore[arg-type]
    ctx: Context[Any, Any] = Context(request_context=SimpleNamespace(lifespan_context=app), mcp_server=mcp)  # type: ignore[arg-type]
    return mcp, ctx, ytt


@pytest.mark.anyio
async def test_two_url_spellings_share_one_entry() -> None:
    dlp = FakeDlp()
    mcp, ctx, _ = _setup(dlp)
    await mcp.call_tool("get_video_info", {"url": f"https://youtu.be/{VID}"}, ctx)
    await mcp.call_tool("get_video_info", {"url": f"https://www.youtube.com/watch?v={VID}"}, ctx)
    assert len(dlp.urls) == 1


@pytest.mark.anyio
async def test_transcript_two_spellings_hit_upstream_once() -> None:
    dlp = FakeDlp()
    mcp, ctx, ytt = _setup(dlp)
    await mcp.call_tool("get_transcript", {"url": f"https://youtu.be/{VID}"}, ctx)
    await mcp.call_tool("get_timed_transcript", {"url": f"https://www.youtube.com/watch?v={VID}"}, ctx)
    assert len(dlp.urls) == 1 and ytt.ids == [VID]


@pytest.mark.anyio
async def test_languages_are_cached_separately() -> None:
    dlp = FakeDlp()
    mcp, ctx, ytt = _setup(dlp)
    await mcp.call_tool("get_transcript", {"url": VID, "lang": "en"}, ctx)
    await mcp.call_tool("get_transcript", {"url": VID, "lang": "de"}, ctx)
    await mcp.call_tool("get_transcript", {"url": VID, "lang": "de"}, ctx)
    app = ctx.request_context.lifespan_context
    assert sum(1 for lang in ("en", "de") if app.cache.get(("snip", VID, lang)) is not None) == 2
    assert len(dlp.urls) == 1 and ytt.ids == [VID]  # info + list are per-video, shared across languages


@pytest.mark.anyio
async def test_errors_are_not_cached() -> None:
    dlp = FakeDlp(fail_first=1)
    mcp, ctx, _ = _setup(dlp)
    with pytest.raises(ToolError):
        await mcp.call_tool("get_video_info", {"url": VID}, ctx)
    res = await mcp.call_tool("get_video_info", {"url": VID}, ctx)
    assert not res.is_error  # type: ignore[union-attr]
    assert len(dlp.urls) == 2


@pytest.mark.anyio
async def test_cache_is_per_app_context() -> None:
    dlp = FakeDlp()
    mcp, ctx1, _ = _setup(dlp)
    _, ctx2, _ = _setup(dlp)
    await mcp.call_tool("get_video_info", {"url": VID}, ctx1)
    await mcp.call_tool("get_video_info", {"url": VID}, ctx2)
    assert len(dlp.urls) == 2


@pytest.mark.anyio
async def test_ttl_zero_context_never_caches() -> None:
    dlp = FakeDlp()
    mcp, ctx, _ = _setup(dlp, cache=new_cache(ttl=0, max_bytes=1024))
    await mcp.call_tool("get_video_info", {"url": VID}, ctx)
    await mcp.call_tool("get_video_info", {"url": VID}, ctx)
    assert len(dlp.urls) == 2


def _info(description: str) -> VideoInfo:
    return VideoInfo(
        title="t", description=description, uploader="u", upload_date=datetime(2024, 1, 2, tzinfo=UTC), duration="5s"
    )


@pytest.mark.anyio
async def test_server_cache_options_reach_lifespan() -> None:
    mcp = server(cache_ttl=0)
    async with mcp.settings.lifespan(mcp) as app:  # type: ignore
        app.cache.put(("info", VID), _info("d"))
        assert app.cache.get(("info", VID)) is None  # ttl 0 disables
    mcp = server(cache_max_bytes=1024)
    async with mcp.settings.lifespan(mcp) as app:  # type: ignore
        app.cache.put(("info", "small"), _info("d"))
        app.cache.put(("info", "big"), _info("x" * 2000))
        assert app.cache.get(("info", "small")) is not None
        assert app.cache.get(("info", "big")) is None  # larger than the byte budget


def test_server_rejects_out_of_range_cache_options() -> None:
    with pytest.raises(ValueError):
        server(cache_ttl=-1)
    with pytest.raises(ValueError):
        server(cache_max_bytes=-1)
    with pytest.raises(ValueError):
        server(cache_ttl=10**9)


@pytest.mark.anyio
async def test_equivalent_valid_spellings_hit_upstream_once() -> None:
    dlp = FakeDlp()
    mcp, ctx, _ = _setup(dlp)
    await mcp.call_tool("get_video_info", {"url": f"https://www.youtube.com/watch?v={VID}"}, ctx)
    await mcp.call_tool("get_video_info", {"url": f"https://www.youtube.com/watch?v={VID}&t=42s"}, ctx)
    assert len(dlp.urls) == 1


@pytest.mark.anyio
async def test_budget_is_total_across_entry_kinds() -> None:
    dlp = FakeDlp()
    mcp, ctx, _ = _setup(dlp, cache=new_cache(ttl=60, max_bytes=2000))
    cache = ctx.request_context.lifespan_context.cache
    for i in range(12):
        vid = f"aaaaaaaaa{i:02d}"
        await mcp.call_tool("get_video_info", {"url": vid}, ctx)
        await mcp.call_tool("get_transcript", {"url": vid}, ctx)
        assert cache.stats.bytes <= 2000
    assert 0 < cache.stats.entries < 12 * 3  # entries of both kinds were evicted to stay in budget


@pytest.mark.parametrize("value", ["nan", "inf", "-inf", "-1", "86401"])
def test_cli_rejects_bad_cache_ttl_as_usage_error(value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from click.testing import CliRunner

    from mcp_youtube_transcript import cli

    started: list[bool] = []
    monkeypatch.setattr(cli, "server", lambda *a, **k: started.append(True))
    res = CliRunner().invoke(cli.main, ["--cache-ttl", value])
    assert res.exit_code == 2, res.output
    assert started == []
