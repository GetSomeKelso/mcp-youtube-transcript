#  test_wiring.py
#
#  Copyright (c) 2026 GetSomeKelso; derived from work Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Offline tests proving every tool validates input and yt-dlp only sees the canonical URL."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

import mcp_youtube_transcript as pkg
from mcp_youtube_transcript import AppContext, server

VID = "dQw4w9WgXcQ"
CANONICAL = f"https://www.youtube.com/watch?v={VID}"
ALL_TOOLS = ["get_transcript", "get_timed_transcript", "get_video_info", "get_available_languages"]
PAGED_TOOLS = ["get_transcript", "get_timed_transcript"]
BAD_URL = f"https://evil.com/watch?v={VID}"


class FakeDlp:
    def __init__(self) -> None:
        self.urls: list[str] = []

    def extract_info(self, url: str, download: bool = False) -> dict[str, Any]:
        self.urls.append(url)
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
        snippet = SimpleNamespace(text="hello", start=0.0, duration=1.0)
        return SimpleNamespace(snippets=[snippet])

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


@pytest.fixture(autouse=True)
def _clear_caches() -> Iterator[None]:
    for fn in (pkg._get_transcript_list, pkg._get_transcript_snippets, pkg._get_video_info):
        fn.cache_clear()
    yield
    for fn in (pkg._get_transcript_list, pkg._get_transcript_snippets, pkg._get_video_info):
        fn.cache_clear()


@pytest.fixture
def stubs() -> tuple[MCPServer, Context[Any, Any], FakeDlp, FakeYtt]:
    mcp = server()
    dlp, ytt = FakeDlp(), FakeYtt()
    app = AppContext(ytt_api=ytt, dlp=dlp)  # type: ignore[arg-type]
    ctx: Context[Any, Any] = Context(request_context=SimpleNamespace(lifespan_context=app), mcp_server=mcp)  # type: ignore[arg-type]
    return mcp, ctx, dlp, ytt


@pytest.mark.anyio
@pytest.mark.parametrize("tool", PAGED_TOOLS)
async def test_next_cursor_schema_has_minimum_zero(tool: str) -> None:
    tools = {t.name: t for t in await server().list_tools()}
    assert tools[tool].input_schema["properties"]["next_cursor"]["anyOf"][0]["minimum"] == 0


@pytest.mark.anyio
@pytest.mark.parametrize("tool", PAGED_TOOLS)
async def test_negative_cursor_rejected(
    tool: str, stubs: tuple[MCPServer, Context[Any, Any], FakeDlp, FakeYtt]
) -> None:
    mcp, ctx, dlp, ytt = stubs
    with pytest.raises(ToolError):
        await mcp.call_tool(tool, {"url": CANONICAL, "next_cursor": -1}, ctx)
    assert dlp.urls == [] and ytt.ids == []


@pytest.mark.anyio
@pytest.mark.parametrize("tool", ALL_TOOLS)
async def test_bad_url_rejected_before_upstream(
    tool: str, stubs: tuple[MCPServer, Context[Any, Any], FakeDlp, FakeYtt]
) -> None:
    mcp, ctx, dlp, ytt = stubs
    with pytest.raises(ToolError):
        await mcp.call_tool(tool, {"url": BAD_URL}, ctx)
    assert dlp.urls == [] and ytt.ids == []


@pytest.mark.anyio
@pytest.mark.parametrize("tool", PAGED_TOOLS)
async def test_bad_lang_rejected_before_upstream(
    tool: str, stubs: tuple[MCPServer, Context[Any, Any], FakeDlp, FakeYtt]
) -> None:
    mcp, ctx, dlp, ytt = stubs
    with pytest.raises(ToolError):
        await mcp.call_tool(tool, {"url": CANONICAL, "lang": "en\n"}, ctx)
    assert dlp.urls == [] and ytt.ids == []


@pytest.mark.anyio
@pytest.mark.parametrize("tool", ALL_TOOLS)
@pytest.mark.parametrize("url", [f"https://youtu.be/{VID}?si=x", f"https://m.youtube.com/shorts/{VID}", VID])
async def test_upstream_receives_only_canonical(
    tool: str, url: str, stubs: tuple[MCPServer, Context[Any, Any], FakeDlp, FakeYtt]
) -> None:
    mcp, ctx, dlp, ytt = stubs
    res = await mcp.call_tool(tool, {"url": url}, ctx)
    assert not res.is_error  # type: ignore[union-attr]
    assert set(dlp.urls) <= {CANONICAL}
    assert set(ytt.ids) == {VID} or tool == "get_video_info"
    if tool != "get_available_languages":
        assert dlp.urls == [CANONICAL]
    if tool != "get_video_info":
        assert ytt.ids == [VID]
