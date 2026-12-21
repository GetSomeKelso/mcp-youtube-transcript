#  test_mcp.py
#
#  Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
import os
from collections.abc import AsyncGenerator

import pytest
from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.types import CallToolResult, TextContent

from mcp_youtube_transcript.untrusted import Envelope

# Network/cassette tests: deselected by default (`addopts = -m 'not live'`); run with `pytest -m live`.
pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
async def mcp_client_session() -> AsyncGenerator[ClientSession, None]:
    params = StdioServerParameters(command="uv", args=["run", "mcp-youtube-transcript", "--response-limit", "-1"])
    async with stdio_client(params) as streams, ClientSession(streams[0], streams[1]) as session:
        await session.initialize()
        yield session


@pytest.fixture(scope="module")
async def mcp_client_session_with_response_limit() -> AsyncGenerator[ClientSession, None]:
    params = StdioServerParameters(command="uv", args=["run", "mcp-youtube-transcript", "--response-limit", "3000"])
    async with stdio_client(params) as streams, ClientSession(streams[0], streams[1]) as session:
        await session.initialize()
        yield session


def envelope(res: CallToolResult) -> Envelope:
    """Smoke check shared by the live tests: not an error, delimited text, structured envelope with provenance."""
    assert not res.is_error
    assert isinstance(res.content[0], TextContent)
    assert "<<<UNTRUSTED_" in res.content[0].text
    assert res.structured_content is not None
    env = Envelope.model_validate(res.structured_content)
    assert env.provenance.video_id
    return env


SKIP_CI = pytest.mark.skipif(os.getenv("CI") == "true", reason="Skipping this test on CI")


@pytest.mark.anyio
async def test_list_tools(mcp_client_session: ClientSession) -> None:
    res = await mcp_client_session.list_tools()
    names = {tool.name for tool in res.tools}
    assert {"get_transcript", "get_timed_transcript", "get_video_info", "search_transcript"} <= names


@SKIP_CI
@pytest.mark.default_cassette("LPZh9BOjkQs.yaml")
@pytest.mark.vcr
@pytest.mark.anyio
@pytest.mark.parametrize("tool", ["get_transcript", "get_timed_transcript"])
@pytest.mark.parametrize("url", ["https://www.youtube.com/watch?v=LPZh9BOjkQs", "https://youtu.be/LPZh9BOjkQs"])
async def test_transcripts(mcp_client_session: ClientSession, tool: str, url: str) -> None:
    env = envelope(await mcp_client_session.call_tool(tool, arguments={"url": url}))
    assert env.provenance.video_id == "LPZh9BOjkQs" and env.content


@SKIP_CI
@pytest.mark.default_cassette("WjAXZkQSE2U.yaml")
@pytest.mark.vcr
@pytest.mark.anyio
async def test_get_transcript_with_language(mcp_client_session: ClientSession) -> None:
    res = await mcp_client_session.call_tool(
        "get_transcript", arguments={"url": "https://www.youtube.com/watch?v=WjAXZkQSE2U", "lang": "ja"}
    )
    assert envelope(res).provenance.language == "ja"


@SKIP_CI
@pytest.mark.default_cassette("LPZh9BOjkQs.yaml")
@pytest.mark.vcr
@pytest.mark.anyio
async def test_get_transcript_fallback_language(mcp_client_session: ClientSession) -> None:
    res = await mcp_client_session.call_tool(
        "get_transcript", arguments={"url": "https://www.youtube.com/watch?v=LPZh9BOjkQs", "lang": "zzz"}
    )
    envelope(res)


@pytest.mark.anyio
@pytest.mark.parametrize("tool", ["get_transcript", "get_timed_transcript"])
async def test_invalid_url(mcp_client_session: ClientSession, tool: str) -> None:
    res = await mcp_client_session.call_tool(tool, arguments={"url": "https://www.youtube.com/watch?vv=abcdefg"})
    assert res.is_error


@SKIP_CI
@pytest.mark.default_cassette("error.yaml")
@pytest.mark.vcr
@pytest.mark.anyio
@pytest.mark.parametrize("tool", ["get_transcript", "get_timed_transcript"])
async def test_not_found(mcp_client_session: ClientSession, tool: str) -> None:
    res = await mcp_client_session.call_tool(tool, arguments={"url": "https://www.youtube.com/watch?v=a"})
    assert res.is_error


@SKIP_CI
@pytest.mark.default_cassette("LPZh9BOjkQs.yaml")
@pytest.mark.vcr
@pytest.mark.anyio
@pytest.mark.parametrize("tool", ["get_transcript", "get_timed_transcript"])
async def test_response_limit_paginates_to_completion(
    mcp_client_session_with_response_limit: ClientSession, tool: str
) -> None:
    cursor = None
    for _ in range(1000):
        res = await mcp_client_session_with_response_limit.call_tool(
            tool, arguments={"url": "https://www.youtube.com/watch?v=LPZh9BOjkQs", "next_cursor": cursor}
        )
        env = envelope(res)
        if env.next_cursor is None:
            return
        assert cursor is None or env.next_cursor > cursor
        cursor = env.next_cursor
    pytest.fail("pagination did not terminate")


@SKIP_CI
@pytest.mark.default_cassette("LPZh9BOjkQs.yaml")
@pytest.mark.vcr
@pytest.mark.anyio
async def test_search_transcript(mcp_client_session: ClientSession) -> None:
    res = await mcp_client_session.call_tool(
        "search_transcript", arguments={"url": "https://www.youtube.com/watch?v=LPZh9BOjkQs", "query": "the"}
    )
    envelope(res)


@SKIP_CI
@pytest.mark.anyio
async def test_get_video_info(mcp_client_session: ClientSession) -> None:
    res = await mcp_client_session.call_tool(
        "get_video_info", arguments={"url": "https://www.youtube.com/watch?v=LPZh9BOjkQs"}
    )
    assert envelope(res).video is not None


@SKIP_CI
@pytest.mark.default_cassette("LPZh9BOjkQs.yaml")
@pytest.mark.vcr
@pytest.mark.anyio
@pytest.mark.parametrize("tool", ["get_available_languages", "list_caption_tracks"])
async def test_caption_tracks(mcp_client_session: ClientSession, tool: str) -> None:
    res = await mcp_client_session.call_tool(tool, arguments={"url": "https://www.youtube.com/watch?v=LPZh9BOjkQs"})
    assert envelope(res).tracks is not None
