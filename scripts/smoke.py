"""Spawn the server over stdio, run initialize + tools/list, assert allowlist and annotations.

Usage: uv run --frozen python scripts/smoke.py   (offline: makes no YouTube request)
"""

from __future__ import annotations

import sys

import anyio
from mcp import ClientSession, StdioServerParameters, stdio_client

ALLOWLIST = {
    "get_transcript",
    "get_timed_transcript",
    "search_transcript",
    "get_video_info",
    "list_caption_tracks",
    "get_available_languages",
}


async def run() -> list[str]:
    params = StdioServerParameters(command=sys.executable, args=["-m", "mcp_youtube_transcript"])
    problems: list[str] = []
    async with stdio_client(params) as streams, ClientSession(streams[0], streams[1]) as session:
        init = await session.initialize()
        print(f"initialize: server={init.server_info.name!r} protocol={init.protocol_version}")
        tools = (await session.list_tools()).tools
        names = {t.name for t in tools}
        print(f"tools/list: {sorted(names)}")
        if names != ALLOWLIST:
            problems.append(f"tool set mismatch: extra={sorted(names - ALLOWLIST)} missing={sorted(ALLOWLIST - names)}")
        for t in tools:
            a = t.annotations
            if a is None:
                problems.append(f"{t.name}: no annotations")
                continue
            if a.read_only_hint is not True:
                problems.append(f"{t.name}: readOnlyHint != true")
            if a.destructive_hint is not False:
                problems.append(f"{t.name}: destructiveHint != false")
            if a.open_world_hint is not True:
                problems.append(f"{t.name}: openWorldHint != true")
    return problems


def main() -> int:
    problems = anyio.run(run)
    for p in problems:
        print(f"FAIL: {p}", file=sys.stderr)
    if problems:
        return 1
    print("smoke: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
