#  test_allowlist.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""D4: the registered tools are exactly the allowlist, all annotated read-only (spec: tasks/todo.md P5)."""

from __future__ import annotations

import pytest

from mcp_youtube_transcript import server

ALLOWLIST = {
    "get_transcript",
    "get_timed_transcript",
    "search_transcript",
    "get_video_info",
    "list_caption_tracks",
    "get_available_languages",
}
ALLOWED_PARAMS = {
    "url",
    "lang",
    "next_cursor",
    "token_budget",
    "query",
    "regex",
    "context_lines",
    "max_matches",
}
FORBIDDEN_PARAM_WORDS = ("path", "file", "command", "cmd", "exec", "uri", "host", "proxy")


@pytest.mark.anyio
async def test_registered_tools_equal_allowlist() -> None:
    assert {t.name for t in await server().list_tools()} == ALLOWLIST


@pytest.mark.anyio
async def test_every_tool_is_annotated_read_only_and_titled() -> None:
    for t in await server().list_tools():
        a = t.annotations
        assert a is not None, t.name
        assert a.read_only_hint is True, t.name
        assert a.destructive_hint is False, t.name
        assert a.idempotent_hint is True, t.name
        assert a.open_world_hint is True, t.name
        assert t.title and t.title.strip(), t.name
        assert t.description and "UNTRUSTED" in t.description, t.name


@pytest.mark.anyio
async def test_input_schemas_expose_no_path_file_or_command_parameters() -> None:
    for t in await server().list_tools():
        props = set(t.input_schema.get("properties", {}))
        assert props <= ALLOWED_PARAMS, (t.name, props - ALLOWED_PARAMS)
        assert "url" in props, t.name
        for name in props:
            assert not any(w in name.lower() for w in FORBIDDEN_PARAM_WORDS), (t.name, name)
