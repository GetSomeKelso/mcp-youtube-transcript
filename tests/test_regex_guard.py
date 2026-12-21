#  test_regex_guard.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Regex mode of `search_transcript` runs on the NFA matcher, never `re` (spec: P5 NFA design). Offline."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from mcp_youtube_transcript import REGEX_TEXT_CAP, _build_matcher
from mcp_youtube_transcript.nfa import compile_pattern

SUPPORTED_TAIL = "supported: literals . [] \\d\\w\\s\\b ^ $ () (?:) | * + ? {m,n}"
UNSUPPORTED = [
    ("(?x)a", "(?x", 0),
    ("(?#c)a", "(?#", 0),
    ("(?=a)", "(?=", 0),
    ("(?!a)", "(?!", 0),
    ("(?<=a)b", "(?<", 0),
    ("(a)\\1", "\\\\1", 3),
    ("(?i)a", "(?i", 0),
    ("\\p{L}", "\\\\p", 0),
]
ADVERSARIAL = [
    "(a+)+$",
    "(a|a)*b",
    "(a*)*b",
    "(\\w+\\s?)*!",
    "(a|aa)+$",
    "(a{1,3}){1,3}",
    "\\w*\\w*\\w*x",
    "(?:x+y?)*z",
]
LINES = [
    "a" * REGEX_TEXT_CAP,
    "ab" * (REGEX_TEXT_CAP // 2),
    "a " * (REGEX_TEXT_CAP // 2),
    "aaab " * (REGEX_TEXT_CAP // 5),
    "1a" * (REGEX_TEXT_CAP // 2),
]


@pytest.mark.parametrize(("pattern", "tok", "pos"), UNSUPPORTED)
def test_unsupported_constructs_rejected_with_specific_message(pattern: str, tok: str, pos: int) -> None:
    with pytest.raises(ToolError) as info:
        _build_matcher(pattern, True)
    assert str(info.value) == f"regex: unsupported construct '{tok}' at position {pos}; {SUPPORTED_TAIL}"


def test_plain_mode_never_compiles_the_pattern() -> None:
    assert _build_matcher("(a+)+$", False)("x(a+)+$y")
    assert not _build_matcher("(?x", False)("anything")


@pytest.mark.parametrize("pattern", ADVERSARIAL)
def test_adversarial_patterns_are_linear(pattern: str) -> None:
    match = _build_matcher(pattern, True)
    worst = 0.0
    for line in LINES:
        started = time.perf_counter()
        match(line)
        worst = max(worst, time.perf_counter() - started)
    assert worst < 0.5, f"{pattern!r} took {worst:.3f}s"


def test_text_cap_is_150_and_applied() -> None:
    assert REGEX_TEXT_CAP == 150
    match = _build_matcher("needle", True)
    assert not match("a" * REGEX_TEXT_CAP + "needle")
    assert match("a" * (REGEX_TEXT_CAP - 6) + "needle")


def test_error_message_is_sanitized_and_bounded() -> None:
    with pytest.raises(ToolError) as info:
        _build_matcher("a\u202e\x07\\\u200b", True)
    msg = str(info.value)
    assert "\u202e" not in msg and "\x07" not in msg and "\u200b" not in msg and len(msg) < 300


def test_nfa_module_does_not_use_re() -> None:
    import mcp_youtube_transcript.nfa as nfa_mod

    src = Path(nfa_mod.__file__).read_text(encoding="utf-8")
    assert "import re" not in src and "re._parser" not in src and "sre_parse" not in src
    assert compile_pattern("a").search("A")
