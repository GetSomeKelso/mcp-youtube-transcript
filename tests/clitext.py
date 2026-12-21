#  clitext.py
#
#  Copyright (c) 2026 GetSomeKelso; derived from work Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Normalise rich-click output so assertions do not depend on colour, width or panel borders."""

from __future__ import annotations

import re

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_BOX = re.compile(r"[\u2500-\u257f]")  # box-drawing block: panel borders in every rich box style

# Deterministic rendering for CliRunner env (rich-click honours these).
PLAIN_ENV: dict[str, str | None] = {"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "200"}


def flat_output(output: str) -> str:
    """Strip ANSI escapes and panel borders, then collapse all whitespace to single spaces."""
    return re.sub(r"\s+", " ", _BOX.sub(" ", _ANSI.sub("", output))).strip()
