#  test_clitext.py
#
#  Copyright (c) 2026 GetSomeKelso; derived from work Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""The CLI-output normaliser must survive the coloured, wrapped panel seen in CI (GitHub Actions)."""

from __future__ import annotations

from .clitext import flat_output

CI_PANEL = (
    " \x1b[33mUsage:\x1b[0m main [OPTIONS]\n"
    "\x1b[31m\u256d\u2500 Error \u2500\u2500\u256e\x1b[0m\n"
    "\x1b[31m\u2502\x1b[0m --webshare-proxy-password was removed because command-line \x1b[31m\u2502\x1b[0m\n"
    "\x1b[31m\u2502\x1b[0m secrets leak; use \x1b[31m \x1b[0m \x1b[31m \x1b[0m env var \x1b[31m\u2502\x1b[0m\n"
    "\x1b[31m\u2502\x1b[0m WEBSHARE_PROXY_PASSWORD. \x1b[31m\u2502\x1b[0m\n"
    "\u250c\u2500\u2500\u2510 \u2514\u2500\u2500\u2518\n"
)


def test_flat_output_survives_ci_colour_and_panel_wrapping() -> None:
    out = flat_output(CI_PANEL)
    assert "use env var WEBSHARE_PROXY_PASSWORD." in out
    assert "\x1b" not in out and "\u2502" not in out and "\u250c" not in out and "  " not in out
