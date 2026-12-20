#  test_secrets.py
#
#  Copyright (c) 2026 GetSomeKelso; derived from work Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Secret handling: redaction, env-only credentials, URL-encoding (spec: tasks/todo.md P2, D2, D3)."""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from urllib.parse import unquote, urlsplit

import pytest
from click.testing import CliRunner
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from yt_dlp.utils import DownloadError

import mcp_youtube_transcript as pkg
from mcp_youtube_transcript import AppContext, cli, server
from mcp_youtube_transcript.net import (
    RedactingFormatter,
    SafeWebshareProxyConfig,
    clear_secrets,
    proxy_url,
    redact,
    register_secret,
)

PW = "p@ss:word"


@pytest.fixture(autouse=True)
def _isolation() -> Iterator[None]:
    clear_secrets()
    for fn in (pkg._get_transcript_list, pkg._get_transcript_snippets, pkg._get_video_info):
        fn.cache_clear()
    yield
    clear_secrets()
    for fn in (pkg._get_transcript_list, pkg._get_transcript_snippets, pkg._get_video_info):
        fn.cache_clear()


# --- redact ---------------------------------------------------------------------------------------


def test_redact_masks_url_userinfo() -> None:
    out = redact("failed via http://user:hunter2@proxy.example:8080/x and https://tok@h/")
    assert "hunter2" not in out and "user" not in out and "tok@" not in out
    assert "http://***@proxy.example:8080/x" in out
    assert "https://***@h/" in out


def test_redact_leaves_plain_text_alone() -> None:
    assert redact("HTTP Error 429 at https://www.youtube.com/watch?v=x") == (
        "HTTP Error 429 at https://www.youtube.com/watch?v=x"
    )


def test_redact_masks_registered_secrets_raw_and_encoded() -> None:
    register_secret(PW)
    out = redact(f"raw {PW} enc p%40ss%3Aword end")
    assert "p@ss" not in out and "p%40ss" not in out
    assert out.count("***") == 2


def test_redact_ignores_empty_secret() -> None:
    register_secret("")
    assert redact("abc") == "abc"


def test_redacting_formatter_masks_message_and_traceback() -> None:
    register_secret("s3cr3t")
    try:
        raise RuntimeError("boom s3cr3t http://u:v@h/")
    except RuntimeError:
        rec = logging.LogRecord("n", logging.ERROR, "f", 1, "msg %s", ("s3cr3t",), sys.exc_info())
    text = RedactingFormatter("%(message)s").format(rec)
    assert "s3cr3t" not in text and "u:v" not in text


# --- encoding -------------------------------------------------------------------------------------


def test_proxy_url_percent_encodes_userinfo() -> None:
    url = proxy_url("http://p.example:80", "us:er", PW)
    assert url == "http://us%3Aer:p%40ss%3Aword@p.example:80"
    parts = urlsplit(url)
    assert parts.hostname == "p.example" and parts.port == 80
    assert unquote(parts.password or "") == PW and unquote(parts.username or "") == "us:er"


def test_webshare_config_encodes_special_characters() -> None:
    cfg = SafeWebshareProxyConfig("user", PW)
    parts = urlsplit(cfg.url)
    assert parts.hostname == "p.webshare.io"
    assert unquote(parts.password or "") == PW
    assert "p@ss" not in cfg.url
    assert cfg.to_requests_dict()["https"] == cfg.url


@pytest.mark.anyio
async def test_lifespan_passes_encoded_webshare_url_to_ytdlp() -> None:
    mcp = server(webshare_proxy_username="user", webshare_proxy_password=PW)
    async with mcp.settings.lifespan(mcp) as app:  # type: ignore
        proxy = app.dlp.params["proxy"]
        assert unquote(urlsplit(proxy).password or "") == PW
        assert PW not in proxy


@pytest.mark.anyio
async def test_lifespan_registers_secrets_for_redaction() -> None:
    mcp = server(webshare_proxy_username="user", webshare_proxy_password=PW)
    async with mcp.settings.lifespan(mcp) as _app:  # type: ignore
        assert PW not in redact(f"oops {PW}")


# --- ToolError scrubbing ---------------------------------------------------------------------------


class _Dlp:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def extract_info(self, url: str, download: bool = False) -> dict[str, Any]:
        raise self.error


@pytest.mark.anyio
async def test_toolerror_from_upstream_is_redacted_and_truncated() -> None:
    register_secret("sekret")
    msg = "ERROR: proxy http://user:sekret@proxy.example:80 refused sekret " + "A" * 1000
    mcp = server()
    app = AppContext(ytt_api=None, dlp=_Dlp(DownloadError(msg)))  # type: ignore[arg-type]
    ctx: Context[Any, Any] = Context(request_context=SimpleNamespace(lifespan_context=app), mcp_server=mcp)  # type: ignore[arg-type]
    with pytest.raises(ToolError) as exc:
        await mcp.call_tool("get_video_info", {"url": "dQw4w9WgXcQ"}, ctx)
    text = str(exc.value)
    assert "sekret" not in text and "user:" not in text
    assert len(text) <= 400  # 300-char body plus the framework's tool-name prefix


# --- CLI ------------------------------------------------------------------------------------------

CLEAN_ENV: dict[str, str | None] = {
    k: None
    for k in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "WEBSHARE_PROXY_USERNAME",
        "WEBSHARE_PROXY_PASSWORD",
        "SCRAPINGANT_API_TOKEN",
        "YTT_CA_BUNDLE",
    )
}


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    def fake_server(*args: Any, **kwargs: Any) -> Any:
        seen["args"], seen["kwargs"] = args, kwargs
        return SimpleNamespace(run=lambda: None)

    monkeypatch.setattr(cli, "server", fake_server)
    return seen


def _run(args: list[str], env: dict[str, str | None] | None = None) -> Any:
    return CliRunner().invoke(cli.main, args, env={**CLEAN_ENV, **(env or {})})


def _flat(output: str) -> str:
    return re.sub(r"[\s│╭╮╰╯─]+", " ", output)


@pytest.mark.parametrize(
    ("flag", "var"),
    [
        ("--webshare-proxy-password", "WEBSHARE_PROXY_PASSWORD"),
        ("--webshare-proxy-username", "WEBSHARE_PROXY_USERNAME"),
        ("--scrapingant-api-token", "SCRAPINGANT_API_TOKEN"),
    ],
)
def test_removed_secret_flags_error_with_guidance(captured: dict[str, Any], flag: str, var: str) -> None:
    res = _run([flag, "topsecret"])
    assert res.exit_code != 0
    assert "kwargs" not in captured
    out = _flat(res.output)
    assert f"use env var {var}" in out or (var == "SCRAPINGANT_API_TOKEN" and "ScrapingAnt removed" in out)
    assert "topsecret" not in out


@pytest.mark.parametrize("flag", ["--http-proxy", "--https-proxy"])
def test_proxy_flag_with_userinfo_rejected(captured: dict[str, Any], flag: str) -> None:
    res = _run([flag, "http://user:pw@proxy.example:8080"])
    assert res.exit_code != 0
    assert "kwargs" not in captured
    assert "pw@" not in res.output and "user:pw" not in res.output
    assert "HTTP_PROXY" in _flat(res.output) or "HTTPS_PROXY" in _flat(res.output)


def test_proxy_flag_without_userinfo_allowed(captured: dict[str, Any]) -> None:
    res = _run(["--http-proxy", "http://proxy.example:8080"])
    assert res.exit_code == 0, res.output
    assert captured["kwargs"]["http_proxy"] == "http://proxy.example:8080"


def test_proxy_env_with_userinfo_allowed(captured: dict[str, Any]) -> None:
    res = _run([], {"HTTPS_PROXY": "http://user:pw@proxy.example:8080"})
    assert res.exit_code == 0, res.output
    assert captured["kwargs"]["https_proxy"] == "http://user:pw@proxy.example:8080"


def test_webshare_credentials_come_from_env(captured: dict[str, Any]) -> None:
    res = _run([], {"WEBSHARE_PROXY_USERNAME": "u", "WEBSHARE_PROXY_PASSWORD": PW})
    assert res.exit_code == 0, res.output
    assert captured["kwargs"]["webshare_proxy_username"] == "u"
    assert captured["kwargs"]["webshare_proxy_password"] == PW


def test_ca_bundle_flag_and_env(captured: dict[str, Any], tmp_path: Any) -> None:
    bundle = tmp_path / "ca.pem"
    bundle.write_text("x")
    assert _run(["--ca-bundle", str(bundle)]).exit_code == 0
    assert captured["kwargs"]["ca_bundle"] == str(bundle)
    captured.clear()
    assert _run([], {"YTT_CA_BUNDLE": str(bundle)}).exit_code == 0
    assert captured["kwargs"]["ca_bundle"] == str(bundle)


def test_ca_bundle_missing_file_errors(captured: dict[str, Any], tmp_path: Any) -> None:
    res = _run(["--ca-bundle", str(tmp_path / "nope.pem")])
    assert res.exit_code != 0
    assert "kwargs" not in captured


# --- F3: short secrets must not shred ordinary text ---------------------------------------------------


def test_short_secrets_are_not_registered() -> None:
    register_secret("u")
    register_secret("12345")
    assert redact("YouTube u 12345") == "YouTube u 12345"


def test_six_char_secret_is_registered() -> None:
    register_secret("abcdef")
    assert redact("x abcdef y") == "x *** y"


@pytest.mark.anyio
async def test_short_username_is_not_redacted_in_logs() -> None:
    mcp = server(webshare_proxy_username="u", webshare_proxy_password=PW)
    async with mcp.settings.lifespan(mcp) as _app:  # type: ignore
        assert redact("YouTube") == "YouTube"
        assert PW not in redact(PW)
        assert redact("http://u:x@h/") == "http://***@h/"
