#  test_net.py
#
#  Copyright (c) 2026 GetSomeKelso; derived from work Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Timeout/size-cap adapter, session construction and CA handling (spec: tasks/todo.md P2)."""

from __future__ import annotations

import io
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from requests.adapters import HTTPAdapter
from urllib3.response import HTTPResponse
from yt_dlp.networking._helper import make_ssl_context
from youtube_transcript_api import YouTubeTranscriptApi
from youtube_transcript_api.proxies import WebshareProxyConfig

from mcp_youtube_transcript import server
from mcp_youtube_transcript.net import (
    DEFAULT_TIMEOUT,
    MAX_RESPONSE_BYTES,
    ResponseTooLargeError,
    TimeoutSizeAdapter,
    build_session,
    harden_session,
)

CAP = MAX_RESPONSE_BYTES


def _fake_send(body: bytes, headers: dict[str, str] | None = None, seen: dict[str, Any] | None = None) -> Any:
    def send(self: HTTPAdapter, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        if seen is not None:
            seen.update(kwargs)
        resp = requests.Response()
        resp.status_code = 200
        resp.url = request.url or ""
        resp.headers.update(headers or {})
        resp.raw = HTTPResponse(body=io.BytesIO(body), preload_content=False, headers=headers or {}, status=200)
        return resp

    return send


def test_constants_match_spec() -> None:
    assert DEFAULT_TIMEOUT == (5, 20)
    assert CAP == 10 * 1024 * 1024


def test_adapter_injects_default_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(HTTPAdapter, "send", _fake_send(b"ok", seen=seen))
    s = requests.Session()
    s.mount("https://", TimeoutSizeAdapter())
    assert s.get("https://example.test/").text == "ok"
    assert seen["timeout"] == (5, 20)


def test_adapter_keeps_explicit_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(HTTPAdapter, "send", _fake_send(b"ok", seen=seen))
    s = requests.Session()
    s.mount("https://", TimeoutSizeAdapter())
    s.get("https://example.test/", timeout=3)
    assert seen["timeout"] == 3


def test_declared_content_length_over_cap_aborts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(HTTPAdapter, "send", _fake_send(b"x", {"Content-Length": str(CAP + 1)}))
    s = requests.Session()
    s.mount("https://", TimeoutSizeAdapter())
    with pytest.raises(ResponseTooLargeError):
        s.get("https://example.test/")


def test_undeclared_stream_over_cap_aborts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(HTTPAdapter, "send", _fake_send(b"x" * (CAP + 1)))
    s = requests.Session()
    s.mount("https://", TimeoutSizeAdapter())
    with pytest.raises(ResponseTooLargeError):
        s.get("https://example.test/").content  # noqa: B018


def test_body_exactly_at_cap_is_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(HTTPAdapter, "send", _fake_send(b"x" * CAP))
    s = requests.Session()
    s.mount("https://", TimeoutSizeAdapter())
    assert len(s.get("https://example.test/").content) == CAP


def test_response_too_large_is_a_request_exception() -> None:
    assert issubclass(ResponseTooLargeError, requests.RequestException)


def test_build_session_verifies_by_default_and_uses_bundle(tmp_path: Path) -> None:
    assert build_session(None).verify is True
    bundle = tmp_path / "ca.pem"
    bundle.write_text("x")
    assert build_session(str(bundle)).verify == str(bundle)


def test_build_session_mounts_timeout_adapters() -> None:
    s = build_session(None)
    assert isinstance(s.get_adapter("https://youtube.com/"), TimeoutSizeAdapter)
    assert isinstance(s.get_adapter("http://youtube.com/"), TimeoutSizeAdapter)


def test_webshare_retry_survives_hardening() -> None:
    s = build_session(None)
    YouTubeTranscriptApi(http_client=s, proxy_config=WebshareProxyConfig("u", "p"))
    # The library has now replaced our adapters with plain ones carrying the Retry policy.
    assert not isinstance(s.get_adapter("https://youtube.com/"), TimeoutSizeAdapter)
    harden_session(s)
    for prefix in ("http://x/", "https://x/"):
        adapter = s.get_adapter(prefix)
        assert isinstance(adapter, TimeoutSizeAdapter)
        assert adapter.max_retries.total == 10
        assert 429 in (adapter.max_retries.status_forcelist or ())


@pytest.mark.anyio
async def test_lifespan_session_has_adapter_with_webshare_retry() -> None:
    mcp = server(webshare_proxy_username="u", webshare_proxy_password="p")
    async with mcp.settings.lifespan(mcp) as app:  # type: ignore
        client = app.ytt_api._fetcher._http_client
        adapter = client.get_adapter("https://youtube.com/")
        assert isinstance(adapter, TimeoutSizeAdapter)
        assert adapter.max_retries.total == 10
        assert client.verify is True


# --- CA bundle: what yt-dlp actually uses ------------------------------------------------------------


def _write_ca(path: Path) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ytt-test-ca")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert


def _subjects(ctx: Any) -> set[str]:
    return {dict(x[0] for x in c["subject"]).get("commonName", "") for c in ctx.get_ca_certs()}


def test_ytdlp_without_hook_does_not_trust_custom_ca(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Baseline: default yt-dlp (certifi) ignores SSL_CERT_FILE, so a hook is really needed."""
    _write_ca(tmp_path / "ca.pem")
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "ca.pem"))
    assert "ytt-test-ca" not in _subjects(make_ssl_context(use_certifi=True))


@pytest.mark.anyio
async def test_ytdlp_trusts_ca_bundle_via_supported_hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    bundle = tmp_path / "ca.pem"
    _write_ca(bundle)
    mcp = server(ca_bundle=str(bundle))
    async with mcp.settings.lifespan(mcp) as app:  # type: ignore
        handler = app.dlp._request_director.handlers["Requests"]
        assert handler.prefer_system_certs is True
        assert handler.verify is True
        assert "ytt-test-ca" in _subjects(handler._make_sslcontext())
        assert app.ytt_api._fetcher._http_client.verify == str(bundle)
    assert "SSL_CERT_FILE" not in os.environ  # restored on shutdown


def test_missing_ca_bundle_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="CA bundle"):
        server(ca_bundle=str(tmp_path / "nope.pem"))


@pytest.mark.anyio
async def test_ytdlp_timeout_and_no_tls_bypass() -> None:
    mcp = server()
    async with mcp.settings.lifespan(mcp) as app:  # type: ignore
        assert app.dlp.params["socket_timeout"] == 20
        assert "no-certifi" not in app.dlp.params.get("compat_opts", ())
