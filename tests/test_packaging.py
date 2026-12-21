#  test_packaging.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""P7: manifest/CLI consistency, empty-string = unset, and bundle-content assertions."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from mcp_youtube_transcript import cli

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
ALLOWLIST = {
    "get_transcript",
    "get_timed_transcript",
    "search_transcript",
    "get_video_info",
    "list_caption_tracks",
    "get_available_languages",
}


def test_manifest_tools_equal_allowlist() -> None:
    assert {t["name"] for t in MANIFEST["tools"]} == ALLOWLIST


def test_manifest_has_no_scrapingant_and_no_email() -> None:
    text = (ROOT / "manifest.json").read_text(encoding="utf-8").lower()
    assert "scrapingant" not in text
    assert "@" not in re.sub(r"https?://[^\s\"]*", "", text).replace("@anthropic-ai", "")
    assert "GetSomeKelso" in MANIFEST["author"]["name"]
    assert "jkawamoto/mcp-youtube-transcript" in MANIFEST["description"]


def test_manifest_launches_frozen_and_webshare_is_sensitive() -> None:
    args = MANIFEST["server"]["mcp_config"]["args"]
    assert args[:4] == ["run", "--frozen", "--directory", "${__dirname}"]
    uc = MANIFEST["user_config"]
    assert uc["webshare_proxy_username"]["sensitive"] is True  # identifies a paid account
    assert uc["webshare_proxy_password"]["sensitive"] is True
    assert uc["http_proxy"]["sensitive"] is True  # proxy URLs can carry credentials
    assert uc["https_proxy"]["sensitive"] is True
    assert uc["ca_bundle"]["type"] == "file"


def test_manifest_env_refs_resolve_to_user_config_and_cli_envvars() -> None:
    env = MANIFEST["server"]["mcp_config"]["env"]
    for ref in env.values():
        key = re.fullmatch(r"\$\{user_config\.(\w+)\}", ref)
        assert key and key.group(1) in MANIFEST["user_config"], ref
    cli_envvars = {str(p.envvar) for p in cli.main.params if getattr(p, "envvar", None)}
    cli_envvars |= {"WEBSHARE_PROXY_USERNAME", "WEBSHARE_PROXY_PASSWORD"}
    assert set(env) <= cli_envvars


def test_manifest_defaults_match_cli_defaults() -> None:
    uc = MANIFEST["user_config"]
    by_name = {p.name: p for p in cli.main.params}
    for cfg, opt in [
        ("response_limit", "response_limit"),
        ("description_limit", "description_limit"),
        ("cache_ttl", "cache_ttl"),
        ("cache_max_bytes", "cache_max_bytes"),
        ("audit_log_max_bytes", "audit_log_max_bytes"),
    ]:
        assert uc[cfg]["default"] == by_name[opt].default, cfg


def test_empty_env_values_mean_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    """mcpb substitutes unset optional user_config as ''; that must never reach the server as a value."""
    seen: dict[str, Any] = {}

    def fake(*_a: Any, **k: Any) -> Any:
        seen.update(k)
        return SimpleNamespace(run=lambda: None)

    monkeypatch.setattr(cli, "server", fake)
    env = {
        "WEBSHARE_PROXY_USERNAME": "",
        "WEBSHARE_PROXY_PASSWORD": "",
        "HTTP_PROXY": "",
        "HTTPS_PROXY": "",
        "YTT_CA_BUNDLE": "",
        "YTT_AUDIT_LOG": "",
        "YTT_CACHE_TTL": "",
        "YTT_CACHE_MAX_BYTES": "",
        "YTT_DESCRIPTION_LIMIT": "",
        "YTT_AUDIT_LOG_MAX_BYTES": "",
    }
    res = CliRunner().invoke(cli.main, [], env=env)
    assert res.exit_code == 0, res.output
    assert seen["ca_bundle"] is None
    assert seen["audit_log"] is None
    assert not seen["http_proxy"] and not seen["https_proxy"]
    assert not seen["webshare_proxy_username"] and not seen["webshare_proxy_password"]
    assert seen["cache_ttl"] == 600.0
    assert seen["description_limit"] == 2000


def _check_mcpb() -> Any:
    spec = importlib.util.spec_from_file_location("check_mcpb", ROOT / "scripts" / "check_mcpb.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GOOD = ["uv.lock", "pyproject.toml", "manifest.json", "LICENSE", "src/mcp_youtube_transcript/cli.py"]


def test_bundle_check_accepts_good_listing() -> None:
    assert _check_mcpb().problems_in(GOOD) == []


@pytest.mark.parametrize("bad", [".tmp/x", ".venv/lib/a.py", "tests/test_a.py", ".env", ".env.local", "server.json"])
def test_bundle_check_rejects_forbidden(bad: str) -> None:
    assert _check_mcpb().problems_in([*GOOD, bad])


def test_bundle_check_requires_lockfile() -> None:
    assert _check_mcpb().problems_in([n for n in GOOD if n != "uv.lock"]) == ["missing uv.lock"]


def test_no_server_json_or_scrapingant_in_packaging_files() -> None:
    assert not (ROOT / "server.json").exists()
    assert "server.json" not in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["mcp.json", "claude_desktop_config.json"])
def test_examples_carry_no_proxy_placeholders(name: str) -> None:
    """A copied placeholder would become a live non-empty env value and configure a bogus proxy."""
    text = (ROOT / "examples" / name).read_text(encoding="utf-8")
    config = json.loads(text)
    assert "env" not in config["mcpServers"]["ytt"]
    assert "WEBSHARE" not in text.upper()
    assert "OPTIONAL_" not in text


def test_readme_ja_is_gone_and_unreferenced() -> None:
    assert not (ROOT / "README.ja.md").exists()
    for name in ("README.md", "SECURITY.md", ".mcpbignore", ".dockerignore", "pyproject.toml", "Dockerfile"):
        assert "README.ja" not in (ROOT / name).read_text(encoding="utf-8"), name


def test_version_flag_reports_this_package_not_rich_click() -> None:
    res = CliRunner().invoke(cli.main, ["--version"])
    assert res.exit_code == 0, res.output
    assert importlib.metadata.version("mcp-youtube-transcript") in res.output
    assert importlib.metadata.version("rich-click") not in res.output.replace(
        importlib.metadata.version("mcp-youtube-transcript"), ""
    )


def test_mcp_server_reports_package_version() -> None:
    from mcp_youtube_transcript import server

    expected = importlib.metadata.version("mcp-youtube-transcript")
    assert expected
    assert server().version == expected
