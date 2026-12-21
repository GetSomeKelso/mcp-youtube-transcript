#  cli.py
#
#  Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
import logging
import math
import os
from typing import Any
from urllib.parse import urlsplit

import rich_click as click
from click.core import ParameterSource

from mcp_youtube_transcript import DEFAULT_DESCRIPTION_LIMIT, MAX_DESCRIPTION_LIMIT, server
from mcp_youtube_transcript.audit import DEFAULT_MAX_BYTES, MAX_MAX_BYTES, MIN_MAX_BYTES, AuditLogError
from mcp_youtube_transcript.cache import MAX_CACHE_BYTES, MAX_TTL
from mcp_youtube_transcript.net import RedactingFormatter


def _removed_flag(flag: str, env_var: str | None) -> Any:
    def callback(_ctx: click.Context, _param: click.Parameter, value: str | None) -> None:
        if value is None:
            return
        if env_var is None:
            raise click.UsageError("ScrapingAnt removed: it required disabling TLS verification.")
        raise click.UsageError(f"{flag} was removed because command-line secrets leak; use env var {env_var}.")

    return click.option(
        flag, hidden=True, expose_value=False, is_eager=True, default=None, metavar="SECRET", callback=callback
    )


def _has_userinfo(url: str) -> bool:
    parts = urlsplit(url)
    return parts.username is not None or parts.password is not None or "@" in parts.netloc


def _finite(_ctx: click.Context, _param: click.Parameter, value: float) -> float:
    if not math.isfinite(value):
        raise click.BadParameter("must be a finite number")
    return value


def _check_proxy_flag(ctx: click.Context, param: click.Parameter, value: str | None) -> str | None:
    """Proxy URLs carrying credentials may only come from the environment, never argv."""
    if (
        value
        and param.name
        and ctx.get_parameter_source(param.name) == ParameterSource.COMMANDLINE
        and _has_userinfo(value)
    ):
        env = str(param.envvar)
        raise click.UsageError(f"{param.opts[0]} must not contain credentials; use env var {env} instead.")
    return value


@click.command()
@click.option(
    "--response-limit",
    type=int,
    help="Maximum number of characters each response contains. Set a negative value to disable pagination.",
    default=50000,
)
@_removed_flag("--webshare-proxy-username", "WEBSHARE_PROXY_USERNAME")
@_removed_flag("--webshare-proxy-password", "WEBSHARE_PROXY_PASSWORD")
@_removed_flag("--scrapingant-api-token", None)
@click.option(
    "--http-proxy",
    metavar="URL",
    envvar="HTTP_PROXY",
    callback=_check_proxy_flag,
    help="HTTP proxy server URL (credentials only via the HTTP_PROXY env var).",
)
@click.option(
    "--https-proxy",
    metavar="URL",
    envvar="HTTPS_PROXY",
    callback=_check_proxy_flag,
    help="HTTPS proxy server URL (credentials only via the HTTPS_PROXY env var).",
)
@click.option(
    "--ca-bundle",
    metavar="PATH",
    envvar="YTT_CA_BUNDLE",
    type=click.Path(exists=True, dir_okay=False, readable=True),
    help="PEM file of extra trusted CAs (e.g. a corporate TLS-inspecting proxy). TLS verification always stays on.",
)
@click.option(
    "--cache-ttl",
    type=click.FloatRange(0, MAX_TTL),
    callback=_finite,
    envvar="YTT_CACHE_TTL",
    default=600.0,
    show_default=True,
    help="Seconds a fetched transcript/info stays cached. 0 disables caching.",
)
@click.option(
    "--cache-max-bytes",
    type=click.IntRange(0, MAX_CACHE_BYTES),
    envvar="YTT_CACHE_MAX_BYTES",
    default=8 * 1024 * 1024,
    show_default=True,
    help="Estimated total memory budget across all cached entries, in bytes.",
)
@click.option(
    "--description-limit",
    type=click.IntRange(0, MAX_DESCRIPTION_LIMIT),
    envvar="YTT_DESCRIPTION_LIMIT",
    default=DEFAULT_DESCRIPTION_LIMIT,
    show_default=True,
    help="Maximum characters of a video description returned (truncation is reported). 0 omits descriptions.",
)
@click.option(
    "--audit-log",
    metavar="PATH",
    envvar="YTT_AUDIT_LOG",
    help=(
        "Append one metadata-only JSON line per tool call to PATH (opt-in; never transcript text, URLs or secrets). "
        "This is the only file the server writes. Directories and symlinks are rejected."
    ),
)
@click.option(
    "--audit-log-max-bytes",
    type=click.IntRange(MIN_MAX_BYTES, MAX_MAX_BYTES),
    envvar="YTT_AUDIT_LOG_MAX_BYTES",
    default=DEFAULT_MAX_BYTES,
    show_default=True,
    help="Size cap of the audit log. At the cap writing stops with one warning; the file is not rotated.",
)
@click.version_option(package_name="mcp-youtube-transcript")
def main(
    response_limit: int | None,
    http_proxy: str | None,
    https_proxy: str | None,
    ca_bundle: str | None,
    cache_ttl: float,
    cache_max_bytes: int,
    description_limit: int,
    audit_log: str | None,
    audit_log_max_bytes: int,
) -> None:
    """YouTube Transcript MCP server.

    Webshare credentials are read only from the WEBSHARE_PROXY_USERNAME and WEBSHARE_PROXY_PASSWORD
    environment variables.
    """

    if os.environ.get("SCRAPINGANT_API_TOKEN"):
        raise click.UsageError(
            "ScrapingAnt removed: it required disabling TLS verification. Unset SCRAPINGANT_API_TOKEN."
        )

    logging.basicConfig(level=logging.INFO)
    for handler in logging.getLogger().handlers:
        handler.setFormatter(RedactingFormatter(logging.BASIC_FORMAT))
    logger = logging.getLogger(__name__)

    logger.info("starting Youtube Transcript MCP server")
    try:
        mcp = server(
            response_limit,
            webshare_proxy_username=os.environ.get("WEBSHARE_PROXY_USERNAME"),
            webshare_proxy_password=os.environ.get("WEBSHARE_PROXY_PASSWORD"),
            http_proxy=http_proxy,
            https_proxy=https_proxy,
            ca_bundle=ca_bundle,
            cache_ttl=cache_ttl,
            cache_max_bytes=cache_max_bytes,
            description_limit=description_limit,
            audit_log=audit_log,
            audit_log_max_bytes=audit_log_max_bytes,
        )
    except AuditLogError as exc:
        raise click.UsageError(f"audit log: {exc}") from None
    mcp.run()
    logger.info("closed Youtube Transcript MCP server")
