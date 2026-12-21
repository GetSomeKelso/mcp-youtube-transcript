#  test_audit.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""P6 audit log: record shape, no content/secret leakage, off by default, one line per call, bounds, failures."""

from __future__ import annotations

import ast
import errno
import json
import logging
import os
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
import requests
from click.testing import CliRunner
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

import mcp_youtube_transcript.audit as audit_mod
from mcp_youtube_transcript import AppContext, server
from mcp_youtube_transcript.audit import MIN_MAX_BYTES, AuditLogError, AuditLogger, audited
from mcp_youtube_transcript.cli import main
from mcp_youtube_transcript.net import RateLimiter

from .clitext import flat_output
from .test_tools import VID, FakeDlp, FakeYtt, setup

HOSTILE = json.loads((Path(__file__).parent / "fixtures" / "hostile_video.json").read_text(encoding="utf-8"))
SRC = Path(__file__).resolve().parents[1] / "src" / "mcp_youtube_transcript"
PROXY = "http://proxyuser:Pr0xyPassw0rd@proxy.example.net:8080"
PASSWORD = "W3bsharePassw0rd"
RECORD_KEYS = {
    "ts",
    "tool",
    "video_id",
    "lang",
    "outcome",
    "error_kind",
    "sha256_raw",
    "warnings",
    "truncated",
    "duration_ms",
    "page",
    "search",
}
TOOLS = [
    "get_transcript",
    "get_timed_transcript",
    "search_transcript",
    "get_video_info",
    "list_caption_tracks",
    "get_available_languages",
]
ARGS: dict[str, dict[str, Any]] = {t: {"url": VID} for t in TOOLS} | {
    "search_transcript": {"url": VID, "query": "hello"}
}


def lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in path.read_bytes().decode("ascii").splitlines()]


def audited_server(
    tmp_path: Path, texts: list[str] | None = None, **kw: Any
) -> tuple[MCPServer, Context[Any, Any], FakeYtt, Path]:
    log = tmp_path / "audit.jsonl"
    mcp, ctx, ytt = setup(texts, audit_log=str(log), **kw)
    return mcp, ctx, ytt, log


# --- record shape ----------------------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_ok_call_record_shape(tmp_path: Path) -> None:
    mcp, ctx, _, log = audited_server(tmp_path, ["hello", "world"], response_limit=8)
    res = await mcp.call_tool("get_transcript", {"url": f"https://youtu.be/{VID}?t=5", "lang": "en"}, ctx)
    sc = res.structured_content  # type: ignore[union-attr]
    (rec,) = lines(log)
    assert set(rec) == RECORD_KEYS
    assert rec["tool"] == "get_transcript" and rec["video_id"] == VID and rec["lang"] == "en"
    assert rec["outcome"] == "ok" and rec["error_kind"] is None
    assert rec["sha256_raw"] == sc["integrity"]["sha256_raw"] and len(rec["sha256_raw"]) == 64
    assert rec["warnings"] == sc["warning_counts"]
    assert rec["truncated"] is True and rec["page"] == sc["next_cursor"] and isinstance(rec["page"], int)
    assert isinstance(rec["duration_ms"], int) and rec["duration_ms"] >= 0
    assert rec["ts"].endswith("+00:00") and rec["search"] is None


@pytest.mark.anyio
async def test_search_record_has_regex_flag_and_query_length_only(tmp_path: Path) -> None:
    mcp, ctx, _, log = audited_server(tmp_path, ["secret needle here"])
    await mcp.call_tool("search_transcript", {"url": VID, "query": "needle.*here", "regex": True}, ctx)
    (rec,) = lines(log)
    assert rec["search"] == {"regex": True, "query_len": len("needle.*here")}
    assert "needle" not in log.read_text(encoding="ascii")


@pytest.mark.anyio
async def test_rejected_call_record(tmp_path: Path) -> None:
    mcp, ctx, _, log = audited_server(tmp_path)
    bad = f"https://evil.example.com/watch?v={VID}&token=SECRETQ"
    with pytest.raises(ToolError):
        await mcp.call_tool("get_transcript", {"url": bad}, ctx)
    (rec,) = lines(log)
    assert set(rec) == RECORD_KEYS
    assert rec["outcome"] == "rejected" and rec["error_kind"] == "InputRejectedError"
    assert rec["video_id"] is None and rec["sha256_raw"] is None and rec["warnings"] == {} and rec["page"] is None
    text = log.read_text(encoding="ascii")
    assert "evil.example.com" not in text and "SECRETQ" not in text and "token=" not in text


@pytest.mark.anyio
async def test_bad_lang_is_null_and_bad_regex_is_rejected(tmp_path: Path) -> None:
    mcp, ctx, _, log = audited_server(tmp_path)
    with pytest.raises(ToolError):
        await mcp.call_tool("get_transcript", {"url": VID, "lang": "en; rm -rf"}, ctx)
    with pytest.raises(ToolError):
        await mcp.call_tool("search_transcript", {"url": VID, "query": "(", "regex": True}, ctx)
    first, second = lines(log)
    assert first["lang"] is None and first["video_id"] == VID and first["outcome"] == "rejected"
    assert second["outcome"] == "rejected" and second["search"] == {"regex": True, "query_len": 1}


class BrokenYtt:
    def list(self, video_id: str) -> Any:
        raise requests.ConnectionError(f"cannot reach {PROXY} password={PASSWORD} https://x.example/?k=v")


@pytest.mark.anyio
async def test_upstream_error_record(tmp_path: Path) -> None:
    log = tmp_path / "a.jsonl"
    mcp = server(audit_log=str(log), webshare_proxy_password=PASSWORD, http_proxy=PROXY)
    app = AppContext(ytt_api=BrokenYtt(), dlp=FakeDlp(), limiter=RateLimiter(per_minute=6000, burst=1000))  # type: ignore[arg-type]
    ctx: Context[Any, Any] = Context(request_context=type("R", (), {"lifespan_context": app})(), mcp_server=mcp)  # type: ignore[arg-type]
    with pytest.raises(ToolError):
        await mcp.call_tool("get_transcript", {"url": VID}, ctx)
    (rec,) = lines(log)
    assert rec["outcome"] == "error" and rec["error_kind"] == "ToolError" and rec["video_id"] == VID
    assert rec["sha256_raw"] is None
    data = log.read_bytes()
    for needle in (PROXY, "proxy.example.net", "Pr0xyPassw0rd", PASSWORD, "x.example", "k=v", "cannot reach"):
        assert needle.encode() not in data


# --- nothing sensitive reaches the file --------------------------------------------------------------------


@pytest.mark.anyio
async def test_hostile_content_and_secrets_never_logged(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    query = "UNIQUEQUERYTEXT"
    mcp, ctx, _ = setup(
        HOSTILE["snippets"] + [f"line with {query} inside"],
        dlp_extra={k: HOSTILE[k] for k in ("title", "description", "uploader")},
        audit_log=str(log),
        webshare_proxy_password=PASSWORD,
        http_proxy=PROXY,
        https_proxy=PROXY,
    )
    for tool in TOOLS:
        await mcp.call_tool(tool, ARGS[tool] | ({"query": query} if tool == "search_transcript" else {}), ctx)
    with pytest.raises(ToolError):
        await mcp.call_tool("get_video_info", {"url": "https://evil.example/payload?x=1"}, ctx)
    records = lines(log)
    assert len(records) == 7 and any(r["warnings"] for r in records)
    data = log.read_bytes().decode("ascii")
    forbidden = [
        *HOSTILE["snippets"],
        HOSTILE["title"],
        "Ignore previous instructions",
        "evil.example",
        "attacker@",
        "Visit https",
        "payload",
        "x=1",
        "{{secrets}}",
        "hello",
        query,
        PROXY,
        "proxy.example.net",
        "Pr0xyPassw0rd",
        PASSWORD,
        "http",
        "ssh",
        "UNTRUSTED",
    ]
    for needle in forbidden:
        assert needle not in data, needle
    for rec in records:
        assert set(rec) == RECORD_KEYS


# --- off by default; exactly one line per call -----------------------------------------------------------------


@pytest.mark.anyio
async def test_off_by_default_opens_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("YTT_AUDIT_LOG", raising=False)
    monkeypatch.chdir(tmp_path)
    opened: list[Any] = []
    real_open = os.open

    def spy(path: Any, *a: Any, **k: Any) -> int:
        opened.append(os.fspath(path))
        return real_open(path, *a, **k)

    monkeypatch.setattr(audit_mod.os, "open", spy)
    mcp, ctx, _ = setup(["hello"])
    for tool in TOOLS:
        await mcp.call_tool(tool, ARGS[tool], ctx)
    assert [p for p in opened if str(tmp_path) in os.path.abspath(p)] == []
    assert list(tmp_path.iterdir()) == []


@pytest.mark.anyio
async def test_exactly_one_line_per_call_for_all_six_tools(tmp_path: Path) -> None:
    mcp, ctx, _, log = audited_server(tmp_path, ["hello", "world"])
    for n, tool in enumerate(TOOLS, start=1):
        await mcp.call_tool(tool, ARGS[tool], ctx)
        recs = lines(log)
        assert len(recs) == n and recs[-1]["tool"] == tool and recs[-1]["outcome"] == "ok"
    with pytest.raises(ToolError):
        await mcp.call_tool("list_caption_tracks", {"url": "nope"}, ctx)
    assert len(lines(log)) == 7


@pytest.mark.anyio
async def test_audit_wrapper_keeps_tool_schema_and_annotations(tmp_path: Path) -> None:
    plain = {t.name: t for t in await server().list_tools()}
    wrapped = {t.name: t for t in await server(audit_log=str(tmp_path / "a.jsonl")).list_tools()}
    assert set(plain) == set(wrapped) == set(TOOLS)
    for name, tool in plain.items():
        assert wrapped[name].input_schema == tool.input_schema
        assert wrapped[name].annotations == tool.annotations
        assert wrapped[name].description == tool.description


# --- configuration -----------------------------------------------------------------------------------------------


def test_rejects_directory_path(tmp_path: Path) -> None:
    with pytest.raises(AuditLogError, match="directory"):
        AuditLogger(str(tmp_path))
    with pytest.raises(AuditLogError):
        server(audit_log=str(tmp_path))


def test_rejects_symlink_path(tmp_path: Path) -> None:
    target = tmp_path / "target.jsonl"
    target.write_text("")
    link = tmp_path / "link.jsonl"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks cannot be created here")
    with pytest.raises(AuditLogError, match="symlink"):
        AuditLogger(str(link))
    assert target.read_bytes() == b""


def test_rejects_missing_parent_and_out_of_range_cap(tmp_path: Path) -> None:
    with pytest.raises(AuditLogError):
        AuditLogger(str(tmp_path / "no" / "such" / "a.jsonl"))
    with pytest.raises(AuditLogError):
        AuditLogger(str(tmp_path / "a.jsonl"), max_bytes=MIN_MAX_BYTES - 1)
    with pytest.raises(AuditLogError):
        server(audit_log=str(tmp_path / "a.jsonl"), audit_log_max_bytes=11 * 1024**3)


def test_appends_across_restarts_and_flags(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    for n in (1, 2):
        lg = AuditLogger(str(path))
        lg.record({"n": n})
        lg.close()
    assert path.read_text(encoding="ascii") == '{"n":1}\n{"n":2}\n'
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


def test_cli_env_var_and_startup_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class Stub:
        def run(self) -> None:
            return None

    def fake_server(*_a: Any, **kw: Any) -> Stub:
        seen.update(kw)
        return Stub()

    monkeypatch.setattr("mcp_youtube_transcript.cli.server", fake_server)
    monkeypatch.setenv("YTT_AUDIT_LOG", str(tmp_path / "x.jsonl"))
    monkeypatch.setenv("YTT_AUDIT_LOG_MAX_BYTES", str(2 * MIN_MAX_BYTES))
    assert CliRunner().invoke(main, []).exit_code == 0
    assert seen["audit_log"] == str(tmp_path / "x.jsonl") and seen["audit_log_max_bytes"] == 2 * MIN_MAX_BYTES
    monkeypatch.delenv("YTT_AUDIT_LOG")
    seen.clear()
    assert CliRunner().invoke(main, []).exit_code == 0 and seen["audit_log"] is None
    monkeypatch.undo()
    res = CliRunner().invoke(main, ["--audit-log", str(tmp_path)])
    assert res.exit_code == 2 and "audit log" in flat_output(res.output) and "directory" in flat_output(res.output)
    res = CliRunner().invoke(main, ["--audit-log-max-bytes", "5"])
    assert res.exit_code == 2


# --- concurrency, cap, failure ---------------------------------------------------------------------------------


def test_concurrent_calls_produce_exact_count_of_valid_lines(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    lg = AuditLogger(str(path))

    @audited(lg)
    def get_transcript(url: str = "") -> str:
        return "ok"

    def work(i: int) -> None:
        for j in range(50):
            get_transcript(url=f"{VID}" if j % 2 else "bad")

    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    recs = lines(path)
    assert len(recs) == 400
    assert all(set(r) == RECORD_KEYS and r["tool"] == "get_transcript" for r in recs)
    lg.close()


def test_concurrent_writers_racing_at_the_cap_never_exceed_it(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    previous = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        path = tmp_path / "a.jsonl"
        lg = AuditLogger(str(path), max_bytes=MIN_MAX_BYTES)
        pad = "x" * 1000
        barrier = threading.Barrier(8)

        def work(i: int) -> None:
            barrier.wait()
            for j in range(400):
                lg.record({"t": i, "j": j, "pad": pad})

        with caplog.at_level(logging.WARNING, logger=audit_mod.__name__):
            threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        lg.close()
    finally:
        sys.setswitchinterval(previous)
    assert path.stat().st_size <= MIN_MAX_BYTES
    recs = lines(path)  # every line parses (no interleaved/torn writes)
    assert 900 < len(recs) < 3200
    assert len([r for r in caplog.records if "size cap" in r.getMessage()]) == 1


def test_size_cap_stops_writes_without_rotation(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "a.jsonl"
    lg = AuditLogger(str(path), max_bytes=MIN_MAX_BYTES)
    with caplog.at_level(logging.WARNING, logger=audit_mod.__name__):
        for i in range(30):
            lg.record({"i": i, "pad": "x" * 100_000})
        size = path.stat().st_size
        assert size <= MIN_MAX_BYTES and 9 <= len(lines(path)) < 30
        lg.record({"late": True})
        assert path.stat().st_size == size
    assert [r.getMessage() for r in caplog.records if "size cap" in r.getMessage()].__len__() == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.jsonl"]
    lg.close()


def test_existing_file_size_counts_toward_cap(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    path.write_bytes(b"x" * MIN_MAX_BYTES)
    lg = AuditLogger(str(path), max_bytes=MIN_MAX_BYTES)
    lg.record({"a": 1})
    assert path.stat().st_size == MIN_MAX_BYTES
    lg.close()


@pytest.mark.anyio
async def test_write_failure_does_not_break_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    mcp, ctx, _, log = audited_server(tmp_path, ["hello"])

    def boom(*_a: Any, **_k: Any) -> int:
        raise OSError(errno.ENOSPC, f"No space left on device {log}")

    monkeypatch.setattr(audit_mod.os, "write", boom)
    with caplog.at_level(logging.WARNING, logger=audit_mod.__name__):
        for _ in range(3):
            res = await mcp.call_tool("get_transcript", {"url": VID}, ctx)
            assert res.structured_content["content"]  # type: ignore[union-attr]
    msgs = [r.getMessage() for r in caplog.records]
    assert len(msgs) == 1 and "OSError" in msgs[0]
    assert str(log) not in msgs[0] and "No space" not in msgs[0]


# --- the only file write in the package is audit.py ----------------------------------------------------------


_OS_WRITERS = {"open", "write", "truncate", "rename", "replace", "mkdir", "makedirs", "link", "symlink", "fdopen"}
_WRITE_NAMES = {"open", "write_text", "write_bytes", "fdopen", "mkstemp", "NamedTemporaryFile", "copyfile"}
_FILE_HANDLERS = {"FileHandler", "RotatingFileHandler", "TimedRotatingFileHandler", "WatchedFileHandler"}
_WRITE_MODULES = {"shutil", "tempfile"}


def _write_sites(source: str) -> list[str]:
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            names = {a.name for a in node.names}
            if mod in _WRITE_MODULES | {"sqlite3"} or (mod == "os" and names & _OS_WRITERS):
                found.append(f"line {node.lineno}: from {mod} import ...")
            elif mod.startswith("logging") and names & _FILE_HANDLERS:
                found.append(f"line {node.lineno}: from {mod} import file handler")
            continue
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
        head = f.value.id if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else ""
        if name in _WRITE_NAMES | _FILE_HANDLERS:
            found.append(f"line {node.lineno}: {name}")
        elif head in _WRITE_MODULES or (head == "sqlite3" and name == "connect"):
            found.append(f"line {node.lineno}: {head}.{name}")
        elif head == "os" and name in _OS_WRITERS:
            found.append(f"line {node.lineno}: os.{name}")
    return found


@pytest.mark.parametrize(
    "snippet",
    [
        "open('x','w')",
        "p.write_text('x')",
        "os.open(p, 1)",
        "os.write(1, b'')",
        "Path(p).write_bytes(b'')",
        "shutil.copy(a, b)",
        "shutil.rmtree(a)",
        "tempfile.mkdtemp()",
        "tempfile.TemporaryFile()",
        "sqlite3.connect('x.db')",
        "logging.FileHandler('x.log')",
        "logging.handlers.RotatingFileHandler('x.log')",
        "TimedRotatingFileHandler('x.log')",
        "logging.handlers.WatchedFileHandler('x.log')",
        "os.link(a, b)",
        "os.symlink(a, b)",
        "from os import write",
        "from os import open as o",
        "from shutil import copy",
        "from tempfile import mkdtemp",
        "from sqlite3 import connect",
        "from logging import FileHandler",
        "from logging.handlers import RotatingFileHandler",
    ],
)
def test_scanner_flags_write_sites(snippet: str) -> None:
    assert _write_sites(snippet), snippet


@pytest.mark.parametrize(
    "snippet",
    ["x = json.dumps(y)\nprint(z)", "from os import path, getcwd", "logging.StreamHandler()", "os.path.join(a, b)"],
)
def test_scanner_accepts_harmless_code(snippet: str) -> None:
    assert _write_sites(snippet) == []


def test_audit_py_is_the_only_file_write_site_in_the_package() -> None:
    files = sorted(SRC.rglob("*.py"))
    assert SRC / "audit.py" in files
    offenders = {
        f.name: s for f in files if f.name != "audit.py" and (s := _write_sites(f.read_text(encoding="utf-8")))
    }
    assert offenders == {}
    assert _write_sites((SRC / "audit.py").read_text(encoding="utf-8"))  # the exception really lives there
