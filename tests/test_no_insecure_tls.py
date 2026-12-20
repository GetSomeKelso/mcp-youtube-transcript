#  test_no_insecure_tls.py
#
#  Copyright (c) 2026 GetSomeKelso; derived from work Copyright (c) 2025-2026 Junpei Kawamoto
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Static guard: TLS verification must never be disabled anywhere in the package (spec: tasks/todo.md P2)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "mcp_youtube_transcript"
FORBIDDEN_STRING = "nocheckcertificate"


def _is_falsy_constant(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value in (False, 0, None) and node.value is not ...


def _extra_findings(node: ast.AST) -> list[str]:
    out: list[str] = []
    if isinstance(node, ast.Attribute) and node.attr in {"CERT_NONE", "_create_unverified_context"}:
        out.append(f"line {node.lineno}: {node.attr}")
    elif isinstance(node, ast.Name) and node.id in {"CERT_NONE", "_create_unverified_context"}:
        out.append(f"line {node.lineno}: {node.id}")
    elif isinstance(node, ast.alias) and node.name in {"CERT_NONE", "_create_unverified_context"}:
        out.append(f"line {node.name} imported")
    elif isinstance(node, ast.Assign | ast.AnnAssign):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if node.value is not None and _is_falsy_constant(node.value):
            out.extend(
                f"line {node.lineno}: check_hostname falsy"
                for t in targets
                if isinstance(t, ast.Attribute) and t.attr == "check_hostname"
            )
    elif isinstance(node, ast.Dict):
        out.extend(
            f"line {node.lineno}: dict verify falsy"
            for k, v in zip(node.keys, node.values, strict=True)
            if isinstance(k, ast.Constant) and k.value == "verify" and _is_falsy_constant(v)
        )
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "setattr":
        a = node.args
        if len(a) == 3 and isinstance(a[1], ast.Constant) and a[1].value == "verify" and _is_falsy_constant(a[2]):
            out.append(f"line {node.lineno}: setattr verify falsy")
    return out


def find_insecure_tls(source: str) -> list[str]:
    """Return findings for `verify=False`, `.verify = False` and any `nocheckcertificate` string."""
    findings: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.keyword) and node.arg == "verify" and _is_falsy_constant(node.value):
            findings.append(f"line {node.value.lineno}: verify=<falsy> keyword")
        elif isinstance(node, ast.Assign | ast.AnnAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if node.value is not None and _is_falsy_constant(node.value):
                findings.extend(
                    f"line {node.lineno}: .verify assigned falsy"
                    for t in targets
                    if isinstance(t, ast.Attribute) and t.attr == "verify"
                )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and FORBIDDEN_STRING in node.value:
            findings.append(f"line {node.lineno}: string {FORBIDDEN_STRING!r}")
        findings.extend(_extra_findings(node))
    return findings


@pytest.mark.parametrize(
    "snippet",
    [
        "requests.get(u, verify=False)",
        "s = requests.Session()\ns.verify = False",
        "params = {'nocheckcertificate': True}",
        "params['nocheckcertificate'] = True",
        "ctx.verify: bool = False",
        "ctx.verify_mode = ssl.CERT_NONE",
        "from ssl import CERT_NONE",
        "c = ssl._create_unverified_context()",
        "ctx.check_hostname = False",
        "opts = {'verify': False}",
        "setattr(session, 'verify', False)",
    ],
)
def test_scanner_flags_insecure_snippets(snippet: str) -> None:
    assert find_insecure_tls(snippet)


@pytest.mark.parametrize(
    "snippet",
    [
        "s.verify = '/ca.pem'",
        "requests.get(u, verify=True)",
        "s.verify = True",
        "ctx.check_hostname = True",
        "opts = {'verify': True}",
    ],
)
def test_scanner_accepts_safe_snippets(snippet: str) -> None:
    assert find_insecure_tls(snippet) == []


def test_package_never_disables_tls() -> None:
    files = sorted(SRC.rglob("*.py"))
    assert files, "scanner found no source files"
    offenders = {f.name: found for f in files if (found := find_insecure_tls(f.read_text(encoding="utf-8")))}
    assert offenders == {}
