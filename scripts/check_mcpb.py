"""Pack the .mcpb bundle (pinned mcpb CLI), list its contents and assert them.

Usage: uv run --frozen python scripts/check_mcpb.py [OUTPUT.mcpb]   (default: <tempdir>/ytt.mcpb, outside the repo)
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MCPB = "@anthropic-ai/mcpb@2.1.2"
REQUIRED = {"uv.lock", "pyproject.toml", "manifest.json", "LICENSE"}
REQUIRED_PREFIXES = ("src/mcp_youtube_transcript/",)
FORBIDDEN_PREFIXES = (".git/", ".tmp/", ".venv/", "tests/", "tasks/", ".github/", "scripts/__pycache__/")
FORBIDDEN_NAMES = ("server.json",)


def problems_in(names: list[str]) -> list[str]:
    out = [f"missing {r}" for r in sorted(REQUIRED - set(names))]
    out += [f"missing {p}*" for p in REQUIRED_PREFIXES if not any(n.startswith(p) for n in names)]
    for n in names:
        base = n.rsplit("/", 1)[-1]
        if (
            n.startswith(FORBIDDEN_PREFIXES)
            or base.startswith(".env")
            or n.endswith(".mcpb")
            or base in FORBIDDEN_NAMES
        ):
            out.append(f"forbidden entry {n}")
        if "__pycache__" in n:
            out.append(f"forbidden entry {n}")
    return out


def main() -> int:
    npx = shutil.which("npx.cmd") or shutil.which("npx")
    if npx is None:
        print("npx not found on PATH", file=sys.stderr)
        return 2
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.gettempdir()) / "ytt.mcpb"
    r = subprocess.run([npx, "-y", MCPB, "pack", str(ROOT), str(out)], cwd=ROOT, check=False)
    if r.returncode != 0:
        return r.returncode
    with zipfile.ZipFile(out) as z:
        names = sorted(i.filename for i in z.infolist() if not i.is_dir())
    for n in names:
        print(n)
    problems = problems_in(names)
    for p in problems:
        print(f"FAIL: {p}", file=sys.stderr)
    if problems:
        return 1
    print(f"check_mcpb: OK ({len(names)} files in {out})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
