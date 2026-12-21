"""Build the hardened image and smoke it under the strictest runtime flags.

Usage: uv run --frozen python scripts/docker.py   (the Makefile `docker` target wraps this)

Builds the Dockerfile, then runs initialize + tools/list over stdio inside the container with a
read-only root filesystem, no capabilities, no-new-privileges and no network. Asserts the tool
allowlist and that the process does not run as uid 0.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters, stdio_client
from smoke import ALLOWLIST

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "mcp-youtube-transcript:local"
HARDENING = [
    "--rm",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--network",
    "none",
]


def sh(docker: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([docker, *args], cwd=ROOT, check=False, capture_output=True, text=True)


async def list_tools(docker: str) -> set[str]:
    params = StdioServerParameters(command=docker, args=["run", "-i", *HARDENING, IMAGE])
    async with stdio_client(params) as streams, ClientSession(streams[0], streams[1]) as session:
        init = await session.initialize()
        print(f"initialize: server={init.server_info.name!r} protocol={init.protocol_version}")
        return {t.name for t in (await session.list_tools()).tools}


def main() -> int:
    docker = shutil.which("docker")
    if docker is None:
        print("docker not found on PATH", file=sys.stderr)
        return 2
    build = subprocess.run([docker, "build", "-t", IMAGE, "."], cwd=ROOT, check=False)
    if build.returncode != 0:
        return build.returncode

    problems: list[str] = []
    size = sh(docker, "image", "inspect", IMAGE, "--format", "{{.Size}}")
    print(f"image size: {int(size.stdout.strip() or 0) / 1_000_000:.1f} MB")

    ident = sh(docker, "run", *HARDENING, "--entrypoint", "id", IMAGE)
    print(f"id: {ident.stdout.strip()}")
    uid = sh(docker, "run", *HARDENING, "--entrypoint", "id", IMAGE, "-u").stdout.strip()
    if not uid.isdigit() or uid == "0":
        problems.append(f"container runs as uid {uid!r}, expected a non-zero uid")

    names = anyio.run(list_tools, docker)
    print(f"tools/list: {sorted(names)}")
    if names != ALLOWLIST:
        problems.append(f"tool set mismatch: extra={sorted(names - ALLOWLIST)} missing={sorted(ALLOWLIST - names)}")

    for p in problems:
        print(f"FAIL: {p}", file=sys.stderr)
    if problems:
        return 1
    print("docker: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
