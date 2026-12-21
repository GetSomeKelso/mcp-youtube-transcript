"""Run the full local quality gate: ruff, ruff format, mypy, pytest, bandit, pip-audit.

Usage: uv run --frozen python scripts/check.py   (the Makefile `check` target wraps this)
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUFF = "ruff@0.17.6"  # same version as .pre-commit-config.yaml


def run(*cmd: str) -> int:
    print(f"\n$ {' '.join(cmd)}", flush=True)
    return subprocess.run(cmd, cwd=ROOT, check=False).returncode


def main() -> int:
    uv = shutil.which("uv")
    if uv is None:
        print("uv not found on PATH", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        reqs = Path(tmp) / "requirements.txt"
        export = subprocess.run(
            [uv, "export", "--frozen", "--no-dev", "--no-hashes", "--no-emit-project", "-o", str(reqs)],
            cwd=ROOT,
            check=False,
        )
        if export.returncode != 0:
            return export.returncode
        steps = [
            (uv, "tool", "run", RUFF, "check", "."),
            (uv, "tool", "run", RUFF, "format", "--check", "."),
            (uv, "run", "--frozen", "mypy", "src", "tests", "scripts"),
            (uv, "run", "--frozen", "pytest"),
            (uv, "run", "--frozen", "bandit", "-r", "src", "-ll"),
            (uv, "run", "--frozen", "pip-audit", "-r", str(reqs), "--no-deps", "--disable-pip"),
        ]
        failed = [" ".join(s[1:4]) for s in steps if run(*s) != 0]
    if failed:
        print(f"\nFAILED: {failed}", file=sys.stderr)
        return 1
    print("\ncheck: all steps passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
