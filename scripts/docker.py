"""Docker image build/scan placeholder; P8 fills this in (pinned base image, non-root, scan)."""

from __future__ import annotations

import sys


def main() -> int:
    print("docker: not implemented until P8 (hardened Dockerfile)", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
