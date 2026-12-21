# Hardened build: digest-pinned bases, non-root runtime, no build tooling in the final stage.
# Refresh digests with: docker buildx imagetools inspect <image:tag>
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim@sha256:531f855bda2c73cd6ef67d56b733b357cea384185b3022bd09f05e002cd144ca AS builder

WORKDIR /app

# Bytecode is compiled at build time because the runtime filesystem may be read-only.
# Never download an interpreter: use the one the base image ships, so the venv matches the final stage.
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    UV_PYTHON_PREFERENCE=only-system

# Dependencies first (layer cache), straight from the lockfile.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --frozen --no-install-project --no-dev --no-editable

# Then the project itself: only what the build needs, never the whole context.
COPY pyproject.toml uv.lock README.md LICENSE /app/
COPY src/ /app/src/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7

RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin app

# Runtime needs no package installer, and no setuid/setgid binaries: strip both.
# (fixed paths in the base image's system Python; the app venv never contains pip)
RUN python -m pip uninstall --yes pip setuptools wheel \
    && rm -rf /usr/local/lib/python3.13/ensurepip \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} +

WORKDIR /app

# Root-owned and read-only to the app user: the runtime cannot modify its own code.
COPY --from=builder /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER app

ENTRYPOINT ["mcp-youtube-transcript"]
