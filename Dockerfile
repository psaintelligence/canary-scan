# syntax=docker/dockerfile:1

# ==============================================================================
# STAGE 1: Builder (Python build environment with uv)
# ==============================================================================
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7 AS builder

# Copy pinned uv binary from official image
COPY --from=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

# Copy package files and source
COPY src/ /app/src/
COPY pyproject.toml uv.lock README.md LICENSE /app/

# Create virtual environment and install locked production dependencies + package
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable --extra specialized --extra imaging

# ==============================================================================
# STAGE 2: Runtime (final production image)
# ==============================================================================
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7 AS runtime

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG TARGETARCH
ARG BUILD_DATE=unknown
ARG COMMIT_HASH=unknown
ARG COMMIT_REF=unknown

LABEL org.opencontainers.image.title="canary-scan" \
      org.opencontainers.image.description="Scan document data-sources for canaries, trackers, web beacons, and per-recipient fingerprints without opening files in native viewers." \
      org.opencontainers.image.url="https://psaintelligence.github.io/canary-scan/" \
      org.opencontainers.image.source="https://github.com/psaintelligence/canary-scan" \
      org.opencontainers.image.documentation="https://psaintelligence.github.io/canary-scan/" \
      org.opencontainers.image.vendor="PSA Intelligence" \
      org.opencontainers.image.authors="PSA Intelligence Pte Ltd <contact@psaintelligence.com>" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${COMMIT_HASH}" \
      org.opencontainers.image.version="${COMMIT_REF}"

# Enable non-free packages in sources list to install unrar, then install system utilities
# hadolint ignore=DL3008
RUN sed -i 's/Components: main/Components: main contrib non-free/g' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        file \
        imagemagick \
        jq \
        libimage-exiftool-perl \
        libzbar0 \
        mupdf-tools \
        p7zip-full \
        pngcheck \
        poppler-utils \
        qpdf \
        steghide \
        unrar && \
    if [ "${TARGETARCH}" = "amd64" ]; then \
        curl -fsSL -o /tmp/stegseek.deb \
            https://github.com/RickdeJager/stegseek/releases/download/v0.6/stegseek_0.6-1.deb && \
        echo "7218c0e0d0cc81e31678eac6d63d1af46eccd6a0d4a9299e3b68b11e7bfc92f3  /tmp/stegseek.deb" | sha256sum -c - && \
        apt-get install -y --no-install-recommends /tmp/stegseek.deb && \
        rm -f /tmp/stegseek.deb; \
    else \
        echo "Skipping stegseek (amd64-only release) on TARGETARCH=${TARGETARCH}"; \
    fi && \
    apt-get purge -y --auto-remove curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Create a non-privileged system user and writable working directory
RUN groupadd -g 10001 canarygroup && \
    useradd -u 10001 -g canarygroup -m -s /bin/bash canaryuser && \
    mkdir -p /work && \
    chown canaryuser:canarygroup /work

WORKDIR /work

# Copy the prepared production virtual environment from the builder stage
COPY --from=builder --chown=canaryuser:canarygroup /app/.venv /app/.venv

# Prepend virtual environment binaries to PATH
ENV PATH="/app/.venv/bin:$PATH"

# Run as non-root user
USER 10001:10001

# Entrypoint to execute canary-scan CLI directly
ENTRYPOINT ["canary-scan"]
CMD ["--help"]
