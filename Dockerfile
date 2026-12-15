# Multi-stage Docker build for Vitrine RMM v3.3.0 (linux/amd64 & linux/arm64)
# Stage 1: Build Frontend and Backend (with native better-sqlite3 & C++17 agent toolchains)
FROM node:22-trixie-slim@sha256:8aab0e10f343ab58893adc2250a47ec2bd1d3bf0d255e2d971a3045abbaea4e1 AS builder

ARG TARGETARCH
RUN ARCH_SEL="${TARGETARCH:-$(dpkg --print-architecture)}" && \
    apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    make \
    g++ \
    clang \
    lld \
    g++-mingw-w64-x86-64 \
    binutils-mingw-w64-x86-64 \
    $([ "$ARCH_SEL" = "arm64" ] && echo "g++-x86-64-linux-gnu" || echo "g++-aarch64-linux-gnu") \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy workspace package manifests & lockfiles for deterministic installation
COPY backend/package.json backend/package-lock.json* ./backend/
COPY frontend/package.json frontend/package-lock.json* ./frontend/

# Install workspace dependencies
RUN cd /app/backend && npm ci --no-audit
RUN cd /app/frontend && npm ci --no-audit

# Copy source trees and default branding assets
COPY backend/ ./backend/
COPY frontend/ ./frontend/
COPY branding/ ./branding/

# Build production frontend & backend bundles, then prune devDependencies
RUN cd /app/frontend && npm run build
RUN cd /app/backend && npm run build && npm prune --omit=dev

# Stage 2: Minimal Production Runtime
FROM node:22-trixie-slim@sha256:8aab0e10f343ab58893adc2250a47ec2bd1d3bf0d255e2d971a3045abbaea4e1 AS runner

LABEL org.opencontainers.image.title="Vitrine RMM" \
      org.opencontainers.image.description="Modern, glassmorphic self-hosted RMM with native WSS Remote Control, Ghost Sessions, and zero MeshCentral dependency." \
      org.opencontainers.image.source="https://github.com/TylerHats/Vitrine-RMM" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="3.3.0"

WORKDIR /app

# Runtime tools: tini init reaper, TLS cert generation (Intel AMT CIRA MPS), and HTTPS trust
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    tini \
    openssl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
              /usr/local/lib/node_modules/npm \
              /usr/local/lib/node_modules/corepack \
              /usr/local/bin/npm \
              /usr/local/bin/npx \
              /usr/local/bin/corepack \
              /opt/yarn* \
              /usr/local/bin/yarn \
              /usr/local/bin/yarnpkg

# Slim static multi-arch ffmpeg binary (linux/amd64 & linux/arm64) for native WSS .webm session recording
COPY --from=mwader/static-ffmpeg:9.1@sha256:dd09509d8c2152bfa601c8c20e3dd166bde906d37951b9f7e8bbd922267f5ac9 /ffmpeg /usr/local/bin/ffmpeg

ARG VITRINE_GIT_COMMIT=v3.3.0
ENV NODE_ENV=production
ENV PORT=8080
ENV DATA_DIR=/app/data
ENV BRANDING_DIR=/app/branding
ENV VITRINE_DOCKER=true
ENV VITRINE_GIT_COMMIT=${VITRINE_GIT_COMMIT}

# Copy pruned production backend dependencies & compiled artifacts (root-owned read-only)
COPY backend/package.json ./package.json
COPY --from=builder /app/backend/node_modules ./node_modules
COPY --from=builder /app/backend/dist ./dist
COPY --from=builder /app/frontend/dist ./frontend/dist
COPY --from=builder /app/branding ./branding-defaults

RUN node -e "const fs = require('fs'); const pkg = require('./package.json'); fs.writeFileSync('/app/install-meta.json', JSON.stringify({ version: pkg.version || '3.3.0', commit: process.env.VITRINE_GIT_COMMIT || 'v' + (pkg.version || '3.3.0'), channel: 'docker', builtAt: new Date().toISOString() }, null, 2));" && \
    chmod 644 /app/install-meta.json && \
    printf '#!/bin/sh\ncd /app && exec node dist/cli/setupCode.js "$@"\n' > /usr/local/bin/vitrine-setup-code && \
    chmod 755 /usr/local/bin/vitrine-setup-code

RUN mkdir -p \
        /app/data \
        /app/data/backups \
        /app/data/recordings \
        /app/data/packages \
        /app/data/signed-agents \
        /app/data/signing-staging \
        /app/data/macos-cache \
        /app/data/agent-slots \
        /app/data/tmp \
        /app/branding \
        /app/branding-defaults && \
    chmod 700 \
        /app/data \
        /app/data/backups \
        /app/data/recordings \
        /app/data/packages \
        /app/data/signed-agents \
        /app/data/signing-staging \
        /app/data/macos-cache \
        /app/data/agent-slots \
        /app/data/tmp && \
    chmod 755 /app/branding /app/branding-defaults && \
    chown -R node:node /app/data /app/branding

USER node

EXPOSE 8080 4433

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8080) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "dist/server.js"]
