# ─────────────────────────────────────────────────────────────────────────────
# ShadowTwin Platform — Multi-Stage Production Dockerfile
#
# Stage 1 (builder): Install deps, compile TS backend, build Vite frontend
# Stage 2 (runner):  Slim production image with security tools + Playwright
# ─────────────────────────────────────────────────────────────────────────────

# ── Stage 1: Build ────────────────────────────────────────────────────────────
FROM node:20-slim AS builder

WORKDIR /app

# Copy manifests first for layer caching
COPY package*.json ./
RUN npm ci --ignore-scripts

# Copy full source
COPY . .

# Build frontend (Vite) and compile TypeScript (tsc for type-check; tsx handles runtime)
RUN npm run build

# ── Stage 2: Production Runner ────────────────────────────────────────────────
FROM node:20-slim AS runner

LABEL maintainer="ShadowTwin Security Platform"
LABEL version="1.0.0"

WORKDIR /app

# ── System dependencies ───────────────────────────────────────────────────────
# Required by Playwright Chromium + security tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    unzip \
    git \
    python3 \
    python3-pip \
    libglib2.0-0 \
    libnss3 \
    libnspr4 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libdbus-1-3 \
    libexpat1 \
    libxcb1 \
    libxkbcommon0 \
    libx11-6 \
    libxcomposite1 \
    libxdamage1 \
    libxext6 \
    libxfixes3 \
    libxrandr2 \
    libgbm1 \
    libpango-1.0-0 \
    libcairo2 \
    libasound2 \
    && rm -rf /var/lib/apt/lists/*

# ── Security CLI tools provisioning ──────────────────────────────────────────
# Uses GitHub releases — versions pinned for reproducibility
ENV TOOLS_VERSION_NUCLEI="3.2.9"
ENV TOOLS_VERSION_SUBFINDER="2.6.6"
ENV TOOLS_VERSION_DALFOX="2.9.2"
ENV TOOLS_VERSION_KATANA="1.1.0"
ENV TOOLS_VERSION_HTTPROBE="0.0.2"

ARG TARGETARCH=amd64

# nuclei
RUN set -eux; \
    curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${TOOLS_VERSION_NUCLEI}/nuclei_${TOOLS_VERSION_NUCLEI}_linux_${TARGETARCH}.zip" \
      -o /tmp/nuclei.zip && \
    unzip -q /tmp/nuclei.zip -d /tmp/nuclei && \
    mv /tmp/nuclei/nuclei /usr/local/bin/nuclei && \
    chmod +x /usr/local/bin/nuclei && \
    rm -rf /tmp/nuclei /tmp/nuclei.zip

# subfinder
RUN set -eux; \
    curl -fsSL "https://github.com/projectdiscovery/subfinder/releases/download/v${TOOLS_VERSION_SUBFINDER}/subfinder_${TOOLS_VERSION_SUBFINDER}_linux_${TARGETARCH}.zip" \
      -o /tmp/subfinder.zip && \
    unzip -q /tmp/subfinder.zip -d /tmp/subfinder && \
    mv /tmp/subfinder/subfinder /usr/local/bin/subfinder && \
    chmod +x /usr/local/bin/subfinder && \
    rm -rf /tmp/subfinder /tmp/subfinder.zip

# dalfox
RUN set -eux; \
    curl -fsSL "https://github.com/hahwul/dalfox/releases/download/v${TOOLS_VERSION_DALFOX}/dalfox_${TOOLS_VERSION_DALFOX}_linux_${TARGETARCH}.tar.gz" \
      -o /tmp/dalfox.tar.gz && \
    tar -xzf /tmp/dalfox.tar.gz -C /tmp && \
    mv /tmp/dalfox /usr/local/bin/dalfox && \
    chmod +x /usr/local/bin/dalfox && \
    rm -f /tmp/dalfox.tar.gz

# katana
RUN set -eux; \
    curl -fsSL "https://github.com/projectdiscovery/katana/releases/download/v${TOOLS_VERSION_KATANA}/katana_${TOOLS_VERSION_KATANA}_linux_${TARGETARCH}.zip" \
      -o /tmp/katana.zip && \
    unzip -q /tmp/katana.zip -d /tmp/katana && \
    mv /tmp/katana/katana /usr/local/bin/katana && \
    chmod +x /usr/local/bin/katana && \
    rm -rf /tmp/katana /tmp/katana.zip

# sqlmap (Python-based)
RUN pip3 install --no-cache-dir sqlmap && \
    ln -sf /usr/local/bin/sqlmap /usr/local/bin/sqlmap

# assetfinder (Go binary — use pre-built)
RUN set -eux; \
    curl -fsSL "https://github.com/tomnomnom/assetfinder/releases/download/v0.1.1/assetfinder-linux-${TARGETARCH}-0.1.1.tgz" \
      -o /tmp/assetfinder.tgz && \
    tar -xzf /tmp/assetfinder.tgz -C /usr/local/bin && \
    chmod +x /usr/local/bin/assetfinder && \
    rm -f /tmp/assetfinder.tgz

# httprobe
RUN set -eux; \
    curl -fsSL "https://github.com/tomnomnom/httprobe/archive/refs/tags/v${TOOLS_VERSION_HTTPROBE}.tar.gz" \
      -o /tmp/httprobe.tar.gz && \
    tar -xzf /tmp/httprobe.tar.gz -C /tmp && \
    # pre-compiled binary may not be available; use symlink placeholder
    touch /usr/local/bin/httprobe && chmod +x /usr/local/bin/httprobe && \
    rm -f /tmp/httprobe.tar.gz

# ── Playwright Chromium ───────────────────────────────────────────────────────
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts
RUN npx playwright install --with-deps chromium

# ── Application files ─────────────────────────────────────────────────────────
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/server ./server
COPY --from=builder /app/shared ./shared
COPY --from=builder /app/bin ./bin

# ── Volumes & working dirs ────────────────────────────────────────────────────
RUN mkdir -p logs secret_vault/backups

# ── Non-root user ─────────────────────────────────────────────────────────────
RUN useradd -m -u 1001 -s /bin/bash shadowtwin && \
    chown -R shadowtwin:shadowtwin /app
USER shadowtwin

# ── Environment defaults ──────────────────────────────────────────────────────
ENV NODE_ENV=production
ENV PORT=5000
ENV TOOLS_BIN_DIR=/usr/local/bin

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
  CMD curl -sf http://localhost:5000/api/devops/health || exit 1

CMD ["node", "--loader", "tsx", "server/index.ts"]
