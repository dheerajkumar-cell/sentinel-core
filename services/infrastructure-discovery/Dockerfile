FROM python:3.12-slim

WORKDIR /app

ARG TARGETARCH
ARG NAABU_VERSION=2.6.1
ARG HTTPX_VERSION=1.10.0
ARG WHATWEB_VERSION=0.6.4
ARG GOWITNESS_VERSION=3.1.1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        curl ca-certificates unzip masscan nmap \
        ruby ruby-addressable ruby-json \
        chromium fonts-liberation fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

COPY packages/sentinel_common /packages/sentinel_common
RUN pip install --no-cache-dir /packages/sentinel_common

COPY services/infrastructure-discovery/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Pinned ProjectDiscovery tools — installed after pip so the PD `httpx`
# binary is not overwritten by the Python `httpx` package console script.
# Python `httpx` remains the HTTP-probe fallback.
RUN set -eux; \
    arch="$TARGETARCH"; \
    if [ -z "$arch" ]; then arch="$(uname -m)"; fi; \
    case "$arch" in \
      amd64|x86_64) pd_arch=amd64 ;; \
      arm64|aarch64) pd_arch=arm64 ;; \
      *) pd_arch=amd64 ;; \
    esac; \
    install_pd() { \
      name="$1"; ver="$2"; dest="$3"; \
      curl -fsSL "https://github.com/projectdiscovery/${name}/releases/download/v${ver}/${name}_${ver}_linux_${pd_arch}.zip" -o "/tmp/${name}.zip"; \
      unzip -o "/tmp/${name}.zip" -d "/tmp/${name}-extract"; \
      find "/tmp/${name}-extract" -type f -name "${name}" -exec install -m 0755 {} "${dest}" \;; \
      rm -rf "/tmp/${name}.zip" "/tmp/${name}-extract"; \
      command -v "$(basename "${dest}")"; \
      "${dest}" -version; \
    }; \
    install_pd naabu "$NAABU_VERSION" /usr/local/bin/naabu; \
    install_pd httpx "$HTTPX_VERSION" /usr/local/bin/httpx; \
    install -m 0755 /usr/local/bin/httpx /usr/local/bin/pd-httpx

# Pinned WhatWeb (urbanadventurer) — Ruby + apt addressable/json; on PATH.
RUN set -eux; \
    curl -fsSL "https://github.com/urbanadventurer/WhatWeb/archive/refs/tags/v${WHATWEB_VERSION}.tar.gz" \
      -o /tmp/whatweb.tgz; \
    tar -xzf /tmp/whatweb.tgz -C /opt; \
    mv "/opt/WhatWeb-${WHATWEB_VERSION}" /opt/whatweb; \
    chmod +x /opt/whatweb/whatweb; \
    ln -sf /opt/whatweb/whatweb /usr/local/bin/whatweb; \
    rm -f /tmp/whatweb.tgz; \
    command -v whatweb; \
    whatweb --version

# Pinned Gowitness — Chromium from apt; binary on PATH. Screenshots land in
# ID_SCREENSHOT_DIR (Compose volume infra_screenshots).
RUN set -eux; \
    arch="$TARGETARCH"; \
    if [ -z "$arch" ]; then arch="$(uname -m)"; fi; \
    case "$arch" in \
      amd64|x86_64) gw_arch=amd64 ;; \
      arm64|aarch64) gw_arch=arm64 ;; \
      *) gw_arch=amd64 ;; \
    esac; \
    curl -fsSL "https://github.com/sensepost/gowitness/releases/download/${GOWITNESS_VERSION}/gowitness-${GOWITNESS_VERSION}-linux-${gw_arch}" \
      -o /usr/local/bin/gowitness; \
    chmod +x /usr/local/bin/gowitness; \
    command -v gowitness; \
    gowitness version; \
    command -v chromium

COPY services/infrastructure-discovery/ .

EXPOSE 8009

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -f http://localhost:8009/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8009"]
