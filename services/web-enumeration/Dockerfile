FROM python:3.12-slim

WORKDIR /app

ARG TARGETARCH
ARG KATANA_VERSION=1.7.0
ARG KITERUNNER_VERSION=1.0.2

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates unzip tar \
    && rm -rf /var/lib/apt/lists/*

# Pinned API-discovery binaries. Missing tools skip at runtime; Python OpenAPI
# parsing and path probes always remain available.
RUN set -eux; \
    arch="$TARGETARCH"; \
    if [ -z "$arch" ]; then arch="$(uname -m)"; fi; \
    case "$arch" in \
      amd64|x86_64) pd_arch=amd64 ;; \
      arm64|aarch64) pd_arch=arm64 ;; \
      *) pd_arch=amd64 ;; \
    esac; \
    curl -fsSL "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/katana_${KATANA_VERSION}_linux_${pd_arch}.zip" -o /tmp/katana.zip; \
    unzip -o /tmp/katana.zip -d /tmp/katana-extract; \
    find /tmp/katana-extract -type f -name katana -exec install -m 0755 {} /usr/local/bin/katana \;; \
    rm -rf /tmp/katana.zip /tmp/katana-extract; \
    command -v katana; \
    katana -version; \
    kr_ok=0; \
    for kr_url in \
      "https://github.com/assetnote/kiterunner/releases/download/v${KITERUNNER_VERSION}/kiterunner_${KITERUNNER_VERSION}_linux_${pd_arch}.tar.gz" \
      "https://github.com/assetnote/kiterunner/releases/download/v${KITERUNNER_VERSION}/kiterunner_linux_${pd_arch}.tar.gz" \
      "https://github.com/assetnote/kiterunner/releases/download/v${KITERUNNER_VERSION}/kiterunner_${KITERUNNER_VERSION}_linux_amd64.tar.gz"; do \
      if curl -fsSL "$kr_url" -o /tmp/kr.tgz; then \
        mkdir -p /tmp/kr-extract; \
        tar -xzf /tmp/kr.tgz -C /tmp/kr-extract; \
        find /tmp/kr-extract -type f -name kr -exec install -m 0755 {} /usr/local/bin/kr \;; \
        rm -rf /tmp/kr.tgz /tmp/kr-extract; \
        if [ -x /usr/local/bin/kr ]; then kr_ok=1; break; fi; \
      fi; \
    done; \
    if [ "$kr_ok" != 1 ]; then \
      echo "kiterunner binary not installed (plugin will skip)"; \
    fi

COPY packages/sentinel_common /packages/sentinel_common
RUN pip install --no-cache-dir /packages/sentinel_common

COPY services/web-enumeration/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY services/web-enumeration/ .

EXPOSE 8010

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -f http://localhost:8010/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8010"]
