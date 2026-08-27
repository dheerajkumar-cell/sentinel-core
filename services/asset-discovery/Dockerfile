FROM python:3.12-slim

WORKDIR /app

ARG TARGETARCH
ARG SUBFINDER_VERSION=2.15.0
ARG DNSX_VERSION=1.3.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates unzip dnsutils \
    && rm -rf /var/lib/apt/lists/*

# Pinned ProjectDiscovery tools. Amass/Assetfinder/Findomain remain optional
# (missing binaries skip). dnsx is used by DNS brute + DNS validation; if it
# fails, dnspython continues to resolve hosts.
RUN set -eux; \
    arch="$TARGETARCH"; \
    if [ -z "$arch" ]; then arch="$(uname -m)"; fi; \
    case "$arch" in \
      amd64|x86_64) pd_arch=amd64 ;; \
      arm64|aarch64) pd_arch=arm64 ;; \
      *) pd_arch=amd64 ;; \
    esac; \
    install_pd() { \
      name="$1"; ver="$2"; \
      curl -fsSL "https://github.com/projectdiscovery/${name}/releases/download/v${ver}/${name}_${ver}_linux_${pd_arch}.zip" -o "/tmp/${name}.zip"; \
      unzip -o "/tmp/${name}.zip" -d "/tmp/${name}-extract"; \
      find "/tmp/${name}-extract" -type f -name "${name}" -exec install -m 0755 {} "/usr/local/bin/${name}" \;; \
      rm -rf "/tmp/${name}.zip" "/tmp/${name}-extract"; \
      command -v "${name}"; \
      "${name}" -version; \
    }; \
    install_pd subfinder "$SUBFINDER_VERSION"; \
    install_pd dnsx "$DNSX_VERSION"

COPY packages/sentinel_common /packages/sentinel_common
RUN pip install --no-cache-dir /packages/sentinel_common

COPY services/asset-discovery/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY services/asset-discovery/ .

EXPOSE 8007

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -f http://localhost:8007/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8007"]
