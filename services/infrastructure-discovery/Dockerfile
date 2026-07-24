FROM python:3.12-slim

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates masscan nmap \
    && rm -rf /var/lib/apt/lists/*

# Masscan/Nmap are installed via apt above. Masscan needs raw-socket
# capability at runtime (docker-compose grants NET_ADMIN/NET_RAW + NET_BIND);
# without it, the plugin degrades gracefully and Naabu still covers port
# discovery. Remaining Go-tool binaries (naabu/httpx/whatweb/gowitness):
# mount into /usr/local/bin or bake into a custom image. Missing binaries are
# skipped gracefully. Python httpx fallback provides basic HTTP probing
# without the ProjectDiscovery binary.

COPY packages/sentinel_common /packages/sentinel_common
RUN pip install --no-cache-dir /packages/sentinel_common

COPY services/infrastructure-discovery/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY services/infrastructure-discovery/ .

EXPOSE 8009

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -f http://localhost:8009/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8009"]
