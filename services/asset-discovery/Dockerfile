FROM python:3.12-slim

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates dnsutils \
    && rm -rf /var/lib/apt/lists/*

# Optional binary plugins (subfinder/amass/assetfinder/findomain/dnsx/massdns):
# mount into /usr/local/bin or bake in a custom image. Missing binaries are skipped.

COPY packages/sentinel_common /packages/sentinel_common
RUN pip install --no-cache-dir /packages/sentinel_common

COPY services/asset-discovery/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY services/asset-discovery/ .

EXPOSE 8007

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -f http://localhost:8007/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8007"]
