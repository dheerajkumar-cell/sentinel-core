FROM python:3.12-slim

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY packages/sentinel_common /packages/sentinel_common
RUN pip install --no-cache-dir /packages/sentinel_common

COPY services/asset-classification/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY services/asset-classification/ .

EXPOSE 8008

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -f http://localhost:8008/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8008"]
