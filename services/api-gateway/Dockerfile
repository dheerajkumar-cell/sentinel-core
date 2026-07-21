# API Gateway — Sentinel Core
# Build context: repository root
#   docker build -f services/api-gateway/Dockerfile -t sentinel-gateway .

FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SERVICE_NAME=api-gateway

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY packages/sentinel_common /app/packages/sentinel_common
RUN pip install --upgrade pip && pip install /app/packages/sentinel_common

COPY services/api-gateway/requirements.txt /app/services/api-gateway/requirements.txt
RUN pip install -r /app/services/api-gateway/requirements.txt

COPY services/api-gateway /app/services/api-gateway
WORKDIR /app/services/api-gateway

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
