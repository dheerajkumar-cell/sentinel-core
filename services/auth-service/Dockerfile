# Auth Service — Sentinel Core
# Build context: repository root
#   docker build -f services/auth-service/Dockerfile -t sentinel-auth .

FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SERVICE_NAME=auth-service

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Shared library
COPY packages/sentinel_common /app/packages/sentinel_common
RUN pip install --upgrade pip && pip install /app/packages/sentinel_common

# Service
COPY services/auth-service/requirements.txt /app/services/auth-service/requirements.txt
RUN pip install -r /app/services/auth-service/requirements.txt

COPY services/auth-service /app/services/auth-service
WORKDIR /app/services/auth-service

EXPOSE 8001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
