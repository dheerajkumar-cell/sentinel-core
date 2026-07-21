FROM python:3.11-slim

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY packages/sentinel_common /packages/sentinel_common
RUN pip install --no-cache-dir /packages/sentinel_common

COPY services/scan-orchestrator/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY services/scan-orchestrator/ .

EXPOSE 8002

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -f http://localhost:8002/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8002"]
