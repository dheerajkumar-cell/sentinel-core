# Asset Classification Engine

Asset Scan Pipeline — **Stage 2 / Classification**.

Classifies discovered assets using passive intelligence and DNS analysis.

Does **not**:
- vulnerability scan
- active exploitation
- fingerprint for CVEs

## Pipeline

Target → Discovery → Intelligence → **Classification** → Report

## API

Gateway: `http://localhost:8000/api/v1/classification`

- `POST /classify` — body includes `discovery_result` (+ optional `intelligence_profile`)
- `GET /jobs`
- `GET /jobs/{id}`
- `GET /jobs/{id}/result`

OpenAPI: `http://localhost:8008/docs`

## Permissions

- `classification:read`
- `classification:write`

## Run

```bash
docker compose up -d --build asset-classification api-gateway
docker compose exec asset-classification alembic upgrade head
docker compose exec asset-classification pytest tests/unit -q
```
