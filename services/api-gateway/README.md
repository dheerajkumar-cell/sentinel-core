# API Gateway

Edge reverse proxy for Sentinel Core microservices.

- **Port:** 8000
- Forwards `/api/v1/auth|scans|dashboard|schedules|notifications` to upstreams
- Exposes `GET /gateway/routes` and aggregate health checks

## Upstream map

| Prefix | Upstream env |
|--------|----------------|
| `/api/v1/auth` | `AUTH_SERVICE_URL` (default `:8001`) |
| `/api/v1/scans` | `SCAN_SERVICE_URL` (default `:8002`) |
| `/api/v1/dashboard` | `DASHBOARD_SERVICE_URL` (default `:8003`) |
| `/api/v1/schedules` | `SCHEDULE_SERVICE_URL` (default `:8004`) |
| `/api/v1/notifications` | `NOTIFICATION_SERVICE_URL` (default `:8005`) |

## Local run

```bash
make common-install gateway-install
cd services/api-gateway && uvicorn app.main:app --reload --port 8000
```

## Docker

```bash
docker build -f services/api-gateway/Dockerfile -t sentinel-gateway .
docker run --env-file .env -p 8000:8000 sentinel-gateway
```
