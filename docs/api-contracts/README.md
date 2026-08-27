# API Contracts

OpenAPI 3.0 specifications for Sentinel Core HTTP APIs. The **api-gateway** exposes the same paths by reverse-proxying to upstream services.

| Spec | Upstream | Base path |
|------|----------|-----------|
| [auth.yaml](./auth.yaml) | auth-service `:8001` | `/api/v1/auth` |
| [scan-orchestrator.yaml](./scan-orchestrator.yaml) | scan-orchestrator `:8002` | `/api/v1/scans` |
| [dashboard.yaml](./dashboard.yaml) | dashboard-backend `:8003` | `/api/v1/dashboard` |
| [scheduler.yaml](./scheduler.yaml) | scheduler `:8004` | `/api/v1/schedules` |
| [notification.yaml](./notification.yaml) | notification-service `:8005` | `/api/v1/notifications` |
| [vulnerability-ai.yaml](./vulnerability-ai.yaml) | vulnerability-intelligence `:8011` | `/api/v1/vulnerability/ai-analysis` |
| [gateway.yaml](./gateway.yaml) | api-gateway `:8000` | `/gateway`, health, proxied `/api/v1/*` |

Public entrypoint for local development: `http://localhost:8000`.

Default seeded admin (after bootstrap): `admin@sentinel.local` / `ChangeMe123!`.
