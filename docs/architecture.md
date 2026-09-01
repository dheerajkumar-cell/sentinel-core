# Sentinel Core Architecture

Sentinel Core is an enterprise security research platform composed of FastAPI microservices, a Next.js control plane UI, Postgres (multi-schema), Redis, and RabbitMQ.

For the current product story (Asset Scan pipeline, classified vs infra, schedules, in-app notifications), start with [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

Discovery, classification, infrastructure, web-enum, and vulnerability-intelligence **do execute** as their own services. Scan-orchestrator now has a `PipelineWorker` that consumes `scan.requested` and calls those services in order. External notification providers remain stub (`delivery=stub`).

## Workflow stages (1–6)

| Stage | Name | Owner | Status |
|------:|------|-------|--------|
| 1 | Discovery | target-intelligence + asset-discovery | Implemented as standalone services; orchestrator worker calls them |
| 2 | Validation | asset-classification | Labels Live/Dead, External/Internal, cloud/CDN |
| 3 | Enumeration | infrastructure-discovery + web-enumeration | Ports/services/HTTP/screenshots; optional path enum |
| 4 | Vulnerability | vulnerability-intelligence | CSV or infra-driven planner (Nuclei/Nikto/testssl/Nmap NSE, …) |
| 5 | Intelligence | AI analysis / Security Copilot | On-demand over completed scan results |
| 6 | Notify & report | notification-service + dashboard | In-app notifications; external channels still stub |

Scan jobs progress through lifecycle statuses: `pending` → `queued` → `running` → `completed` | `failed` | `cancelled`. A `PipelineWorker` in scan-orchestrator consumes `scan.requested` and drives the HTTP pipeline. The Asset Scan UI can also run the same stages client-side.

## Service map

```
┌────────────┐     ┌──────────────┐
│  Frontend  │────▶│ API Gateway  │ :8000
│  :3000     │     └──────┬───────┘
└────────────┘            │
        ┌─────────────────┼─────────────────┬───────────────┐
        ▼                 ▼                 ▼               ▼
 ┌────────────┐   ┌───────────────┐  ┌────────────┐  ┌──────────────┐
 │ Auth       │   │ Orchestrator  │  │ Dashboard  │  │ Scheduler    │
 │ :8001      │   │ :8002         │  │ :8003      │  │ :8004        │
 └─────┬──────┘   └───────┬───────┘  └─────┬──────┘  └──────┬───────┘
       │                  │                │                │
       │           ┌──────┴──────┐         │         ┌──────┴───────┐
       │           │ Notification│ :8005   │         │              │
       │           └──────┬──────┘         │         │              │
       ▼                  ▼                ▼         ▼              ▼
                 ┌────────────────────────────────────────────────────┐
                 │ Postgres (schemas) │ Redis │ RabbitMQ (events)     │
                 └────────────────────────────────────────────────────┘
```

| Service | Port | Schema | Responsibility |
|---------|-----:|--------|----------------|
| api-gateway | 8000 | — | Reverse proxy to upstreams |
| auth-service | 8001 | `auth` | Login, JWT, users, RBAC |
| scan-orchestrator | 8002 | `orchestrator` | Scan job lifecycle, assets |
| dashboard-backend | 8003 | `dashboard` | Overview, findings stubs, activity |
| scheduler | 8004 | `scheduler` | Cron schedules, trigger events |
| notification-service | 8005 | `notifications` | Notification records (stub delivery) |
| frontend | 3000 | — | Login + overview UI |

## Events (RabbitMQ)

Exchange: `sentinel.events` (topic)

| Routing key | Publisher | Consumer (planned) |
|-------------|-----------|--------------------|
| `scan.requested` | scan-orchestrator | `PipelineWorker` |
| `scan.completed` | pipeline worker | notification-service (in-app) |
| `finding.created` | pipeline worker | notification-service (critical/high) |
| `notification.send` | any | notification-service |
| `schedule.trigger` | scheduler | orchestrator (create scan) |

## Security

- JWT access + refresh tokens (`JWT_SECRET`, HS256)
- RBAC roles: `super_admin`, `admin`, `analyst`, `viewer`, `auditor`
- Fine-grained permissions: `users:*`, `assets:*`, `scans:*`, `findings:*`, `schedules:*`, `notifications:*`, `dashboard:*`, `reports:export`
- Gateway forwards Authorization; services validate JWT via `sentinel_common`
- Secrets via Compose env / K8s Secrets / Helm values (placeholders for prod)

## Observability

- `/health/live` and `/health/ready` on each backend
- Prometheus metrics at `/metrics`
- K8s pod annotations: `prometheus.io/scrape`, `prometheus.io/port`, `prometheus.io/path`
- Structured logging via structlog

## Deferred scanners

The following are **not** implemented in this release:

- Discovery / validation / enumeration / vulnerability / intelligence workers
- Real email, Slack, Teams, Google Chat, webhook, or SIEM providers (notifications record `delivery=stub`)
- Report generation pipelines beyond dashboard stubs
- Multi-tenant isolation beyond schema/RBAC foundations
