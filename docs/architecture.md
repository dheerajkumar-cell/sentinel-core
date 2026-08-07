# Sentinel Core Architecture

Sentinel Core is an enterprise security research platform composed of FastAPI microservices, a Next.js control plane UI, Postgres (multi-schema), Redis, and RabbitMQ. **Scanner execution is intentionally deferred** — orchestrator stages are contracts/stubs only.

## Workflow stages (1–6)

| Stage | Name | Owner | Status |
|------:|------|-------|--------|
| 1 | Discovery | scan-orchestrator (contract) | Deferred — asset/host discovery scanners not implemented |
| 2 | Validation | scan-orchestrator (contract) | Deferred — reachability/auth validation workers not implemented |
| 3 | Enumeration | scan-orchestrator (contract) | Deferred — service/tech enumeration not implemented |
| 4 | Vulnerability | vulnerability-intelligence | Implemented — CSV-driven bulk pipeline (consumes Infrastructure Discovery CSV export, no manual target) or ad-hoc single-target scans; Nuclei/Nikto/testssl/Nmap NSE selected per-asset by a declarative scan planner; scan-orchestrator stage enum remains a contract stub |
| 5 | Intelligence | scan-orchestrator (contract) | Deferred — enrichment / correlation not implemented |
| 6 | Notify & report | notification-service + dashboard | Partial — stub delivery + dashboard overview |

Scan jobs progress through lifecycle statuses: `pending` → `queued` → `running` → `completed` | `failed` | `cancelled`. Stage enums exist for API contracts; no worker pipeline executes them yet.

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
| `scan.requested` | scan-orchestrator | scanner workers (deferred) |
| `scan.completed` | orchestrator / workers | dashboard, notifications |
| `finding.created` | workers (deferred) | dashboard, notifications |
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
