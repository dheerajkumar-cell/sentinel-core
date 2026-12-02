# Sentinel Core

Enterprise security research platform — microservices control plane with JWT/RBAC, scan job orchestration stubs, dashboard, scheduler, and notifications. **Scanner execution is deferred.**

## Architecture

```
                 ┌─────────────┐
                 │  Frontend   │ :3000
                 │  (Next.js)  │
                 └──────┬──────┘
                        │
                 ┌──────▼──────┐
                 │ API Gateway │ :8000
                 └──────┬──────┘
      ┌─────────┬───────┼───────┬──────────┬────────────┐
      ▼         ▼       ▼       ▼          ▼            ▼
   Auth:8001  Orch:8002 Dash:8003 Sched:8004  Notify:8005  Intel:8006
      │         │       │       │          │
      └────┬────┴───┬───┴───┬───┴────┬─────┘
           ▼        ▼       ▼        ▼
        Postgres  Redis  RabbitMQ  (events)
```

See [docs/architecture.md](docs/architecture.md) for workflow stages, events, security, and observability.

## Services

| Service | Port | Role |
|---------|-----:|------|
| api-gateway | 8000 | Reverse proxy |
| auth-service | 8001 | Auth, JWT, RBAC |
| scan-orchestrator | 8002 | Scan job lifecycle (no scanners) |
| dashboard-backend | 8003 | Overview / findings stubs |
| scheduler | 8004 | Cron schedules + trigger events |
| notification-service | 8005 | Notification records (stub delivery) |
| target-intelligence | 8006 | Target intelligence (Asset Discovery Stage 1) |
| asset-discovery | 8007 | External attack surface / DNS discovery |
| asset-classification | 8008 | Passive DNS/IP classification |
| infrastructure-discovery | 8009 | Ports, services, tech (no vuln scan) |
| web-enumeration | 8010 | Live HTTP probe, path discovery, API discovery |
| vulnerability-intelligence | 8011 | Vuln scanners (Nuclei/Nikto/ZAP/testssl/sslscan/Nmap NSE) + secret scanners |
| frontend | 3000 | Login + dashboard UI |
| postgres | 5432 | Multi-schema DB |
| redis | 6379 | Cache / sessions |
| rabbitmq | 5672 / 15672 | Events + management UI |

## Repository layout

```
services/            one folder per microservice (app/, alembic/, tests/, Dockerfile)
packages/            sentinel_common — shared auth, DB, Redis, messaging, FastAPI factory
frontend/            Next.js control plane
infrastructure/      k8s/ raw manifests, helm/ chart
scripts/             bootstrap, migrations, DB init, pipeline verifiers
scripts/graphify/    code-graph dashboard + Gaussian space tooling (writes to graphify-out/)
tests/e2e/           cross-service pipeline tests
docs/                guides, architecture, schema, api-contracts/, assets/ (screenshots)
```

## Getting started

### Prerequisites

- Docker + Docker Compose v2
- (Optional) Node 22+, Python 3.11+ for local service/frontend work

### Bootstrap (recommended)

```bash
./scripts/bootstrap.sh
# or
make bootstrap
```

This will:

1. `docker compose up -d --build`
2. Wait for auth-service health
3. Run Alembic migrations (`scripts/migrate-all.sh`)
4. Seed the default admin user

### Manual

```bash
make up
make migrate
make seed
```

### URLs

| Surface | URL |
|---------|-----|
| Frontend | http://localhost:3000 |
| API gateway | http://localhost:8000 |
| RabbitMQ UI | http://localhost:15672 (`sentinel` / `sentinel_mq_password`) |

### Default admin

```
admin@sentinel.local
ChangeMe123!
```

Change this immediately outside local development.

### Frontend only

```bash
make frontend
# or
cd frontend && npm install && npm run dev
```

Set `NEXT_PUBLIC_API_URL` (default `http://localhost:8000`) — see `frontend/.env.example`.

### Makefile targets

| Target | Action |
|--------|--------|
| `make up` | Compose up --build |
| `make down` | Compose down |
| `make logs` | Follow logs |
| `make migrate` | Alembic all services |
| `make seed` | Seed admin via auth-service |
| `make test` | Common package tests + frontend typecheck and tests |
| `make lint` | Syntax-check common package and all services |
| `make frontend` | Local Next.js dev server |
| `make bootstrap` | Full local bring-up |
| `make graph` | Refresh the graphify code graph + dashboard |

## Docs

- [How it works](docs/HOW_IT_WORKS.md) — start here after a pull
- [Deployment](docs/DEPLOYMENT.md) — production Compose, TLS proxy, Kubernetes/Helm, backups
- [Architecture](docs/architecture.md)
- [Database schema](docs/database-schema.md)
- [API contracts](docs/api-contracts/README.md)
- [Helm chart](infrastructure/helm/sentinel-core/README.md)

## Deferred items

- Real notification providers (email, Slack, Teams, Google Chat, webhook, SIEM) — in-app is implemented
- Some OSINT / fingerprint plugins without API keys or binaries
- Production secret management (K8s secrets are placeholders)

## License

Proprietary — internal use unless otherwise stated.
