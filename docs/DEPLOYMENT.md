# Deployment Guide

How to run Sentinel Core (Argus) outside a laptop. There are two supported paths:

| Path | When to use | Status |
|------|-------------|--------|
| **Docker Compose on one host** | First production/staging deploy, small teams, single VM | Works today; covers all 13 services |
| **Kubernetes (raw manifests or Helm)** | Multi-node, HA, managed clusters | Scaffolded, but behind Compose. See [Kubernetes gaps](#known-gaps-before-kubernetes-works) |

Use Compose unless you already run Kubernetes.

---

## 1. What gets deployed

### Application services

| Service | Port | Notes |
|---------|-----:|-------|
| frontend | 3000 | Next.js standalone build. `NEXT_PUBLIC_API_URL` is baked in at build time |
| api-gateway | 8000 | The only backend the browser talks to |
| auth-service | 8001 | JWT/RBAC, owns the `auth` schema, runs the admin seed |
| scan-orchestrator | 8002 | Pipeline worker |
| dashboard-backend | 8003 | |
| scheduler | 8004 | Cron ticks (`SCHEDULER_TICK_SECONDS`) |
| notification-service | 8005 | In-app only; external delivery is a stub |
| target-intelligence | 8006 | Calls crt.sh, BGPView, RDAP; optional Shodan/Censys |
| asset-discovery | 8007 | Optional SecurityTrails/Chaos/OTX/urlscan keys |
| asset-classification | 8008 | DNS/IP classification |
| infrastructure-discovery | 8009 | Masscan/Naabu/Nmap/Gowitness. Needs `NET_RAW` + `NET_ADMIN` and a screenshots volume |
| web-enumeration | 8010 | Katana, Kiterunner, OpenAPI discovery |
| vulnerability-intelligence | 8011 | Nuclei, Nikto, Nmap NSE, testssl, sslscan, ZAP, TruffleHog, Gitleaks. Heaviest image |

### Data plane

| Component | Port | Volume |
|-----------|-----:|--------|
| Postgres 16 | 5432 | `postgres_data` |
| Redis 7 | 6379 | none (cache/sessions) |
| RabbitMQ 3.13 | 5672 / 15672 (UI) | none |

Other volumes: `infra_screenshots` (Gowitness output) and `vuln_raw_data` (raw scanner blobs and CSV imports).

### Request flow

```
Browser ──HTTPS──► Reverse proxy (Caddy / Nginx / Ingress)
                    ├── /api/*, /gateway/*, /health*  ──► api-gateway:8000 ──► services :8001–8011
                    └── everything else               ──► frontend:3000
```

The frontend calls `${NEXT_PUBLIC_API_URL}/api/v1/...`. If the proxy serves both on one domain, set `NEXT_PUBLIC_API_URL` to that domain (for example `https://argus.example.com`).

---

## 2. Sizing

Images that bundle scanners are large. `vulnerability-intelligence` includes Java (for ZAP) and Nuclei templates. `infrastructure-discovery` includes headless Chromium.

| Load | vCPU | RAM | Disk |
|------|-----:|----:|-----:|
| Minimum (demo, one scan at a time) | 4 | 8 GB | 40 GB |
| Recommended | 8 | 16 GB | 80 GB+ |

Disk grows with Postgres data, screenshots, and raw scan output.

---

## 3. Docker Compose deployment (single host)

### 3.1 Prerequisites

- Linux VM (Ubuntu 22.04/24.04 or Debian 12), x86_64 or arm64
- Docker Engine + Docker Compose v2
- A DNS record (for example `argus.example.com`) pointing at the VM
- Firewall: allow inbound `22`, `80`, `443` only

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker "$USER"   # log out and back in
git clone <repo-url> sentinel-core && cd sentinel-core
```

### 3.2 Why the stock compose file isn't production-ready

`docker-compose.yml` is tuned for local development:

- `APP_ENV` / `ENVIRONMENT` are `development`
- Postgres, RabbitMQ and JWT secrets are hardcoded dev values in `x-shared-env`, `postgres`, and `rabbitmq`
- `CORS_ORIGINS` lists only `localhost`
- Every service publishes its port on `0.0.0.0`, including Postgres, Redis and RabbitMQ
- `frontend` is built with `NEXT_PUBLIC_API_URL=http://localhost:8000`

Don't edit the base file. Add a production override and an `.env` file.

### 3.3 Create the production `.env`

Generate secrets:

```bash
openssl rand -hex 32   # JWT_SECRET / SECRET_KEY
openssl rand -hex 24   # POSTGRES_PASSWORD
openssl rand -hex 24   # RABBITMQ_PASSWORD
```

`.env` in the repo root (gitignored, never commit it):

```dotenv
PUBLIC_URL=https://argus.example.com

POSTGRES_PASSWORD=<generated>
RABBITMQ_PASSWORD=<generated>
JWT_SECRET=<generated-64-hex-chars>

# Optional enrichment keys (leave blank to skip that provider)
NVD_API_KEY=
ABUSEIPDB_API_KEY=
VIRUSTOTAL_API_KEY=
SHODAN_API_KEY=
CENSYS_API_ID=
CENSYS_API_SECRET=
SECURITYTRAILS_API_KEY=
CHAOS_API_KEY=
OTX_API_KEY=
URLSCAN_API_KEY=

# Optional local/remote LLM analysis
AI_ENABLED=false
# AI_MODEL=gemma4:e4b
# AI_BASE_URL=http://ollama:11434
```

### 3.4 Create `docker-compose.prod.yml`

Compose merges this on top of the base file. Environment keys override the base values. The `!reset` tag (Compose v2.24+) removes the published port lists so internal services are only reachable on the Docker network. `!override` replaces the list instead of appending to it.

```yaml
x-prod-env: &prod-env
  APP_ENV: production
  ENVIRONMENT: production
  POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set in .env}
  DATABASE_URL: postgresql+asyncpg://sentinel:${POSTGRES_PASSWORD}@postgres:5432/sentinel
  RABBITMQ_URL: amqp://sentinel:${RABBITMQ_PASSWORD:?set in .env}@rabbitmq:5672/
  SECRET_KEY: ${JWT_SECRET:?set in .env}
  JWT_SECRET: ${JWT_SECRET}
  CORS_ORIGINS: ${PUBLIC_URL:?set in .env}

services:
  postgres:
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    ports: !reset []
    restart: unless-stopped

  redis:
    ports: !reset []
    restart: unless-stopped

  rabbitmq:
    environment:
      RABBITMQ_DEFAULT_PASS: ${RABBITMQ_PASSWORD}
    ports: !reset []
    restart: unless-stopped

  auth-service:              { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  scan-orchestrator:         { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  dashboard-backend:         { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  scheduler:                 { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  notification-service:      { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  target-intelligence:       { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  asset-discovery:           { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  asset-classification:      { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  infrastructure-discovery:  { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  web-enumeration:           { environment: *prod-env, ports: !reset [], restart: unless-stopped }
  vulnerability-intelligence: { environment: *prod-env, ports: !reset [], restart: unless-stopped }

  api-gateway:
    environment: *prod-env
    ports: !override ["127.0.0.1:8000:8000"]
    restart: unless-stopped

  frontend:
    build:
      args:
        NEXT_PUBLIC_API_URL: ${PUBLIC_URL}
    environment:
      NEXT_PUBLIC_API_URL: ${PUBLIC_URL}
    ports: !override ["127.0.0.1:3000:3000"]
    restart: unless-stopped
```

Compose merges environment maps key by key, so per-service values in the base file (`SERVICE_NAME`, `SERVICE_PORT`, tuning knobs) are kept.

Check the merged result before starting anything:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml config | less
```

Optional shortcut so you don't have to repeat `-f` on every command:

```bash
export COMPOSE_FILE=docker-compose.yml:docker-compose.prod.yml
```

The rest of this guide assumes `COMPOSE_FILE` is set.

### 3.5 TLS reverse proxy (Caddy)

Caddy obtains and renews Let's Encrypt certificates automatically. Install it on the host (`apt install caddy`) and put this in `/etc/caddy/Caddyfile`:

```caddyfile
argus.example.com {
    encode gzip

    @backend path /api/* /gateway/* /health*
    handle @backend {
        reverse_proxy 127.0.0.1:8000 {
            transport http {
                read_timeout 120s
            }
        }
    }

    handle {
        reverse_proxy 127.0.0.1:3000
    }

    request_body {
        max_size 10MB
    }
}
```

```bash
sudo systemctl reload caddy
```

<details>
<summary>Nginx equivalent</summary>

```nginx
server {
    listen 443 ssl http2;
    server_name argus.example.com;

    ssl_certificate     /etc/letsencrypt/live/argus.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/argus.example.com/privkey.pem;

    client_max_body_size 10m;

    location ~ ^/(api|gateway|health) {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 120s;
    }

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

server {
    listen 80;
    server_name argus.example.com;
    return 301 https://$host$request_uri;
}
```

Get the certificate with `certbot --nginx -d argus.example.com`.
</details>

### 3.6 Build, migrate, seed

```bash
docker compose up -d --build          # first build takes a while (scanner images)
docker compose ps                     # wait until everything is "healthy"

bash ./scripts/migrate-all.sh         # Alembic upgrade head in every service container
docker compose exec -T auth-service python -m scripts.seed
```

On a fresh database, `scripts/init-db.sql` runs automatically and creates the per-service schemas. It only runs when the `postgres_data` volume is empty.

### 3.7 First login

1. Open `https://argus.example.com`.
2. Log in as `admin@sentinel.local` / `ChangeMe123!`. These are hardcoded in `services/auth-service/scripts/seed.py`.
3. Change the admin password right away, or create your own `super_admin` user and disable the seeded one.

### 3.8 Smoke test

```bash
curl -fsS https://argus.example.com/health/live
curl -fsS -X POST https://argus.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@sentinel.local","password":"<new-password>"}'
```

Then start a small scan in the UI against a target you're authorized to test, and watch `docker compose logs -f scan-orchestrator vulnerability-intelligence`.

---

## 4. Operating the Compose deployment

### Updating to a new version

```bash
git pull
docker compose up -d --build
bash ./scripts/migrate-all.sh
```

Rebuild `frontend` whenever `PUBLIC_URL` changes. The URL is compiled into the JS bundle.

### Logs and status

```bash
docker compose ps
docker compose logs -f --tail=200 <service>
docker stats
```

RabbitMQ UI isn't published in production. To reach it, bind it to loopback in `docker-compose.prod.yml`:

```yaml
  rabbitmq:
    ports: !override ["127.0.0.1:15672:15672"]
```

Then tunnel from your laptop and open `http://localhost:15672`:

```bash
ssh -L 15672:127.0.0.1:15672 user@server
```

### Backups

Postgres holds everything that matters: users, scans, findings, schedules.

```bash
# backup
docker compose exec -T postgres pg_dump -U sentinel -Fc sentinel > backup-$(date +%F).dump

# restore (into an empty database)
docker compose exec -T postgres pg_restore -U sentinel -d sentinel --clean --if-exists < backup-YYYY-MM-DD.dump
```

Schedule the backup with cron and copy dumps off the host (S3, B2, etc.). Back up the `vuln_raw_data` and `infra_screenshots` volumes too if you need raw evidence.

### Rotating secrets

- **JWT secret:** change `JWT_SECRET`, then `docker compose up -d`. Every user is logged out.
- **Postgres password:** run `ALTER USER sentinel PASSWORD '...'` inside Postgres first, then update `.env` and restart. Changing `.env` alone does not change an already-initialized database.
- **RabbitMQ password:** run `rabbitmqctl change_password sentinel '...'` in the container, then update `.env` and restart.

### Resource tuning knobs

All are environment variables on the relevant service. Defaults are in `docker-compose.yml`.

| Variable | Service | Effect |
|----------|---------|--------|
| `VI_WORKER_CONCURRENCY`, `VI_ASSET_CONCURRENCY`, `VI_PER_TARGET_PLUGIN_CONCURRENCY` | vulnerability-intelligence | Parallel scans, assets and plugins |
| `VI_MAX_ASSETS_PER_SCAN` | vulnerability-intelligence | Hard cap on assets per job (200) |
| `VI_PLUGIN_ZAP_ENABLED`, `VI_PLUGIN_ZAP_MAX_ASSETS` | vulnerability-intelligence | ZAP is memory hungry. Disable it on small hosts |
| `ID_WORKER_CONCURRENCY`, `ID_SCAN_RATE_LIMIT`, `ID_MASSCAN_RATE_LIMIT` | infrastructure-discovery | Port-scan parallelism and packet rate |
| `WE_PROBE_CONCURRENCY`, `WE_MAX_HOSTS_PER_SCAN` | web-enumeration | HTTP probe fan-out |
| `AD_WORKER_CONCURRENCY`, `AC_DNS_CONCURRENCY` | asset-discovery / classification | DNS fan-out |

---

## 5. Kubernetes deployment

### 5.1 What exists

| Path | Contents |
|------|----------|
| `infrastructure/k8s/` | Namespace, ConfigMap, placeholder Secret, Postgres/Redis/RabbitMQ StatefulSets, Ingress, one manifest per service under `services/` |
| `infrastructure/helm/sentinel-core/` | Helm chart for app services only. Data plane comes from `infrastructure/k8s/` or managed services |
| `.github/workflows/cd.yml` | On `v*` tags, builds and pushes images to `ghcr.io/<owner>/sentinel-core/<service>` |

### 5.2 Known gaps before Kubernetes works

These manifests lag behind `docker-compose.yml`. Fix them before relying on Kubernetes.

1. **CD only builds 7 of 13 images.** `cd.yml` is missing `target-intelligence`, `asset-discovery`, `asset-classification`, `infrastructure-discovery`, `web-enumeration`, `vulnerability-intelligence`. It also hardcodes `NEXT_PUBLIC_API_URL=http://localhost:8000` for the frontend build.
2. **Helm chart lists only 7 services.** `values.yaml` `services:` and `templates/configmap.yaml` upstream URLs are missing the same six.
3. **Raw manifests are missing services.** `infrastructure/k8s/services/` has no `web-enumeration.yaml` or `vulnerability-intelligence.yaml`. `configmap.yaml` lacks `WEB_ENUM_SERVICE_URL` and `VULNERABILITY_SERVICE_URL`.
4. **Image names disagree.** CD pushes `ghcr.io/<owner>/sentinel-core/<svc>`, Helm defaults to `ghcr.io/sentinel-core/<svc>`, and raw manifests use `sentinel-core/<svc>:latest`. Pick one.
5. **Scanner pods need extras:**
   - `infrastructure-discovery`: `securityContext.capabilities.add: [NET_RAW, NET_ADMIN]` and a PVC at `/app/data/screenshots`
   - `vulnerability-intelligence`: PVC at `/var/sentinel/vuln-raw`
   - Both need more than the chart's shared `512Mi` limit. Plan for 2–4 Gi.
6. **DB init ConfigMap.** `postgres.yaml` mounts an optional `sentinel-db-init` ConfigMap that nothing creates. Without it the schemas from `scripts/init-db.sql` won't exist.
7. **No migration/seed Job.** You must run Alembic for every service and the auth seed yourself (see 5.4).
8. **CORS.** Neither ConfigMap sets `CORS_ORIGINS`. Add your public URL.

### 5.3 Install (once the gaps are fixed)

```bash
# images
git tag v0.1.0 && git push origin v0.1.0    # triggers cd.yml

# namespace + data plane
kubectl apply -f infrastructure/k8s/namespace.yaml
kubectl -n sentinel-core create configmap sentinel-db-init --from-file=01-init-db.sql=scripts/init-db.sql
kubectl -n sentinel-core create secret generic sentinel-core-secrets \
  --from-literal=POSTGRES_PASSWORD=... \
  --from-literal=JWT_SECRET=... \
  --from-literal=SECRET_KEY=... \
  --from-literal=RABBITMQ_DEFAULT_USER=sentinel \
  --from-literal=RABBITMQ_DEFAULT_PASS=... \
  --from-literal=DATABASE_URL='postgresql+asyncpg://sentinel:...@postgres:5432/sentinel' \
  --from-literal=RABBITMQ_URL='amqp://sentinel:...@rabbitmq:5672/'
kubectl apply -f infrastructure/k8s/configmap.yaml
kubectl apply -f infrastructure/k8s/postgres.yaml -f infrastructure/k8s/redis.yaml -f infrastructure/k8s/rabbitmq.yaml

# app services via Helm
helm upgrade --install sentinel-core ./infrastructure/helm/sentinel-core \
  --namespace sentinel-core \
  --set image.registry=ghcr.io/<owner>/sentinel-core \
  --set image.tag=0.1.0 \
  --set ingress.host=argus.example.com \
  --set config.nextPublicApiUrl=https://argus.example.com \
  --set secrets.postgresPassword=... \
  --set secrets.jwtSecret=... \
  --set secrets.rabbitmqPassword=...
```

The Helm chart renders its own Secret (`<release>-secrets`) from `secrets.*`. For real clusters, replace that with External Secrets or Sealed Secrets rather than passing values on the command line.

For TLS, install cert-manager and add the usual annotations:

```yaml
ingress:
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
    nginx.ingress.kubernetes.io/proxy-body-size: "10m"
    nginx.ingress.kubernetes.io/proxy-read-timeout: "120"
```

### 5.4 Migrations and seed on Kubernetes

Until a migration Job exists, exec into each pod:

```bash
for svc in auth-service scan-orchestrator dashboard-backend scheduler notification-service \
           target-intelligence asset-discovery asset-classification infrastructure-discovery \
           web-enumeration vulnerability-intelligence; do
  kubectl -n sentinel-core exec deploy/$svc -- alembic upgrade head
done
kubectl -n sentinel-core exec deploy/auth-service -- python -m scripts.seed
```

The list matches `scripts/migrate-all.sh`. Keep the two in sync.

---

## 6. Optional: AI analysis

`AI_ENABLED=false` by default. To turn it on:

- **Ollama on the same host:** add an `ollama` service to the override (or run it on the host) and set `AI_BASE_URL=http://ollama:11434` (in-network) or `http://host.docker.internal:11434` (host install; the base compose already adds the `host-gateway` mapping). Pull the model first: `ollama pull <AI_MODEL>`.
- **GPU node / remote endpoint:** point `AI_BASE_URL` at it. Keep `AI_CONCURRENCY=1` unless the backend can handle more.
- `AI_TIMEOUT_SECONDS` (240) may need raising on CPU-only inference.

---

## 7. Security checklist

- [ ] All `CHANGE_ME` / dev secrets replaced; `.env` not committed
- [ ] Only 80/443 (and SSH) reachable from the internet; Postgres, Redis, RabbitMQ and service ports not published
- [ ] HTTPS enforced; HTTP redirects to HTTPS
- [ ] `CORS_ORIGINS` set to the public URL only
- [ ] Seeded admin password changed
- [ ] Postgres backups scheduled and restore tested
- [ ] Host OS auto-updates and SSH key-only login
- [ ] **Scanning authorization:** the scanners send real traffic (Masscan, Naabu, Nmap, Nuclei, Nikto, ZAP). Only scan assets you have written permission to test, and check your hosting provider's acceptable-use policy. Many clouds require notice or forbid outbound scanning, and Masscan's packet rate can trip abuse detection (`ID_MASSCAN_RATE_LIMIT`).

---

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| Login page loads but every request fails / CORS error | `NEXT_PUBLIC_API_URL` still `http://localhost:8000`, or `CORS_ORIGINS` wrong | Set `PUBLIC_URL`, rebuild frontend (`docker compose build frontend && docker compose up -d frontend`) |
| `relation "..." does not exist` | Migrations not run | `bash ./scripts/migrate-all.sh` |
| `schema "..." does not exist` | `init-db.sql` skipped because the volume already existed | Run `scripts/init-db.sql` manually with `psql`, then migrate |
| Postgres auth failures after changing `.env` | Password only applies on first init | `ALTER USER` inside Postgres (see Rotating secrets) |
| `vulnerability-intelligence` or `infrastructure-discovery` restarting | OOM | More RAM, lower concurrency, or `VI_PLUGIN_ZAP_ENABLED=false` |
| Masscan finds nothing | Missing `NET_RAW`/`NET_ADMIN` | Base compose adds them; on Kubernetes add the securityContext. Naabu still covers port discovery without them |
| `api-gateway` never becomes healthy | It waits for every upstream to be healthy | `docker compose ps` to find the unhealthy dependency and check its logs |
| Build fails downloading Nuclei/ZAP/TruffleHog | GitHub rate limiting or no egress | Retry, or build on a machine with internet access and push images to a registry |

---

## Related docs

- [How it works](HOW_IT_WORKS.md)
- [Architecture](architecture.md)
- [Database schema](database-schema.md)
- [API contracts](api-contracts/README.md)
- [Helm chart README](../infrastructure/helm/sentinel-core/README.md)
