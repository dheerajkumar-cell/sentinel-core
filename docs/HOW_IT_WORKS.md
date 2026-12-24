# How Sentinel Core works

This is the map of the product as it runs today. Read this first if you just pulled the repo. Scanner coverage is in [SCAN_COVERAGE.md](SCAN_COVERAGE.md). OpenVAS host-scan steps for each cloud are in [cloud-scans/README.md](cloud-scans/README.md).

Sentinel Core (UI name: **Argus**) is a local Docker stack: FastAPI services behind an API gateway, a Next.js control plane, Postgres, Redis, and RabbitMQ. You log in, point it at a domain or organization, and it walks an attack-surface pipeline: find names → classify them → scan live external hosts → optionally probe for vulns and ask the AI layer about the results.

---

## After you pull

```bash
git pull
docker compose up -d --build
make migrate
# first time on a machine only:
make seed
```

Open [http://localhost:3000](http://localhost:3000). Default admin is `admin@sentinel.local` / `ChangeMe123!`.

`make migrate` runs Alembic in each running service container, including notification-service revision `003_in_app` (`severity`, `category`, `read_at`). Migrations are **not** applied automatically on container start. If a service is unhealthy after pull, rebuild that service, then migrate again.

---

## What you see in the UI

| Page | What it is |
|------|------------|
| **Overview** | Dashboard counts (scans, findings stubs, risk). |
| **Scans** | Create a scan **now**, a **one-time** schedule, or a **recurring** interval. List recent scan jobs. **Remove** or **Edit target** on any schedule (wrong domain, created by mistake). |
| **Asset Scan** (`/discovery`) | The real pipeline UI. Run or restore Target Intelligence → Discovery → Classification → Infrastructure → optional Web Enum and Vuln Intel. Screenshots and per-host infra detail live here. |
| **Vuln Intel** | Vulnerability scan jobs, findings, exports. Can be started from infra results. |
| **AI Intelligence** | On-demand analysis of a completed scan. |
| **Security Copilot** | Chat over scan/finding context. |
| **Bell** (header) | In-app notifications (scan completed, high/critical findings, sync alerts). Mark one or all read. |

All UI calls go to the gateway at `:8000`. The gateway proxies `/api/v1/<service>/...` to the matching container.

---

## Two ways a pipeline starts

### 1. Asset Scan page (manual, most common)

The browser drives each stage in order and **pushes the previous JSON** into the next service (classification needs discovery, infra needs classification, VI needs infra).

On load, the page restores the latest completed jobs for the same target so you do not lose classified assets, infra rows, or screenshots after refresh.

### 2. Scans page / scheduler (orchestrated)

Creating a scan (or a due schedule) writes a row in `orchestrator.scan_jobs` and publishes `scan.requested` on RabbitMQ.

`PipelineWorker` in scan-orchestrator consumes that message and calls the same downstream HTTP APIs in order:

**Target Intelligence → Asset Discovery → Asset Classification → Infrastructure Discovery → Web Enumeration → Vulnerability Intelligence**

Non-critical stage failures are logged and the pipeline continues with whatever it has. If there is no infrastructure result, vulnerability is skipped and the scan is marked failed. When it finishes it publishes `scan.completed`, `finding.created` (per finding), and `notification.send`.

While a stage is polling, the worker heartbeats `updated_at`. Jobs that sit in `queued`/`running` with **no heartbeat for 20 minutes** (worker crash, lost message) are marked `failed` (`stale_or_interrupted`). A scan that has been running for an hour but is still progressing is **not** stale. You can also **Cancel** a queued/running scan on the Scans page.

---

## The asset pipeline (what each stage actually does)

Think of one **target** (usually a domain). Each stage writes its own job + JSON blob in its Postgres schema.

```
Target (example.com)
    │
    ▼
Target Intelligence (:8006)
    WHOIS / DNS / ASN / certs / optional OSINT
    │
    ▼
Asset Discovery (:8007)
    Subdomains and resolved IPs (crt.sh, DNS brute, optional APIs)
    │
    ▼
Asset Classification (:8008)
    Label every hostname: Live/Dead, External/Internal, cloud, CDN, dangling DNS
    │
    ▼
Infrastructure Discovery (:8009)
    Port / service / HTTP / tech / screenshot on a *subset* of those hosts
    │
    ├──────────► Web Enumeration (:8010)   live HTTP paths (optional)
    │
    └──────────► Vulnerability Intelligence (:8011)
                 Nuclei / Nikto / Nessus / testssl / Nmap NSE / … on infra assets
                 then OpenVAS (opt-in) on the ports Nmap NSE found
```

### Classified assets vs infra assets

They are the **same hostnames at two stages**, not two inventories.

**Classified** = “what kind of name is this?”

- Built from discovery (passive DNS/IP rules, optional DNS enrich).
- Fields: `asset_state`, `exposure`, `internet_reachable`, cloud, CDN, dangling, DNS health.
- Includes dead, internal, and dangling names. This is the full inventory.

**Infra** = “what is listening?”

- Built only from classification.
- Fields: ports, services, HTTP title/headers, technologies, screenshots.
- Only hosts that pass the **scan gate** get a real scan. The Asset Scan table **hides skipped rows**.

### Who gets scanned vs skipped (infra)

Defaults in Compose: `ID_INCLUDE_INTERNAL=false`, `ID_INCLUDE_DEAD=false`, cap `ID_MAX_ASSETS_PER_SCAN=200`.

A classified host is **scanned** only if:

1. `asset_state` is exactly `Live` (DNS resolved to IPs).
2. It is treated as internet-reachable:
   - if `internet_reachable` is set, **that flag wins**;
   - if it is missing, `exposure == External` is the fallback.

Otherwise it is stored as `skipped: true` with a `skipped_reason` (not Live, or not internet-reachable). Internal Live hosts and Dead/Unknown hosts are skipped unless the include flags are turned on.

Classification **Live** and **External** are **separate counts**. Many Live names are Internal (private IPs). Many External names are Dead (dangling DNS). Infra wants the overlap: Live **and** reachable.

A host that **is** scanned still appears in the infra table even if no ports or HTTP were found. Those are plugin skips, not asset skips.

Infrastructure Summary:

- **Total Hosts** = scanned + skipped
- **Scanned** = rows you see in the table

---

## Vulnerability, AI, and reports

- **Vuln Intel** consumes infrastructure results (or a CSV). It plans scanners per asset. Empty plans are common for dead compute names that never had HTTP/ports.
- Bulk jobs skip ZAP when there are many assets (`VI_PLUGIN_ZAP_MAX_ASSETS`). Hostname web-probe is not repeated if already attempted.
- **Version → KEV matching** (`VI_VERSION_MATCH_ENABLED`) compares fingerprinted product versions (Nmap version, `Server` / `X-Powered-By` / `X-Jenkins` headers, detected technologies) against a curated rule table of KEV-listed CVEs (`version_rules.py`). Matches are `scanner=version_match` findings carrying a `version_match` block, with lower confidence and a backport caveat. They count as verified only when a real scanner reports the same CVE and the correlator merges the two.
- **Attack-surface analysis** (`VI_ATTACK_SURFACE_ENABLED`) runs after risk scoring and stores `attack_surface` on the scan result: per-asset exposure scores, rule-based attack paths mapped to MITRE ATT&CK techniques (every step cites finding IDs or discovered services), ranked priorities, and limitations. It is fully deterministic; no LLM is involved. `GET /api/v1/vulnerability/scan/{scan_id}/attack-surface` returns it, computing it on demand for older scans (without version matching).
- **AI Intelligence** analyzes a **completed** scan on demand (not a live scanner).
- **Security Copilot** answers questions using stored scan/finding context.
- Combined CSV/PDF reports are built in the frontend from the JSON the pipeline already stored.

---

## Schedules

Scheduler (`:8004`) stores one-time (`run_at`), interval (`every N minutes/hours/days`), or cron rows.

When due, it emits `schedule.trigger`; orchestrator creates a scan job and the pipeline worker picks it up.

On **Scans → Scheduled & recurring**:

- **Remove** deletes the schedule (future runs stop; in-flight scans are not cancelled).
- **Edit target** PATCHes name/domain if you typo’d it.

API: `POST/GET /api/v1/schedules`, `PATCH/DELETE /api/v1/schedules/{id}`.

---

## Notifications

Delivery to Slack/email/SIEM is still a **stub** (`delivery=stub`). In-app is real.

Notification-service:

- Writes rows in schema `notifications` (channel `in_app`, plus `severity`, `category`, `read_at`).
- `NotificationEventConsumer` listens on `scan.completed`, `finding.created`, `notification.send`.
- `SyncMonitor` periodically checks pipeline health and can raise `sync_alert`.
- API: list, `GET /unread-count`, `POST /{id}/read`, `POST /mark-all-read`.

The header bell polls unread count about every 15 seconds.

---

## Events (RabbitMQ)

Exchange: `sentinel.events` (topic).

| Routing key | Who publishes | Who consumes |
|-------------|----------------|--------------|
| `scan.requested` | Orchestrator (create scan) | `PipelineWorker` |
| `scan.completed` | Pipeline worker | Notification consumer, others |
| `finding.created` | Pipeline worker | Notification consumer (critical/high only for individual alerts) |
| `notification.send` | Pipeline worker / any | Notification consumer |
| `schedule.trigger` | Scheduler | Orchestrator (create scan) |

---

## Services and ports

| Service | Port | Schema | Role |
|---------|-----:|--------|------|
| frontend | 3000 | — | Argus UI |
| api-gateway | 8000 | — | JWT-aware reverse proxy |
| auth-service | 8001 | `auth` | Login, users, RBAC |
| scan-orchestrator | 8002 | `orchestrator` | Scan jobs + pipeline worker |
| dashboard-backend | 8003 | `dashboard` | Overview stubs |
| scheduler | 8004 | `scheduler` | One-time / recurring schedules |
| notification-service | 8005 | `notifications` | In-app notifications (external delivery stub) |
| target-intelligence | 8006 | `intelligence` | WHOIS / DNS / ASN / certs |
| asset-discovery | 8007 | `discovery` | Subdomains / IPs |
| asset-classification | 8008 | `classification` | Live/dead, exposure, cloud/CDN |
| infrastructure-discovery | 8009 | `infrastructure` | Ports, HTTP, tech, screenshots |
| web-enumeration | 8010 | `web_enum` | Live HTTP path enum |
| vulnerability-intelligence | 8011 | `vulnerability` | Planned vuln/secret scanners |
| postgres | 5432 | all of the above | One DB, one schema per service |
| redis | 6379 | — | Cache |
| rabbitmq | 5672 / 15672 | — | Events |

Shared code lives in `packages/sentinel_common/` (JWT, DB session, Redis, RabbitMQ, FastAPI factory).

---

## What is real vs stubbed

**Real (runs in Docker):** discovery/classification/infra/web-enum/VI plugins that have binaries or HTTP APIs in the image; orchestrator pipeline worker; in-app notifications; schedules; Asset Scan restore; AI/Copilot against stored results.

**Stubbed or limited:** outbound Slack/email/SIEM; some OSINT providers without API keys; Wappalyzer (reserved skip); dashboard findings are still largely placeholders unless VI wrote them.

Do not commit real credentials. Local secrets stay in `.env` / Compose.

---

## Where to look in the repo

| Topic | Path |
|-------|------|
| This guide | `docs/HOW_IT_WORKS.md` |
| Service map / security | `docs/architecture.md` |
| Tables / columns | `docs/database-schema.md` |
| Per-stage plugin audit | `docs/PIPELINE_AUDIT.md` |
| Pipeline HTTP client | `services/scan-orchestrator/app/application/services/pipeline_client.py` |
| Pipeline worker | `services/scan-orchestrator/app/infrastructure/worker/pipeline_worker.py` |
| Infra scan gate | `services/infrastructure-discovery/app/application/services/asset_selector.py` |
| Screenshot files | `services/infrastructure-discovery/app/application/services/screenshot_store.py` |
| In-app consumer | `services/notification-service/app/infrastructure/consumers/event_consumer.py` |
| Asset Scan UI | `frontend/src/app/discovery/page.tsx` |
| Schedules UI | `frontend/src/app/scans/page.tsx` |
| Bring-up | `scripts/bootstrap.sh`, `scripts/migrate-all.sh` |

For “is this plugin actually installed in the image?” use `docs/PIPELINE_AUDIT.md`. This file is the product story; that file is the implementation checklist.
