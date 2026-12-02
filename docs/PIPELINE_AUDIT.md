# Sentinel Core pipeline audit

End-to-end path under review:

`Target → Target Intelligence → Asset Discovery → Asset Classification → Infrastructure Discovery → Vulnerability Intelligence → Normalization → Correlation → Results API`

Handoff is still **JSON between stages**. The Asset Scan UI (`frontend/src/app/discovery/page.tsx`) pushes each blob into the next service. Scan-orchestrator also has a `PipelineWorker` that consumes `scan.requested` and calls the same HTTP APIs (TI → AD → AC → ID → WE → VI). See [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

**P6 operational entry points (no new services):**
- Deterministic fixture verifier: `scripts/verify_pipeline_e2e.py` (+ `tests/e2e/test_pipeline_e2e.py`)
- Live HTTP chain including VI: `scripts/run_asset_pipeline.py`

Nuclei / Nikto / testssl.sh / Nmap NSE **do execute** inside the VI image when planned.
sslscan, OWASP ZAP (baseline), TruffleHog, Gitleaks, and detect-secrets are also
planned for HTTP(S) assets and skip if their binaries are missing.

---

## Target Intelligence

**Status:** PARTIAL

**Input**
- `POST /api/v1/intelligence/gather` — `{ value, kind: domain|organization|ip|cidr|asn, organization_name? }`
- Does **not** consume Asset Discovery results (UI re-sends the same seed)

**Output**
- Asset Intelligence Object (`schema_version` 2.0.0) on `GET /jobs/{id}/profile`
- Postgres schema `intelligence` (`intelligence_jobs.profile` JSONB)

**Implemented plugins**
- `DnsIntelligenceAdapter`, `WhoisIntelligenceAdapter`, `AsnIntelligenceAdapter`, `CertificateIntelligenceAdapter`, `CloudIntelligenceAdapter`, `OrganizationIntelligenceAdapter`, `PassiveOsintAdapter`

**Actually executable plugins**
- DNS (dnspython), WHOIS/RDAP, BGPView ASN, crt.sh — real
- Cloud / Organization `gather()` — stubs; `enrich()` is real aggregation
- Shodan / Censys — only with API keys
- URLScan, ThreatFox, VT, SecurityTrails, FOFA, BinaryEdge — hard-disabled stubs

**Missing dependencies**
- Optional: `SHODAN_API_KEY`, `CENSYS_API_ID` / `CENSYS_API_SECRET`
- Docker has `curl` + `whois` (sufficient for the core path)

**Blocking issues**
- No service-to-service call into Asset Discovery
- Never emits `resolved_ips_by_host` (Infrastructure selector looks for it; discovery IP index is the real source)
- Org-only targets often complete as `partial`

**Next action**
- Not required for Infra → VI. Optional: emit `resolved_ips_by_host` from DNS A/AAAA.

---

## Asset Discovery

**Status:** PARTIAL (binary coverage improved — see P2)

**Input**
- `POST /api/v1/discovery/scan` — `{ value, kind, organization_name? }`
- Independent of Target Intelligence

**Output**
- `AssetDiscoveryObject` (`object_type: asset_discovery`) on job `result` / `GET .../result`
- Schema `discovery` (`discovery_jobs.result` JSONB)
- No CSV endpoint (frontend builds a combined CSV)

**Implemented plugins**
- Binaries: Subfinder, Amass, Assetfinder, Findomain
- HTTP: crt.sh, Chaos, SecurityTrails, RapidDNS, AlienVault OTX, Common Crawl, URLScan, ASN (BGPView), reverse DNS, organization seed
- DNS brute (`dns_brute`; prefers `dnsx`, else dnspython)
- DNS validation: `dnsx` JSON when available, else dnspython

**Actually executable plugins (stock Docker image)**
- **Subfinder** — ProjectDiscovery **v2.15.0** at `/usr/local/bin/subfinder`
- **dnsx** — ProjectDiscovery release **v1.3.0** at `/usr/local/bin/dnsx` (banner still prints `1.2.3`; upstream tag did not bump the const)
- crt.sh, RapidDNS, OTX (key optional), Common Crawl, URLScan (key optional)
- DNS brute via dnsx (dnspython fallback on timeout/non-zero/missing binary)
- ASN / reverse DNS only for `ip`/`asn`/`cidr` kinds
- Amass / Assetfinder / Findomain still **skip** without binaries (not installed yet)
- Chaos / SecurityTrails skip without keys
- Organization seed is a hostname stub, not org intel

**Missing dependencies**
- Not installed: `amass`, `assetfinder`, `findomain`
- Optional keys: `CHAOS_API_KEY`, `SECURITYTRAILS_API_KEY`

**Blocking issues**
- Classification does not fetch jobs; UI POSTs the full `discovery_result`
- `pipeline_status.next_stage` is `asset_intelligence`, not classification
- Common Crawl index is hardcoded (`CC-MAIN-2024-10-index`) and may 404
- Gateway does not proxy the unauthenticated job WebSocket (UI polls HTTP)

**Next action**
- Optional: bake Amass/Assetfinder/Findomain. Subfinder + dnsx P2 is done.

---

## Asset Classification

**Status:** WORKING

**Input**
- `POST /api/v1/classification/classify` — required `discovery_result` (Asset Discovery Object); optional `intelligence_profile`

**Output**
- `AssetClassificationObject` (`object_type: asset_classification`)
- Per-asset: `hostname`, `fqdn`, `ip[]`, `asset_state`, `exposure`, `internet_reachable`, cloud/CDN/dangling/DNS health
- Schema `classification` (`classification_jobs.result` JSONB)

**Implemented plugins**
- No plugin registry. Rule engine in `classifier.py`: network type, exposure, dangling DNS, cloud/CDN/LB/proxy, email (MX/SPF/DMARC), wildcard, live/dead, DNS health
- `DnsEnricher` fills missing records/IPs (dnspython)

**Actually executable plugins**
- All classifiers execute
- DNS enrich executes when `AC_DNS_LOOKUP_ENABLED=true` (default)

**Missing dependencies**
- None for the classify path (`httpx` in requirements is unused)

**Blocking issues**
- `pipeline_status.next_stage` is `asset_scan_report` instead of `infrastructure_discovery`
- No pull-by-job-id; caller must POST the blob
- In-memory worker queue (DB `queued` jobs are not reaped on restart)

**Next action**
- Fix `next_stage` label. Not a data-shape blocker for Infrastructure Discovery.

---

## Infrastructure Discovery

**Status:** PARTIAL

**Input**
- `POST /api/v1/infrastructure/scan` — required `classification_result`; optional `discovery_result`, `intelligence_profile`
- Selector (`asset_selector.py`): `asset_state == "Live"` and (`internet_reachable` **or** `exposure == "External"`)

**Output**
- `InfrastructureIntelligenceObject` (`object_type: infrastructure_intelligence`, `schema_version: 1.0.0`)
- Per asset: `hostname`, `ip[]`, `ports[]` (`port`, `protocol`, `state`, `service`, `version`, `tls`, `scanner_sources`, `confidence`), `http`, `technologies[]`
- `GET /jobs/{id}/report` (alias `/result`)
- Schema `infrastructure` (`infrastructure_jobs.result` JSONB)
- **No service CSV export.** Combined CSV is frontend-only (`frontend/src/lib/reports.ts`)

**Implemented plugins**
- Masscan, Naabu, Nmap, HTTPX, WhatWeb, Wappalyzer, Gowitness

**Actually executable plugins (stock Docker image)**
- **Masscan** — apt binary; needs Compose `NET_RAW`/`NET_ADMIN`; skips without IP/CIDR
- **Nmap** — apt binary; skipped if no correlated open ports
- **Naabu** — ProjectDiscovery **v2.6.1** at `/usr/local/bin/naabu` (connect scan; no NET_RAW required)
- **HTTPX** — ProjectDiscovery **v1.10.0** at `/usr/local/bin/httpx` (also `/usr/local/bin/pd-httpx`); Python `httpx` fallback on miss/timeout/failure
- **WhatWeb** — urbanadventurer **v0.6.4** at `/usr/local/bin/whatweb` (`/opt/whatweb`); runs only on httpx-confirmed HTTP(S) URLs
- **Wappalyzer** — stub (`future plugin — not enabled`)
- **Gowitness** — sensepost **3.1.1** at `/usr/local/bin/gowitness`; Chromium `/usr/bin/chromium`; only httpx-confirmed HTTP(S) URLs; files under `ID_SCREENSHOT_DIR`

**Missing dependencies**
- None for the stock screenshot path

**Blocking issues**
- Hostname-only / Masscan-fail path is covered by Naabu connect-scan in the stock image
- k8s Deployment does not grant Masscan raw-socket caps (Naabu does not need them)
- No `infrastructure_job_id` pull from VI

**Next action**
- Optional: k8s screenshot volume. Gowitness P8 is done.

---

## Vulnerability Intelligence

**Status:** PARTIAL (scanners WORKING; Infra object HTTP ingest was missing)

**Input (before this fix)**
- Multipart CSV (`file` / `csv_path`) — flat columns *or* frontend multi-section report
- JSON `{ "target": "<domain|url|ipv4>" }` ad-hoc
- `RunVulnerabilityScan.enqueue(infrastructure=IIO)` existed but **had no route**

**Output**
- `VulnerabilityIntelligenceObject` + normalized `Finding`s
- `GET /scan/{id}/results`, `/findings`, `/export?format=csv|pdf`
- Schema `vulnerability` (`scan_jobs`, `scan_assets`, `findings`, `scanner_evidence`, `plugin_execution_logs`)

**Implemented plugins**
- `NucleiPlugin`, `NiktoPlugin`, `TestsslPlugin`, `NmapNsePlugin`
- `SslscanPlugin`, `ZapPlugin` (baseline/quick only)
- `TrufflehogPlugin`, `GitleaksPlugin`, `DetectSecretsPlugin` (fetched in-scope HTTP bodies; no git clone)

**Actually executable plugins**
- Core four run real binaries in the VI image:
  - Nuclei v3.3.9 + `/root/nuclei-templates`
  - Nikto (`/opt/nikto` + `/usr/local/bin/nikto`)
  - testssl.sh (`/usr/local/bin/testssl.sh`)
  - Nmap (`apt`) with `--script banner,ssl-cert,http-title,http-headers,vuln`
- Additional (baked when install succeeds; otherwise skip):
  - sslscan (`apt`)
  - TruffleHog + Gitleaks (GitHub releases)
  - detect-secrets (pip)
  - OWASP ZAP Linux + JRE (`zap.sh -quickurl` only — not full active scan)
- Skip only if binary missing, target inapplicable, plan excludes them, or circuit breaker

**Missing dependencies**
- ZAP tarball download is best-effort; plugin skips if `zap.sh` is absent
- Secret scanners do not clone git repositories — they scan fetched live HTTP content only
- Alembic `002_vulnerability_scan_assets` must be applied (`scripts/migrate-all.sh` includes this service)

**Blocking issues**
- **P0 (verified):** `POST /scan` accepts `infrastructure_result` and runs planner → worker → results API
- **P3 (verified):** Hostname-only assets without IPs/ports get a lightweight HTTP/HTTPS probe before planning (Nuclei/Nikto/testssl when reachable)
- **P4 (verified):** `NmapNsePlugin` selects service-aware safe NSE scripts from discovered ports (SSH/HTTP/HTTPS/SMB/generic)
- Compose `VI_PLUGIN_TIMEOUT_SECONDS=60` is overridden by plugin manifests (150–180s)
- Hostname 80/443 probes run concurrently for in-scope assets and are skipped when enqueue already recorded `hostname_web_probe`
- `VI_PER_TARGET_PLUGIN_CONCURRENCY` default is 4 (plugins on one host run together)
- OWASP ZAP is skipped on multi-asset jobs (`VI_PLUGIN_ZAP_MAX_ASSETS=1`); single-target scans still run it

**Next action**
- Optional: metadata/`next_stage` docs drift. Finding enrichment P9 is done.

---

## Web Enumeration / API Discovery

**Status:** IMPLEMENTED (web-enum only; no VI handoff)

**Input**
- Existing `POST /api/v1/web-enum/scan` — live HTTP probe + path discovery, then API discovery on confirmed live URLs

**Output**
- `WebEnumerationObject` `schema_version` **1.1.0** with `api_endpoints[]`
- Each endpoint: `method`, `url`, `host`, `path`, `status_code?`, `source` (`katana` | `kiterunner` | `openapi`), `spec_url?`, `operation_id?`
- Dedup key: `(method, url)`. Off-host Katana/Kiterunner/OpenAPI URLs are dropped.

**Plugins**
- **OpenAPI parser** — Python; probes `/openapi.json`, `/swagger.json`, `/swagger/v1/swagger.json`, `/v2/api-docs`, `/v3/api-docs`, `/api-docs` plus spec URLs found by path probe / Katana
- **Katana** v1.7.0 — baked in the web-enumeration image; JS crawl, FQDN scope, API-looking paths only
- **Kiterunner** (`kr` v1.0.2) — baked; `kr brute` with `data/wordlists/api-routes-small.txt` (not the 35MB Assetnote kite)
- Missing binaries skip (`binary_unavailable:*`); the job still completes

**UI**
- Asset Scan (`/discovery` web mode): API endpoint stat + table + CSV `ApiEndpoint` section

**Out of scope**
- No automatic handoff to Vulnerability Intelligence / Nuclei
- No authenticated API scanning or GraphQL introspection

---

## Cross-cutting

| Area | Finding |
|------|---------|
| Gateway routes | Runtime prefixes exist for all five services (`/intelligence`, `/discovery`, `/classification`, `/infrastructure`, `/vulnerability`). `docs/api-contracts/gateway.yaml` is stale. No WebSocket proxy. |
| DB bootstrap | `scripts/init-db.sql` creates `intelligence`, `discovery`, `classification`, `infrastructure`, `vulnerability`. `web_enum` schema is Alembic-only. `docs/database-schema.md` omits pipeline schemas. |
| Migrations | `scripts/migrate-all.sh` includes all pipeline services. Not auto-run on container start. |
| Inter-service HTTP | Classification / Infra / VI do **not** fetch upstream jobs. Only web-enum → discovery (out of this path) and scheduler → VI single-target. |
| Orchestrator | `ScanStage` enums are contracts; workers do not call these engines. |
| Frontend | Discovery page chains D → TI → C → Infra → VI (`POST /vulnerability/scan` with `infrastructure_result`). Vuln Intel page still supports CSV and single-target. |

---

## Prioritized blockers

1. **P0 — Infra IIO not accepted by VI HTTP API.** **VERIFIED fixed** — see P0 Status below.
2. **P1 — Naabu missing from Infra image.** **VERIFIED fixed** — see P1 Status below. Remaining optional binaries: whatweb / gowitness.
3. **P2 — Discovery binary plugins (Subfinder + dnsx).** **VERIFIED fixed** — see P2 Status below. Amass / Assetfinder / Findomain still optional/missing.
4. **P3 — Hostname-only VI plans empty.** **VERIFIED fixed** — see P3 Status below (HTTP/HTTPS probe → existing planner).
5. **P4 — Nmap NSE scripts not specialized** for SSH/SMB/HTTP/HTTPS. **VERIFIED fixed** — see P4 Status below.
6. **P5 — PD httpx missing from Infra image.** **VERIFIED fixed** — see P5 Status below.
7. **P3 — Metadata / docs drift:** `next_stage` labels, `architecture.md` “deferred scanners”, undocumented pipeline schemas, Helm/k8s missing VI.
8. **P3 — In-memory job queues** (classify/infra/VI) lose `queued` work across restart unless a reaper exists (VI has reclaim; classification does not).

---

## Intended working path (after P0)

```
GET  /api/v1/infrastructure/jobs/{id}/report     → InfrastructureIntelligenceObject
POST /api/v1/vulnerability/scan
     { "infrastructure_result": <IIO> }          → 202 { scan_id, source: infrastructure }
        → plan_for_asset (scan_assets)
        → VulnerabilityWorker / orchestrator.scan
        → Nuclei · Nikto · testssl.sh · Nmap NSE
        → normalize → correlate_findings → enrich_findings
GET  /api/v1/vulnerability/scan/{id}/results
```

CSV remains valid: Discovery-page `downloadCsvReport` → `POST /scan` multipart `file=@export.csv`.

---

## P0 Status: VERIFIED

Verified 2026-08-17 against the running VI container (`:8011`) plus unit tests (`tests/unit/test_p0_infrastructure_handoff.py` and related planner/correlator/enqueue tests: 27 passed).

The HTTP path calls `RunVulnerabilityScan.enqueue_infrastructure()` (not the legacy `enqueue()`). That is the correct method: it auto-authorizes, runs `plan_for_asset()`, and persists `scan_assets`. Legacy `enqueue()` still does not persist plans and is unused by `POST /scan`.

| Check | Result |
|-------|--------|
| API input tested | `POST /api/v1/vulnerability/scan` JSON `{ "infrastructure_result": <IIO>, "sync": false }` → **202** `source=infrastructure` |
| scan_id created | `7a19fd25-ace1-4677-ac71-21156323364c` |
| scan assets created | `GET /scan/{id}/assets` → 1 asset (`app.example.com` / `203.0.113.10`) |
| scanner plan generated | `planned_scanners: nuclei, nikto, testssl` (`nmap_nse` excluded — HTTPS-only plan) |
| plugins executed | Live binaries: nuclei **completed** (5822 ms), nikto **completed** (1364 ms), testssl **completed** (81 ms); nmap_nse `not_required_by_scan_plan` |
| findings generated | 1 normalized finding (`nikto` / `Nikto finding` / info) persisted to `vulnerability.findings` |
| results endpoint status | `GET /api/v1/vulnerability/scan/{id}/results` → **200**, `object_type=vulnerability_intelligence`, `plugins_run=3`, `status=completed` |
| exact remaining blocker | **None for P0.** P1 Naabu is verified separately below. |

---

## P1 Status: VERIFIED

Verified 2026-08-17: pinned Naabu baked into the Infrastructure Discovery image; plugin invokes `/usr/local/bin/naabu` (not a stub); unit tests cover invocation, NDJSON parsing, timeout, and downstream isolation.

| Check | Result |
|-------|--------|
| Naabu version | **2.6.1** (`naabu -version` → `Current Version: 2.6.1`) |
| installation method | GitHub release zip `naabu_2.6.1_linux_{amd64\|arm64}.zip` in `services/infrastructure-discovery/Dockerfile` (`ARG NAABU_VERSION=2.6.1`) |
| binary path | `/usr/local/bin/naabu` (on `PATH`) |
| adapter | `NaabuPlugin.execute()` uses `which("naabu")` + `run_cmd`; `-json -silent -scan-type connect -disable-update-check`. Missing binary still skips; failures set `error` and `_run_plugin` returns `{}` so Nmap/httpx/WhatWeb/Gowitness continue |
| test results | `tests/unit` **21 passed** (including `test_naabu_plugin.py`: binary args, JSON dedupe, timeout, exception isolation, downstream continue) |
| remaining blocker | **None for Naabu.** PD `httpx` is verified separately (P5). `whatweb` / `gowitness` remain optional/missing. |

---

## P2 Status: VERIFIED

Verified 2026-08-17: pinned Subfinder + dnsx baked into the Asset Discovery image; Subfinder plugin invokes the real binary; DNS validation and DNS brute prefer dnsx with dnspython fallback; unit tests cover availability, invocation, parsing, timeout, failure isolation, fallback, and dedupe.

| Check | Result |
|-------|--------|
| Subfinder version | **2.15.0** (`subfinder -version` → `Current Version: v2.15.0`) |
| dnsx version | Release pin **1.3.0** (`ARG DNSX_VERSION=1.3.0`); `dnsx -version` → `Current Version: 1.2.3` (upstream `v1.3.0` tag left `const version = "1.2.3"` in `internal/runner/banner.go`) |
| installation method | GitHub release zips `subfinder_2.15.0_linux_{amd64\|arm64}.zip` and `dnsx_1.3.0_linux_{amd64\|arm64}.zip` in `services/asset-discovery/Dockerfile` (`ARG SUBFINDER_VERSION=2.15.0`, `ARG DNSX_VERSION=1.3.0`) |
| binary paths | `/usr/local/bin/subfinder`, `/usr/local/bin/dnsx` (on `PATH`) |
| adapter / validation | `SubfinderPlugin`: `subfinder -d {domain} -silent -all -disable-update-check`. `DnsValidator`: bulk `dnsx -silent -json -a -aaaa -cname -ns -mx -txt -disable-update-check`; timeout/non-zero/missing → dnspython. `DnsBrutePlugin`: dnsx `-a -resp` then dnspython. Amass/Assetfinder/Findomain unchanged (skip if missing). |
| test results | `services/asset-discovery/tests/unit` **22 passed** (including `test_subfinder_dnsx.py`: binary availability, args, parse, timeout, isolation, dnsx→dnspython fallback, host/IP dedupe) |
| live/container verification | `docker compose build asset-discovery` + `docker compose run … command -v` / `-version`; smoke: `dnsx` JSON resolve + `subfinder -d example.com` produced host lines |
| exact remaining blocker | **None for Subfinder/dnsx.** Amass / Assetfinder / Findomain still not installed. |

---

## P3 Status: VERIFIED

Verified 2026-08-17: hostname-only Infrastructure assets (no usable IPs, no open ports, no HTTP/HTTPS URLs) receive a lightweight pre-planning HTTP/HTTPS reachability probe, then the **existing** `plan_for_asset()` rules select scanners. No new scanner service.

| Check | Result |
|-------|--------|
| Trigger conditions | Hostname/FQDN present **and** empty `ip[]` **and** no open ports **and** no usable `http.url` / `urls[]` |
| Skips probe when | Asset already has IP(s), open port(s), or HTTP(S) info from Infrastructure Discovery |
| Probe behavior | Concurrent `GET http://{host}:80/` and `GET https://{host}:443/` via httpx (3s timeout, `verify=False`, follow redirects). Any HTTP status = reachable. Failures/timeouts isolated. |
| Scope | Probe runs only after `asset_in_scope()` in `build_targets`, and on enqueue for assets already in the authorized IIO/CSV set |
| HTTP reachable plan | Ports/services/urls enriched → **nuclei, nikto** |
| HTTPS reachable plan | Ports/services/urls enriched (tls) → **nuclei, nikto, testssl** |
| Both reachable | **nuclei, nikto, testssl** (80 + 443) |
| Unreachable | `plugins == []`, `empty_reason=hostname_web_probe_unreachable`, probe metadata on `scan_metadata.hostname_web_probe` |
| Hostname-only test cases | HTTP-only, HTTPS-only, both, unreachable, existing ports skip, IP skip, timeout, failure isolation, out-of-scope never probed, endpoint URLs limited to `:80`/`:443` |
| test results | `services/vulnerability-intelligence/tests/unit` **63 passed** (including `test_hostname_web_probe.py` + updated planner/scope tests) |
| exact remaining blocker | **None for hostname-only planning.** Remaining VI gaps: Nmap NSE script specialization for 22/445; metadata/`next_stage` drift. |

---

## P4 Status: VERIFIED

Verified 2026-08-17: `NmapNsePlugin` selects deterministic safe NSE profiles from discovered `Target.open_ports` / `tls_ports` / `services` only (no extra broad port scan when ports are known). Profile + script list are recorded on `RawScanResult.meta` and finding `evidence` / `references`.

| Profile | Trigger | Scripts (safe discovery / config / vuln-check only) |
|---------|---------|------------------------------------------------------|
| **ssh** | port 22 or service `ssh` | `banner`, `ssh-hostkey`, `ssh2-enum-algos`, `ssh-auth-methods` |
| **smb** | ports 139/445 or SMB service names | `banner`, `smb-os-discovery`, `smb-protocols`, `smb-security-mode`, `smb2-security-mode`, `smb2-capabilities`, `smb-enum-shares` (no brute/exploit) |
| **http** | ports 80/8080/8000/8888/3000 or `http` | `banner`, `http-title`, `http-headers`, `http-methods`, `http-server-header`, `http-robots.txt` |
| **https** | ports 443/8443, `tls_ports`, or https/ssl | `banner`, `ssl-cert`, `ssl-date`, `ssl-enum-ciphers`, `http-title`, `http-headers`, `http-methods`, `http-server-header` |
| **generic** | unknown services / empty specialized match | legacy `banner,ssl-cert,http-title,http-headers,vuln` |
| **mixed** | union of matching profiles | scripts deduped in order ssh→smb→http→https |

| Check | Result |
|-------|--------|
| Visibility | `meta.nse_profile`, `meta.nse_profiles`, `meta.nse_scripts`, `meta.ports`; findings include `nse_profile=…` in evidence and `nse-profile:…` reference |
| Scope / ports | `-p` uses only discovered open ports when present; out-of-scope assets never invoke nmap |
| Timeout / isolation | `run_cmd` timeout → `error=timeout`; execute exceptions isolated by orchestrator `_run_plugin` |
| test results | `services/vulnerability-intelligence/tests/unit` **78 passed** (including `test_nmap_nse_profiles.py`) |
| exact remaining blocker | **None for NSE specialization.** Remaining: metadata/`next_stage` docs drift; in-memory job queues. |

---

## P5 Status: VERIFIED

Verified 2026-08-17: pinned ProjectDiscovery httpx baked into the Infrastructure Discovery image **after** pip so the Python `httpx` console script cannot overwrite it. `HttpxPlugin` prefers the PD binary; Python `httpx` remains the fallback.

| Check | Result |
|-------|--------|
| httpx version | **v1.10.0** (`httpx -version` → `Current Version: v1.10.0`) |
| installation method | GitHub release zip `httpx_1.10.0_linux_{amd64\|arm64}.zip` in `services/infrastructure-discovery/Dockerfile` (`ARG HTTPX_VERSION=1.10.0`), installed after `pip install` |
| binary paths | `/usr/local/bin/httpx` and `/usr/local/bin/pd-httpx` (on `PATH`). Plugin skips shebang wrappers (Python CLI) via `pd_httpx_binary()` |
| invocation | `httpx -silent -json -title -tech-detect -status-code -content-length -web-server -follow-redirects -include-chain -disable-update-check -timeout N` with stdin URLs from already-discovered web ports only |
| fallback | Missing binary, timeout (exit 124), crash, or empty/unusable JSON → existing Python `httpx` probe. Failures isolated by `_run_plugin` |
| normalization | JSONL → `HttpInfo`: url, host, ip, port, scheme, status, title, server, redirects/chain, technologies, TLS extras when present |
| live/container verification | `docker compose build infrastructure-discovery`; `command -v httpx` / `pd-httpx`; smoke `echo example.com \| httpx -silent -json` → 200 + title + host_ip |
| test results | `services/infrastructure-discovery/tests/unit` **35 passed** (including `test_httpx_plugin.py`) |
| exact remaining blocker | **None for PD httpx.** WhatWeb / Gowitness remain optional/missing. |

---

## P6 Status: VERIFIED

Verified 2026-08-17: one authorized fixture target travels through the **existing** stage contracts to correlated vulnerability results. No new services or scanners. Scan-orchestrator remains a job-lifecycle stub and is **not** the pipeline driver.

| Check | Result |
|-------|--------|
| pipeline entry point | **Fixture:** `scripts/verify_pipeline_e2e.py` (auto re-exec in `python:3.12-slim` when host Python &lt; 3.11). **Live HTTP:** `scripts/run_asset_pipeline.py` (Discovery → TI → Classification → Infra → `POST /vulnerability/scan` with `infrastructure_result`). **UI:** Asset Scan DNS pipeline uses the same Infra → VI handoff and shows findings on the discovery page. |
| stages executed | Target accepted → Discovery fixture → TI profile fixture → Classification → Infrastructure (mocked plugins) → VI plan/execute → normalize → correlate → results object |
| test target / fixture type | Authorized lab domain `example.com` with deterministic Asset Discovery JSON (public A records for Live/External + RFC1918 intranet for scope skip). **No live internet scans** — infra plugins mocked; VI scanners stubbed |
| tests run | `python3 scripts/verify_pipeline_e2e.py` (Docker 3.12); `python3 -m pytest tests/e2e/test_pipeline_e2e.py` → **1 passed** |
| results | Discovery 3 assets → classified 3 (2 Live/External, 1 Internal) → infra scanned 2 / skipped 1 → HTTP probed 2 → planned `nuclei,nikto,testssl` → plugins invoked → **2 correlated findings** → `vulnerability_intelligence` status `completed` |
| failure isolation | Infra: Masscan forced error; Naabu/Nmap/httpx continued → assets still produced. VI: Nikto raises; Nuclei/testssl still run; job completes with findings |
| scope across stages | Intranet (`10.0.0.5`) classified Internal → not infra-scanned. VI auto-auth hosts = only IIO hosts (`www.example.com`, `app.example.com`) |
| exact remaining blocker | **None for end-to-end existing pipeline.** Optional follow-ups: scan-orchestrator does not call stage engines; live Docker stack smoke via `run_asset_pipeline.py` depends on a running gateway + services |

---

## P7 — WhatWeb Technology Fingerprinting

**Status: VERIFIED**

Verified 2026-08-17: existing `WhatWebPlugin` + pinned WhatWeb **v0.6.4** in the Infrastructure Discovery image. Fingerprints only httpx-authorized HTTP/HTTPS URLs; technologies merge/dedupe with Nmap + httpx; timeout/failure isolated.

| Check | Result |
|-------|--------|
| WhatWeb installation method | GitHub source tarball `https://github.com/urbanadventurer/WhatWeb/archive/refs/tags/v0.6.4.tar.gz` in `services/infrastructure-discovery/Dockerfile` (`ARG WHATWEB_VERSION=0.6.4`). Runtime deps: apt `ruby`, `ruby-addressable`, `ruby-json` |
| binary path | `/usr/local/bin/whatweb` → `/opt/whatweb/whatweb` (on `PATH`) |
| execution flow | httpx confirms live `http.url` → `ctx.settings["http_url"]` → `authorized_whatweb_url()` (http/https + host match) → `whatweb --log-json=- -a 3 --no-errors {url}` → parse plugins → `merge_technologies(nmap, whatweb, httpx)` → `AssetInfrastructure.technologies` on `InfrastructureIntelligenceObject` |
| normalized technology fields | `TechnologyInfo`: `name`, `version`, `confidence` (certainty/100), `categories`, `source=whatweb`. Title / Country / IP metadata plugins dropped |
| merge / deduplication | `technology_merge.merge_technologies()`: case-insensitive name key; keep highest confidence; prefer versioned row; source rank whatweb > httpx > nmap > heuristics. Same tech stored once |
| fallback behavior | No authorized URL → skip (no invented targets). Binary missing → header/title heuristic from existing httpx context only. Timeout (124) / crash → empty WhatWeb list; **httpx + nmap tech preserved**. `_run_plugin` isolates exceptions |
| tests run | `tests/unit/test_whatweb_plugin.py` + full `services/infrastructure-discovery/tests/unit` |
| test results | invocation (HTTP + HTTPS), JSON/JSONL parse, normalize, dedupe, timeout, binary/plugin failure isolation, scope, httpx preservation — `tests/unit` **50 passed** |
| container verification status | `docker compose build infrastructure-discovery`; `command -v whatweb`; `whatweb --version` → `WhatWeb version 0.6.4` |
| exact remaining blocker | **None for WhatWeb.** Gowitness P8 is done separately. |

---

## P8 — Gowitness Screenshot Intelligence

**Status: VERIFIED**

Verified 2026-08-17: existing `GowitnessPlugin` + pinned Gowitness **3.1.1** and Chromium in the Infrastructure Discovery image. Screenshots only authorized httpx HTTP/HTTPS URLs; files stored on the existing `ID_SCREENSHOT_DIR` volume; API carries path references, not image bytes.

| Check | Result |
|-------|--------|
| installation method | GitHub release binary `gowitness-3.1.1-linux_{amd64\|arm64}` in `services/infrastructure-discovery/Dockerfile` (`ARG GOWITNESS_VERSION=3.1.1`) |
| binary path | `/usr/local/bin/gowitness` (on `PATH`) |
| browser / runtime | apt `chromium` at `/usr/bin/chromium` plus `fonts-liberation` / `fonts-dejavu-core`. Plugin passes `--chrome-path` |
| execution flow | httpx sets `http_url` → `authorized_gowitness_url()` → `gowitness scan single -u {url} -s {screenshot_dir}/{host} -T {timeout} --write-none` → scan new image files → `ScreenshotInfo` on `InfrastructureIntelligenceObject` |
| storage approach | Existing Compose volume `infra_screenshots` → `/app/data/screenshots` (`ID_SCREENSHOT_DIR`). No new storage service. API `path` is a relative reference (e.g. `app.example.com/shot.jpeg`). `GET /jobs/{id}/screenshot?path=` serves listed files to the Asset Scan UI |
| normalized metadata | `ScreenshotInfo`: `url`, `hostname`, `path`, `content_type`, `captured_at`, `status` (`captured` / `failed` / `timeout` / `skipped`) |
| deduplication | Scan-scoped `screenshot_seen` set; `normalize_screenshot_url()` (host case, default port, trailing slash). Duplicate URL skipped without a second capture |
| limits | `ID_GOWITNESS_TIMEOUT_SECONDS` (page load), `ID_GOWITNESS_THREADS`, `ID_GOWITNESS_DELAY_SECONDS`, `ID_GOWITNESS_WINDOW_X/Y`, `ID_GOWITNESS_JPEG_QUALITY` |
| failure isolation | Timeout/crash → `status=timeout\|failed`, empty path; `_run_plugin` swallows exceptions; Infra job continues |
| tests run | `tests/unit/test_gowitness_plugin.py` + full `services/infrastructure-discovery/tests/unit` |
| test results | invocation (HTTP + HTTPS), scope, metadata, relative storage ref, duplicate skip, timeout, crash isolation, orchestrator continues — **63 passed** |
| container verification status | `gowitness version` → **3.1.1**; `chromium --version` → Chromium 151 on Debian 13. Local `python -m http.server` + `gowitness scan single -u http://127.0.0.1:8765/` wrote `http---127.0.0.1-8765-.jpeg` (8993 bytes) |
| exact remaining blocker | **None for Gowitness.** k8s Deployment does not yet mount a screenshot volume (Compose does). |

---

## P9 — Vulnerability Intelligence Enrichment

**Status: VERIFIED**

Verified 2026-08-17: evidence-based enrichment after normalize + correlate. No LLM. No CVE invention from technology names. Optional `Finding.enrichment` plus gap-fill of existing `cve` / `cwe` / `cvss` / `references` / `severity` / `affected_service` fields.

| Check | Result |
|-------|--------|
| enrichment sources / mechanisms | (1) explicit CVE/CWE already on the Finding or in evidence/description/refs via `CVE-YYYY-NNNN+` / `CWE-N`; (2) static `cve_catalog.py` keyed **only** by those IDs; (3) deterministic NVD / CWE URLs; (4) CVSS numeric band → severity. No NVD live fetch, no LLM |
| supported identifiers | Valid `CVE-YYYY-NNNN+` (4+ digits); `CWE-N`; existing `cvss` float; catalog gap-fill for CVE-2014-0160, CVE-2021-44228, CVE-2014-3566 |
| evidence requirements | Enrichment runs only when a reliable identifier is already present. Product names (nginx, OpenSSL, WordPress) never mint CVEs. Invalid CVE strings are left unchanged and are **not** catalogued |
| deduplication | Correlation still merges same CVE + asset + port across scanners; combined `[scanner] evidence` + unioned references. Enrichment `cves`/`cwes` lists and references are de-duped |
| failure behavior | Per-finding try/except in `enrich_findings()`; batch try/except in orchestrator. Failed item kept as normalized original; scan completes |
| tests run | `tests/unit/test_finding_enrichment.py` + full `services/vulnerability-intelligence/tests/unit` |
| test results | explicit CVE, explicit CWE, CVSS severity, multi-scanner same CVE, missing data, invalid CVE, evidence preservation, isolation, provenance — **87 passed** |
| exact remaining blocker | **None for P9.** Catalog is a small static set (not full NVD). |

---

## P10 — Threat Intelligence Integration

**Status: VERIFIED**

Re-verified 2026-08-20: evidence-routed threat intelligence after P9 enrichment, inside Vulnerability Intelligence (no new microservice). Target Intelligence remains asset OSINT and is not the finding-level TI path. No LLM. No invented CVEs, ATT&CK techniques, KEV status, or reputation.

| Check | Result |
|-------|--------|
| architecture / integration point | Module `services/vulnerability-intelligence/app/application/services/threat_intelligence/` runs after `enrich_findings` in both orchestrator scan paths. Normalized object stored on `Finding.threat_intelligence` (JSONB `findings.payload`, no new migration). `pipeline_status.next_stage` is now `risk_engine` |
| providers integrated | **NVD** 2.0 (public; optional `NVD_API_KEY`); **CISA KEV** catalog feed (public); **EPSS** FIRST API (public); **MITRE ATT&CK** local CWE map only; **AbuseIPDB** (`ABUSEIPDB_API_KEY`); **VirusTotal** IP (`VIRUSTOTAL_API_KEY`) |
| routing logic | Valid CVE → NVD + CISA KEV + EPSS. Public host IP (`Finding.asset` or URL hostname; skips RFC1918 / loopback / TEST-NET) → AbuseIPDB + VirusTotal. Known CWE in static table → ATT&CK techniques. Product names never route CVE providers |
| configuration / API keys | Env only. Blank or missing AbuseIPDB/VT keys skip those adapters (no HTTP). NVD/KEV/EPSS enabled by default; disable with `VI_TI_NVD_ENABLED` / `VI_TI_CISA_KEV_ENABLED` / `VI_TI_EPSS_ENABLED`. Compose passes `${NVD_API_KEY:-}` etc. |
| normalized output structure | `threat_intelligence.{cve,nvd,cisa_kev.known_exploited,epss.probability/percentile,mitre_attack.techniques,reputation.abuseipdb/virustotal,sources,fetched_at,confidence,unavailable_sources,status}` |
| provenance handling | Each populated provider block has `provenance.{provider,fetched_at,identifier}` for the CVE/IP/CWE queried |
| caching | In-memory plus existing Redis (`REDIS_URL`) via `sentinel_common.redis_client`. Keys `vi:ti:nvd:{cve}`, `vi:ti:epss:{cve}`, `vi:ti:cisa_kev:catalog`, `vi:ti:abuseipdb:{ip}`, `vi:ti:virustotal:{ip}`. TTL `VI_TI_CACHE_TTL_SECONDS` / `VI_TI_REPUTATION_TTL_SECONDS`. Cache errors ignored |
| failure isolation | Per-provider try/except; per-finding try/except; batch try/except in orchestrator. Timeouts → `unavailable_sources`. All-provider failure and unexpected per-finding router failure preserve a deep copy and attach `status=unavailable`; globally disabled TI attaches `status=skipped` without calling providers. TI never fails the scan |
| tests run | `tests/unit/test_threat_intelligence.py` (22 mocked tests) + full `services/vulnerability-intelligence/tests/unit` (live HTTP disabled in unit `conftest.py`) |
| test results | focused P10 **22 passed**; full VI suite **127 passed**, 2 dependency deprecation warnings (Python 3.12 Docker) |
| manual/live verification | 2026-08-18 public CVE-2021-44228: NVD 2.0 `totalResults=1`; EPSS `0.99999` / percentile `1.0`; CISA KEV catalog contains the CVE (`known_exploited` would be true). Not part of the unit suite |
| exact remaining blocker | **None for P10.** Reputation providers need keys to return data. ATT&CK is a conservative static CWE table (not the full ATT&CK corpus). NVD unauthenticated rate limits apply without `NVD_API_KEY` |

---

## P11 — Risk Engine & Prioritization

**Status: VERIFIED**

Verified 2026-08-18: deterministic, explainable finding risk scores after P10 threat intelligence, inside Vulnerability Intelligence (no new microservice). Dashboard `risk_scores` remains an unrelated overview stub and was not used. No LLM.

| Check | Result |
|-------|--------|
| scoring factors | Scanner severity and/or CVSS; EPSS probability; CISA KEV known-exploited (+ ransomware Known); asset exposure / internet-facing; explicit asset criticality; finding confidence; extra confirming scanners. Exploit availability only from KEV |
| score ranges | Integer **0–100** (sum of contributions, then clamp) |
| priority thresholds | **critical ≥ 80**; **high ≥ 60**; **medium ≥ 40**; **low ≥ 20**; **informational < 20** |
| scoring formula / approach | Additive v1.0.0: severity 0–40 (max of scanner band and CVSS/10×40); EPSS ×20 (0–20); KEV 25 or 30; External 12 + internet-facing 6 (Internal 0); criticality 0–10 only if provided; (confidence−0.5)×10 plus +4 per extra scanner (max +8). Same inputs → same score |
| explainability | `Finding.risk.score_breakdown` with the six named contributions plus `factors_used`, `factors_missing`, `notes`. `scoring_version=1.0.0` |
| missing-data behavior | Absent EPSS/KEV/exposure/criticality contribute **0** and are listed in `factors_missing`. Scoring still runs |
| failure isolation | Per-finding try/except in `score_findings`; batch try/except in orchestrator. Failure attaches `risk.status=unavailable` and keeps original severity/evidence/CVSS/TI |
| tests run | `tests/unit/test_risk_engine.py` (12) + full `services/vulnerability-intelligence/tests/unit` |
| test results | **120 passed** (Python 3.12 Docker) |
| exact remaining blocker | **None for P11.** Asset criticality is optional (`scan_metadata.criticality`); classification has no criticality field, so that factor is often 0. Exposure for IIO-scanned hosts is External by pipeline contract (Live+External only) |

---

## UI Integration — Threat Intelligence & Risk Engine

**Status: VERIFIED**

Verified 2026-08-18: existing Vulnerability Intelligence findings table and per-finding View card now render P10/P11 fields from `GET /api/v1/vulnerability/scan/{id}/results` (and the same `Finding` objects on scan status). No new dashboard. No mock TI/risk data. Scoring and provider logic unchanged.

| Check | Result |
|-------|--------|
| pages / components updated | `frontend/src/components/VulnScanPanel.tsx` (Asset Scan + Vuln Intel pages); `frontend/src/components/FindingDetailCard.tsx` (View details); `frontend/src/lib/api.ts` types. Dashboard overview `risk_score` stub left untouched |
| API fields exposed | Backend already returned `Finding.risk` and `Finding.threat_intelligence` on results/list/status. **No API/schema change.** UI types: `risk.{risk_score,priority,confidence,scoring_version,status,score_breakdown.*}`, `threat_intelligence.{cve,nvd,cisa_kev,epss,mitre_attack.techniques,reputation.abuseipdb/virustotal,status,sources,unavailable_sources,confidence}` |
| UI states handled | Missing `risk` / `threat_intelligence`; `risk.status=unavailable` (table shows —); `ti.status` attached / partial / unavailable / skipped; null `risk_score`; missing EPSS/KEV/MITRE/NVD/reputation; empty technique lists; unavailable_sources listed in details |
| table columns | Priority, Risk, KEV, EPSS added beside existing severity/CVE. Details stay in View card: Risk Breakdown (six contributions) + Threat Intelligence + ATT&CK + reputation |
| tests run | Frontend has no unit-test runner (`package.json`: `typecheck` / `lint` only). `npx tsc --noEmit` in `frontend/` |
| test results | **passed** (exit 0) |
| verification result | Typecheck clean. Findings without TI/risk render em dashes and do not crash. Full TI/risk renders from live API payloads. Priority uses existing badge styles (critical/high `status-failed`, medium `status-queued`, low/informational `status-completed`) |
| remaining blocker | **None for UI integration.** Live provider values still depend on scan-time P10 keys/network. Frontend has no Jest/Vitest suite to add component tests to |

---

## Risk Export & Coverage Follow-up

**Status: PARTIAL**

Verified 2026-08-18: risk summaries are included in findings CSV/PDF exports, and the web/TLS coverage gap seen on the latest scan was traced to pre-scan planning rather than scanner failure.

| Check | Result |
|-------|--------|
| CSV risk output | Added `risk_score`, `priority`, `risk_confidence`, and `scoring_version`. A scored value of 0 remains valid; missing or `status=unavailable` risk is exported blank |
| PDF risk output | Added Priority and Risk columns while retaining scanner confidence as `Scan conf` |
| observed web/TLS cause | Latest scan `d400025c-7ca5-48bf-a7f5-8a7fd519071f` had hostnames and resolved IPs but no ports/HTTP URLs. Every Nuclei/Nikto/testssl run was intentionally skipped as `not_required_by_scan_plan`; only Nmap NSE ran |
| web/TLS correction | Standard-port hostname fallback now probes in-scope hostname assets that lack port/HTTP data even when DNS already resolved an IP. Reachable HTTP selects Nuclei/Nikto; reachable HTTPS also selects testssl. When Infrastructure already supplies a web port but omits URLs, target construction synthesizes the matching `http://` / `https://` URL (including non-default ports), so planner-selected web plugins can validate and run |
| API coverage | Remains `not_scanned` by design: no API scanner plugin exists in the current VI scanner set |
| authenticated coverage | Remains `not_configured` by design: no credential input/profile or authenticated scanner plugin exists |
| tests run | Full `services/vulnerability-intelligence/tests/unit` in Python 3.12 Docker |
| test results | **126 passed**, 2 dependency deprecation warnings |
| remaining blocker | **API and authenticated coverage are not implemented.** Adding either requires explicit scanner/credential contracts and is outside this follow-up; statuses are intentionally not presented as completed |

---

## P12 — AI-Powered Security Intelligence & Insights

**Status: VERIFIED**

Verified 2026-08-20: additive AI intelligence runs after P11 risk and consumes
only existing Sentinel Core evidence. It provides per-finding analysis plus
bounded scan-level insights and executive/technical summaries. It does not
discover or scan targets, create findings, mutate evidence, claim unsupported
identifiers/assets, or replace threat intelligence and deterministic risk.

| Check | Result |
|-------|--------|
| architecture | P12 remains inside `vulnerability-intelligence`. A schema-driven `AIProvider` protocol and factory isolate application services from Ollama; Gemma/Phi model tags are configuration only. Bedrock/Nova remains a future provider implementation |
| configuration/runtime | `AI_ENABLED`, provider/model/base URL, timeout/concurrency, prompt, output-schema, and context versions are configured by environment. Default remains disabled/model unset. Native Ollama **0.32.14** with environment-configured `gemma3:4b` was verified from VI Docker; the larger structured contract uses a 240-second configurable timeout |
| finding context builder | Pure deterministic builder includes only bounded normalized finding, correlation, enrichment provenance, TI, deterministic risk, asset/service/technology, and stable evidence IDs. Lists are sorted/deduplicated and clipped; raw scanner files and database dumps are excluded |
| scan context builder | One vulnerability scan is the environment boundary. Findings are deterministically aggregated by asset, severity, priority, cumulative risk, repeated CVE/CWE, technology, service, exposed port, KEV, and high EPSS before inference. Context is capped at 25 cluster entries and 150 evidence records; the verified 30-finding scan produced a 10.7 KB context |
| finding analyst | Strict schema v3 returns status, summary, classification/confidence, reason codes, supporting and weak signals, environment context, explanation of the existing risk score, analyst verification steps, certainty-labelled potential impact, evidence-based remediation, evidence references, and human-review requirement |
| security insights | Scan model output supports risk concentration, attack surface, technology, vulnerability cluster, prioritization, remediation opportunity, and anomaly insights. Each persisted insight includes importance, confidence, recommended action, evidence references, and validation requirement |
| executive/technical summaries | Each scan intelligence row stores distinct executive and technical summaries plus overall assessment, key risk areas, priority actions, and supporting evidence |
| hallucination controls | Strict Pydantic `extra=forbid`; enum/confidence bounds; deterministic reason-code gates; evidence, finding, asset UUID, hostname/IP, CVE/CWE/ATT&CK, URL, and narrative-number checks; exploitation language requires supplied KEV support. Invalid finding output is rejected. Unsupported scan insights are removed and the result becomes `partial`; safely removable evidence wrappers and unsupported standalone numbers are normalized without creating claims |
| provider/runtime compatibility | Ollama receives JSON-schema output. A flattened runtime schema avoids an Ollama 0.32 nested-grammar parser limitation for scan output, followed immediately by the stricter application schema and grounding validation |
| fingerprint/cache | Canonical SHA-256 fingerprints cover deterministic finding/scan context. Repository lookups also bind provider, model, and prompt version; unchanged valid outputs are reused without inference. Live finding and scan re-use were both confirmed |
| pipeline integration | Finding analysis and scan intelligence execute after normalization → correlation → enrichment → TI → risk in sync and worker paths. Findings are saved unchanged; AI records are persisted separately in the existing completion transaction. All failures remain fail-open |
| persistence | Revisions `003`/`004` retain finding analysis and feedback; additive `005_ai_security_intelligence` adds finding metadata/fingerprints, `ai_scan_analyses`, normalized `ai_security_insights`, and append-only `ai_insight_feedback`. Provider/model/version/status metadata is stored on every output |
| API | Existing finding list/detail/feedback routes remain. Added overview, filtered insights, insight detail/feedback, and scan summary routes under `/api/v1/vulnerability/ai-analysis`; all reuse `vulnerability:read/write`. List/overview/insights accept `scan_id` so AI Intelligence stays scoped to one vulnerability scan. `POST /ai-analysis/scans/{scan_id}/analyze` runs on-demand finding analysis and scan summaries for a completed named scan. Scan jobs may store an optional analyst `name` in `input_payload` and return it on scan status |
| UI | Existing `/ai-analysis` route is now labelled **AI Intelligence** and uses existing tabs/cards/tables/modals for Overview, Security Insights, Finding Analysis, and Scan Summary. A page-level named scan picker plus an Analyse button calls the model for that scan only. Original finding/TI/risk data remains visually separate from labelled AI-generated content. No production mock data |
| analyst feedback | Finding decisions remain Confirm Valid / Mark False Positive / Needs Review. Insight decisions add Helpful / Not Helpful / Incorrect / Requires Investigation. Both support comments and append-only persistence; no automatic training or retraining |
| automated tests | Full VI suite: **156 passed**, including provider failure, deterministic context/fingerprints, clustering, unsupported claims, partial sanitization, caching, persistence, APIs, feedback, and disabled paths. Frontend: **6 passed**, TypeScript clean, and Next.js production build passed |
| real finding verification | Existing finding `09df644c-d7c8-4209-a46e-1ce325b05403` → schema-v3 finding analysis `bbb3dc14-816a-44cc-9625-ea271128f2be` → `partial`, `likely_false_positive`, confidence `0.6`, structured evidence/risk/verification/impact/remediation → PostgreSQL → authenticated gateway. Repeated identical context reused the row and the original finding hash remained unchanged |
| real scan verification | Existing 30-finding scan `cb643033-e357-4be2-ba64-4155d7fee9c5` → deterministic aggregate → Ollama → scan analysis `2326f9f2-4ffb-4287-b1c1-e59ce793d56c` with executive/technical summaries and 2 grounded insights → PostgreSQL → authenticated gateway → UI HTTP 200. Unsupported numeric specificity was removed and status correctly downgraded to `partial`; repeated context reused the row |
| real feedback verification | Insight `6a5e3811-b74b-498f-ae51-fae1fcb3a670` accepted `requires_investigation` feedback row `2f6b0007-6cbc-493c-a70f-fd8706b36315` through the authenticated gateway |
| disabled verification | With `AI_ENABLED=false`, both stages returned `skipped`, performed no inference or writes, left finding and AI-table hashes/counts unchanged, and did not affect the deterministic result |
| remaining blocker | **None for P12.** Ollama must remain running and Docker-reachable for new live outputs. Individual outputs may legitimately be `partial` when unsupported specificity is removed or evidence is insufficient. Bedrock/Nova, autonomous actions, fine-tuning, retraining, and learning from feedback remain intentionally deferred |

---

## P13 — Grounded AI Security Copilot

**Status: VERIFIED**

Verified 2026-08-21: Security Copilot answers supported natural-language
questions using deterministic retrieval from existing Sentinel Core scans,
findings, assets, TI/risk data, P12 analyses, summaries, and insights. The model
cannot access PostgreSQL, choose repository methods, emit executable SQL, scan
targets, or use external search.

| Check | Result |
|-------|--------|
| architecture | P13 remains inside `vulnerability-intelligence` as an on-demand API/UI capability. It reuses P12 `AIProvider.generate()` and Ollama runtime but has separate planner, retrieval, context, answer, persistence, and route modules. It does not hook into or alter scan execution |
| supported questions | Closed intents: highest-risk assets, finding explanation, bounded vulnerability search, KEV assets, high-EPSS vulnerabilities, remediation priority, scan comparison, and general security summary. Unsupported questions return a safe 400 rather than an ungrounded answer |
| query planning | Planning is deterministic and rule-based. The normalized question plus explicit scan/finding scope can produce only a strict `CopilotQueryPlan` enum and bounded typed filters. SQL syntax, table operations, unknown intents, invalid EPSS thresholds, and extra fields are rejected before retrieval |
| database safety | The model has no database connection and never sees table names or SQL. Backend retrieval maps each allowed intent to explicit repository methods and fixed in-memory aggregation/filtering. Existing gateway and `vulnerability:read` permission conventions are reused |
| deterministic retrieval | Questions resolve to a requested scan or latest completed vulnerability scan. Retrieval is capped at 500 persisted findings before aggregation and 25 answer evidence items by default. It reuses `build_scan_context`, normalized findings, assets, TI/KEV/EPSS, risk breakdown, P12 finding analyses, scan summaries, and insights |
| scan comparison | Current/baseline scans are selected explicitly or as current + previous completed scan. Findings are matched deterministically by asset label, CVE/category, port, and normalized title because finding/asset UUIDs are scan-local. New, resolved, and severity/risk-changed counts are generated without model arithmetic |
| context builder | The Copilot context contains only the validated plan, bounded aggregates, up to 100 compact evidence records, timestamps, limitations, and at most 3 compact recent turns. Raw scanner output, complete database rows, and full conversation history are excluded |
| grounded answer | Strict output includes answer, summary/list/explanation/comparison type, key points, evidence references, confidence, limitations, and validation requirement. Empty retrieval returns a deterministic insufficient-data response without model inference |
| hallucination controls | Evidence references must resolve to retrieved IDs. Generated CVE/CWE/ATT&CK identifiers, asset/host/IP/UUID references, URLs, numeric claims, and exploitation language are checked against context; exploitation requires retrieved KEV support. Safely removable numeric specificity is normalized and status becomes `partial`; unsupported entity/evidence claims are rejected |
| token/cache efficiency | Canonical context + validated plan + compact recent context produce a SHA-256 retrieval fingerprint. Valid answers are reused only when fingerprint, provider, model, and prompt version match; a new append-only turn still records the interaction. Real repeated query reuse completed in under one second without inference |
| conversation handling | Alembic `006_ai_copilot` adds `ai_copilot_conversations` and append-only `ai_copilot_turns`. Turns store question, validated plan, structured answer, evidence, fingerprint, provider/model and prompt/schema/context metadata, status/failure, reuse flag, and timestamp. Conversation access is restricted to its creating analyst |
| API | Added `POST /api/v1/vulnerability/ai-analysis/copilot/query`, `GET /copilot/suggestions`, and `GET /copilot/conversations/{id}` before the existing dynamic finding route. Queries are read-only from a product perspective and reuse `vulnerability:read` |
| UI | Added `/security-copilot` and an existing-header navigation item. The page reuses cards/forms/disclosures/loading/error patterns for question input, a required named-scan picker, optional baseline/finding scope, suggestions, answer, key points, confidence, limitations, validation state, linked finding/scan evidence, and retrieval/model metadata. No answers are hardcoded |
| failure isolation | Planner, retrieval, provider, schema, grounding, and no-data failures produce bounded 400 or `unavailable` Copilot responses and append only Copilot audit records. They do not update findings, assets, scans, TI, risk, P12 analyses, or P12 insights |
| automated tests | Full VI suite: **166 passed**, including all supported intents, unsafe plan rejection, KEV/EPSS filtering, remediation ranking, scan comparison, finding explanation, no data, provider/invalid output, unsupported evidence, context bounds, cache reuse, persistence, and API. Frontend: **8 passed** across 6 files; TypeScript and Next.js production build passed |
| real-model verification | Authenticated query `What are my biggest risks?` → deterministic `general_security_summary` plan → latest completed scan retrieval → compact context → Ollama `gemma3:4b` → validated `available` answer at confidence `0.85` with 3 valid scan/insight evidence references → conversation `986b5b57-74b3-4479-841c-65f552a367a3` / turn `78211d26-eabb-49a8-90df-3af22a46b43a` → PostgreSQL → gateway. The same context produced cached turn `49e55e5d-b981-444e-b56f-9f451a00d57f` with `reused=true` |
| UI/runtime verification | Migration head is `006_ai_copilot`; backend readiness and `/security-copilot` both returned HTTP 200. Conversation GET returned the persisted turn. A live SQL-shaped question returned HTTP 400 before retrieval/model execution |
| remaining blocker | **None for P13.** Answers remain limited to data present in Sentinel Core and the supported intent set. Sparse or absent historical scans, TI, asset alignment, or P12 outputs are reported as limitations rather than filled from model knowledge. External search, arbitrary SQL, autonomous remediation, training, and fine-tuning remain intentionally excluded |


---

## P14 — Deepened Nuclei/ZAP, Web Enumeration → VI Handoff, Authenticated Scanning

**Status: IMPLEMENTED — PENDING LIVE VERIFICATION**

Added 2026-09-09. Unit-tested (243 passed, including all P0-P13 tests
unchanged) against the real plugin/schema/orchestrator/scope-gate code in
an isolated Python 3.12 venv (`uv python install 3.12`) since this host's
system Python is 3.10. **Not yet run against the built Docker image** —
nuclei/zap/httpx binary behavior, the ZAP daemon REST flow, and a live
login_flow should be confirmed there before this is called VERIFIED, the
same bar every other row in this document uses.

**Nuclei** (`nuclei_plugin.py` + new `nuclei_profiles.py`)
- Template folders expanded from the original 4 (technologies,
  misconfiguration, exposures, ssl) to 8 always-on
  (+ exposed-panels, default-logins, takeovers, dns), plus 2 more
  (cves, vulnerabilities) only when the scan explicitly opted into
  active scanning.
- Scans up to `VI_NUCLEI_MAX_URLS_PER_ASSET` (default 5) URLs per asset
  instead of one canonical URL — includes in-scope API endpoints from a
  Web Enumeration handoff, not just the asset's own discovered URLs.
- A second pass runs `-tags <derived-tags>` across the full template
  repository when technologies were fingerprinted upstream (httpx/
  WhatWeb), so e.g. a WordPress host actually gets WordPress-specific
  templates instead of only the small always-on folder set. Selection
  logic lives in `nuclei_profiles.py` (pure, unit-tested in
  `test_nuclei_profiles.py`).
- `-H` custom headers injected from `Target.metadata["auth_headers"]`
  when a scan carries credentials (see Authenticated scanning below).
- Rate limit / concurrency / max-URLs are now `VI_NUCLEI_RATE_LIMIT`,
  `VI_NUCLEI_CONCURRENCY`, `VI_NUCLEI_MAX_URLS_PER_ASSET` (config.py)
  instead of hardcoded.

**OWASP ZAP full active scan** (new `zap_active_plugin.py`, registered
alongside the existing baseline-only `zap` plugin — both can run)
- Drives a real ZAP daemon via its REST API: spider -> drain passive
  queue -> active scan (actual attack rules, not baseline/`-quickurl`)
  -> fetch alerts -> daemon torn down in `finally` regardless of outcome.
- Double opt-in, both required: `VI_PLUGIN_ZAP_ACTIVE_ENABLED=true`
  (operator, default **false**) AND `Target.metadata["active_scan"]`
  (per-scan, only set when the caller passes `ScanRequest.active_scan:
  true`). Either gate closed => plugin reports
  `target_not_applicable`/skipped, same pattern as every other plugin.
- Applies `auth_headers` via ZAP's Replacer API so the active scan uses
  the same session as every other plugin for the asset.
- `VI_ZAP_ACTIVE_TIMEOUT_SECONDS` (default 900) bounds the whole spider
  + active-scan run; alerts gathered so far are still returned on
  timeout rather than discarded.

**Web Enumeration -> Vulnerability Intelligence handoff** (`ScanRequest.
web_enum_result`, `scope_gate.py`, new `web_enum_handoff.py`)
- `POST /api/v1/vulnerability/scan` accepts an optional `web_enum_result`
  (a `WebEnumerationObject`) alongside `infrastructure_result`. Its
  `api_endpoints[]` (previously discovered and then dropped — see the Web
  Enumeration section above, "Out of scope: No automatic handoff to
  Vulnerability Intelligence") are host-matched onto the corresponding
  infrastructure asset (never cross-asset — an endpoint on
  `evil.attacker.test` can never attach to `app.example.com`'s scan
  surface) and folded into that asset's `Target.urls` /
  `Target.metadata["api_endpoints"]`.
- New `api_security` plugin (`api_security_plugin.py`) runs 4 read-only-
  or-comparison checks per discovered endpoint: CORS misconfiguration
  (reflects arbitrary Origin with credentials allowed), HTTP method
  exposure (OPTIONS only — never actually invokes PUT/DELETE/PATCH),
  missing-authentication (near-identical 2xx with/without the scan's
  auth header — only runs when a credential is configured to compare
  against), and verbose error/stack-trace disclosure from a single
  malformed-but-non-mutating query string.
- `CoverageReport.api` is now derived from real `scan_type="api"` plugin
  runs instead of being hardcoded `not_scanned`.

**Authenticated scanning** (new `auth_profile.py`, `auth_context.py`)
- `ScanRequest.auth_profile` supports `static_header`, `static_cookie`,
  or `login_flow` (one HTTP request; extracts a token/cookie from
  `json_body` / `response_header` / `set_cookie` and injects it as a
  bearer header, raw header, or cookie on every subsequent request).
- **Credentials are never persisted.** `auth_profile` currently requires
  `sync=true` — headers are resolved once in memory immediately before
  scanning and are discarded when the request returns; only a redacted
  descriptor (mode + header/cookie *names*, login URL — never values) is
  written to `ScanJob.input_payload` for audit visibility. Async
  (`sync=false`) authenticated scanning is intentionally not implemented
  yet — it would need credential-at-rest encryption this pass didn't
  build. `_reject_async_auth_profile` enforces this at the use-case
  layer (422 at the API).
- Resolution fails open (falls back to unauthenticated scanning, never
  raises) on a broken login endpoint, logging a warning — matches this
  codebase's existing failure-isolation posture elsewhere (TI, risk
  engine). `ScanMetadata.authenticated` / `auth_status` and
  `CoverageReport.authenticated` now reflect the real outcome instead of
  the previous hardcoded `not_configured`.
- Headers are threaded through `Target.metadata["auth_headers"]` to
  nuclei, zap_active, and api_security; `redact_secrets()` remains a
  defense-in-depth backstop but header values are never intentionally
  written into `Finding.evidence`, raw scanner blobs, or logs.

**Not done in this pass (documented, not silently skipped)**
- CSV-upload (`multipart/form-data`) scan start does not yet accept
  `active_scan` / `auth_profile` form fields — only the JSON `target`,
  `csv_path`, and `infrastructure_result` paths do.
- Async (queued) authenticated scanning — see above.
- No Dockerfile changes were needed (nuclei/zap/httpx binaries and
  templates were already baked in); this is pure application-layer code.

**Tests added**: `test_nuclei_profiles.py`, `test_nuclei_execute.py`,
`test_auth_profile.py`, `test_auth_context.py`,
`test_api_security_plugin.py`, `test_zap_active_plugin.py`, plus
extensions to `test_scope_gate.py` and a message-text fix in
`test_coverage.py` (the "no API scanner enabled in MVP" recommendation
text changed since API scanning is real now).


---

## P15 — Pipeline reliability: classification stalls, orphaned jobs, timeout retries

**Status: IMPLEMENTED — PENDING LIVE VERIFICATION**

Added 2026-11-13. Unit-tested in an isolated Python 3.12 venv
(asset-classification 16 passed, infrastructure-discovery 65 passed,
vulnerability-intelligence 251 passed) and the frontend suite in a clean
install (22 passed, `next build` OK). Not yet run against the Docker stack;
the reclaim SQL in particular has only been exercised against a fake session.

- **Classification DNS enrichment** (`asset-classification/.../dns/resolver.py`)
  was fully serial: 7 record types x up to 200 hosts x a 3s ceiling. It now
  runs concurrently (`AC_DNS_CONCURRENCY`, default 32 in-flight queries) under
  a hard ceiling (`AC_DNS_MAX_SECONDS`, default 45). Hosts not reached in
  time are classified from discovery data alone.
- **Orphaned jobs.** `ClassificationWorker.reclaim_orphans()` and
  `InfrastructureWorker.reclaim_orphans()` run once at startup and re-enqueue
  jobs left `queued`/`running`; jobs older than `*_RECLAIM_MAX_AGE_SECONDS`
  (6h) are marked failed (`worker_interrupted`). Assumes one replica per
  service; set `AC_RECLAIM_ON_STARTUP=false` / `ID_RECLAIM_ON_STARTUP=false`
  when running several.
- **Timeout retries.** The VI orchestrator no longer retries a plugin that
  timed out (`VI_PLUGIN_RETRY_ON_TIMEOUT`, default false); transient failures
  still retry. Output a scanner produced before its cut-off is now normalized
  instead of discarded (status stays `partial`).
- **Asset Scan UI.** A classification job still queued/running when polling
  ends is reported as still running, not as "Classification failed". The
  poll window is 5 minutes (was 2).
- **Compose.** `VI_NUCLEI_TECH_PASS_ENABLED`, `VI_NUCLEI_MAX_URLS_PER_ASSET`,
  `VI_PLUGIN_RETRY_ON_TIMEOUT`, `AC_DNS_CONCURRENCY` and `AC_DNS_MAX_SECONDS`
  are now passed through to the containers. Before this, the two
  `VI_NUCLEI_*` values in `.env` were never reaching the VI container.

**Known gaps:** classification and infrastructure jobs commit only at the end
of a run, so their status/progress stays `queued`/0 while they work; the
Asset Scan pipeline is still driven from the browser; queues are still
in-memory (reclaim covers restarts, not multi-replica).
