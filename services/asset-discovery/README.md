# Asset Discovery Engine

Asset Discovery Pipeline — **Stage 0 / Discovery**.

Discovers internet-facing assets only.

Does **not**:
- vulnerability scan
- fingerprint technologies
- enrich WHOIS
- calculate risk

## Inputs

Domain · Organization · IP · CIDR · ASN

## Plugins (async, plugin-based)

| Plugin | Purpose | Notes |
|--------|---------|-------|
| Subfinder | Passive subdomain enum | binary optional |
| Amass | Deep passive enum | binary optional |
| Assetfinder | Passive assets | binary optional |
| Findomain | Fast DNS enum | binary optional |
| crt.sh | Certificate Transparency | HTTP |
| Chaos | ProjectDiscovery dataset | API key optional |
| SecurityTrails | Historical DNS | API key optional |
| RapidDNS | Passive DNS | HTTP |
| AlienVault OTX | Passive DNS intel | API key optional |
| Common Crawl | Public URLs | HTTP |
| URLScan Public | Observed assets | API key optional |
| ASN Enumeration | IP ranges / reverse ASN | BGPView |
| Reverse DNS | PTR hosts | dnspython |
| DNS Brute | Wordlist discovery | dnsx or dnspython |

Missing binaries / API keys are skipped gracefully.

## Output

Canonical **Asset Discovery Object** (`schema_version: 1.0.0`) with:

- scan_metadata, target, root_domain
- subdomains (deduped, multi-source confidence)
- related_domains, resolved_ips, cidrs, asns
- relationships (KG-ready)
- validation, confidence, pipeline_status, next_actions

## API

Gateway: `http://localhost:8000/api/v1/discovery`

- `POST /scan`
- `GET /jobs`
- `GET /jobs/{id}`
- `GET /jobs/{id}/result`
- `WS /ws/jobs/{id}` — progress events

OpenAPI: `http://localhost:8007/docs`  
Health: `/health/live` `/health/ready`  
Metrics: `/metrics`

## Permissions

- `discovery:read`
- `discovery:write`

## Run

```bash
docker compose up -d --build asset-discovery api-gateway
docker compose exec asset-discovery alembic upgrade head
docker compose exec asset-discovery pytest tests/unit -q
```

## Next pipeline stage

`next_actions` includes **Run Asset Intelligence Pipeline** (target-intelligence).
