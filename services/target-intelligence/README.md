# Target Intelligence Service

Asset Discovery Pipeline — **Stage 1**.

Gathers **passive** intelligence about a target organization. It does **not**
perform port scanning, web crawling, fingerprinting, or vulnerability assessment.

Output is the canonical **Asset Intelligence Object** (`schema_version: 2.0.0`):
legacy v1 fields are retained; enriched sections power downstream pipeline stages.

See [docs/ASSET_INTELLIGENCE.md](docs/ASSET_INTELLIGENCE.md),
[docs/asset_intelligence.schema.json](docs/asset_intelligence.schema.json), and
[examples/asset_intelligence.example.json](examples/asset_intelligence.example.json).

## Inputs

- Domain
- Organization name
- IP
- CIDR
- ASN

## Modules (replaceable adapters)

| Adapter | Source |
|---------|--------|
| WHOIS | RDAP + python-whois |
| ASN | BGPView API (configurable) |
| Certificates | crt.sh CT (configurable) |
| DNS | dnspython (A/AAAA/MX/TXT/CAA/SOA/NS/SRV/PTR + DNSSEC hint) |
| Cloud | Passive CDN/cloud fingerprint from DNS/WHOIS/ASN |
| Organization | Aggregated domains / ASNs / ranges / brands |
| Passive OSINT | Optional Shodan / Censys / URLScan / VT / SecurityTrails / FOFA / BinaryEdge / ThreatFox (API keys; missing keys skip gracefully) |

## API

Via gateway: `http://localhost:8000/api/v1/intelligence`

- `POST /gather` — gather profile (`sync=false` recommended; poll job)
- `GET /jobs`
- `GET /jobs/{id}`
- `GET /jobs/{id}/profile` — full Asset Intelligence Object

Swagger / OpenAPI: `http://localhost:8006/docs`  
Health: `/health/live` `/health/ready`  
Metrics: `/metrics`

`ProfileResponse` extends `AssetIntelligenceObject` and documents all v2 sections
in OpenAPI automatically via Pydantic models.

## Persistence (SQLAlchemy)

Schema `intelligence`:

- `organizations`, `targets`, `intelligence_jobs` (full object in `profile` JSONB)
- Child tables: `asns`, `certificates`, `dns_records`, `related_domains`, `metadata_records`

Models: `app/infrastructure/persistence/models.py`

## Run

```bash
# with full stack
docker compose up -d --build target-intelligence api-gateway
docker compose exec target-intelligence alembic upgrade head
docker compose exec target-intelligence pytest tests/unit -q
```

## Permissions

- `intelligence:read`
- `intelligence:write`
