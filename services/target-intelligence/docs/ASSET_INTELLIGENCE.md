# Asset Intelligence Object (v2)

Canonical payload produced by **Target Intelligence** (pipeline stage 1) and
consumed by every downstream stage.

Schema version: **2.0.0**  
Object type: `asset_intelligence`

## Backward compatibility

Legacy v1 fields are **retained and populated**:

| Field | Type |
|-------|------|
| `target` | object |
| `organization` | object |
| `whois` | object |
| `asn` | array |
| `dns` | array |
| `certificates` | array |
| `cloud` | array |
| `related_domains` | string[] |
| `metadata` | object |
| `confidence_score` | number |

New sections are **additive**. Consumers that only read v1 fields continue to work.

## Enriched sections

1. `scan_metadata` — scan identity, timing, workflow/tool/adapter versions  
2. `asset` — stable `asset_id`, type, FQDN, IPs, ownership tags  
3. `subdomain_intelligence` — discovered hosts, wildcard/duplicate signals  
4. `infrastructure` — per-IP ASN / ISP / geo / reverse DNS  
5. `cloud_intelligence` — provider/service/confidence/evidence  
6. `certificate_intelligence` — TLS/CT details (issuer, SAN, expiry, algorithms)  
7. `technology_hints` — passive SaaS / platform inferences + confidence  
8. `email_security` — SPF/DKIM/DMARC/MX score + gaps  
9. `passive_osint` — Censys/Shodan/URLScan/ThreatFox/VT/SecurityTrails/FOFA/BinaryEdge (keys optional)  
10. `dns_intelligence` — typed records + DNSSEC / zone-transfer status / TTL analysis  
11. `relationships` — nodes + edges for a future knowledge graph  
12. `confidence` — overall, component scores, reasoning, missing data, failed adapters  
13. `pipeline_recommendations` — next orchestrator actions  
14. `quality_metrics` — coverage / discovery / enrichment / adapter success  
15. `adapter_diagnostics` — per-adapter timing, status, errors, cache  
16. `security_hints` — passive-only security inferences (no active scanning)

## Artifacts

| Artifact | Path |
|----------|------|
| Pydantic models | `app/domain/schemas/asset_intelligence.py` |
| Assembler | `app/application/services/enrichment/assembler.py` |
| SQLAlchemy persistence | `app/infrastructure/persistence/models.py` (`intelligence_jobs.profile` JSONB) |
| JSON Schema | `docs/asset_intelligence.schema.json` |
| Example | `examples/asset_intelligence.example.json` |
| Unit tests | `tests/unit/test_asset_intelligence.py` |

## API

`GET /api/v1/intelligence/jobs/{id}/profile` returns `ProfileResponse`, which
**is** an `AssetIntelligenceObject` (legacy + enriched).

OpenAPI: `http://localhost:8006/docs`

## Downstream consumers

Prepared for:

- Infrastructure Discovery  
- Port Scanner  
- Fingerprinting  
- Threat Intelligence  
- Risk Engine  
- Knowledge Graph  
- Dashboard / Reporting  
- AI False Positive Engine  
- Feedback Engine  

`pipeline_recommendations[].action` values are stable strings intended for the
Scan Orchestrator (e.g. `run_subdomain_enumeration`, `run_port_scan`).

## Persistence model

The full object is stored in `intelligence.intelligence_jobs.profile` (JSONB).
Normalized child tables (`asns`, `certificates`, `dns_records`, `related_domains`,
`metadata_records`) remain for query/index use and mirror legacy slices.

## Passive-only guarantee

Adapters must not perform active scanning (no port probes, no HTTP crawling,
no vulnerability checks). Missing OSINT API keys degrade gracefully with
`enabled: false` and a `reason`.
