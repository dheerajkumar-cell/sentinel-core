# Asset Discovery Object

Canonical output of the **Asset Discovery Engine** (`schema_version: 1.0.0`).

## Scope

Discovery only. No vulnerability scanning, technology fingerprinting, WHOIS enrichment, or risk scoring.

## Shape

See `examples/asset_discovery.example.json` and Pydantic models in
`app/domain/schemas/discovery.py`.

Key fields: `scan_metadata`, `target`, `root_domain`, `subdomains`,
`related_domains`, `resolved_ips`, `cidrs`, `asns`, `relationships`,
`validation`, `confidence`, `pipeline_status`, `next_actions`.

## Pipeline handoff

`next_actions` includes **Run Asset Intelligence Pipeline** for consumption by
`target-intelligence` and the Scan Orchestrator.
