#!/usr/bin/env python3
"""Regenerate Asset Intelligence JSON Schema + example.

Usage (inside container or with PYTHONPATH set):

    python scripts/export_asset_intelligence_artifacts.py
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from app.application.services.enrichment.assembler import assemble_asset_intelligence
from app.domain.entities.profile import TargetInput, TargetKind
from app.domain.schemas.asset_intelligence import AssetIntelligenceObject

ROOT = Path(__file__).resolve().parents[1]


def _sample_merged() -> dict:
    return {
        "target": {
            "value": "example.com",
            "kind": "domain",
            "organization_name": "Example Org",
        },
        "organization": {
            "name": "Example Org",
            "country": "US",
            "known_domains": ["example.com"],
        },
        "whois": {
            "registrar": "Reserved",
            "name_servers": ["a.iana-servers.net", "b.iana-servers.net"],
        },
        "asn": [
            {
                "asn": 13335,
                "name": "CLOUDFLARENET",
                "owner": "Cloudflare",
                "country": "US",
                "isp": "Cloudflare",
            }
        ],
        "dns": [
            {"type": "A", "name": "example.com", "value": "93.184.216.34", "ttl": 300},
            {
                "type": "AAAA",
                "name": "example.com",
                "value": "2606:2800:220:1:248:1893:25c8:1946",
                "ttl": 300,
            },
            {"type": "MX", "name": "example.com", "value": "0 .", "ttl": 300},
            {"type": "TXT", "name": "example.com", "value": '"v=spf1 -all"', "ttl": 300},
            {
                "type": "TXT",
                "name": "_dmarc.example.com",
                "value": '"v=DMARC1; p=reject;"',
                "ttl": 300,
            },
            {"type": "NS", "name": "example.com", "value": "a.iana-servers.net.", "ttl": 300},
            {
                "type": "CAA",
                "name": "example.com",
                "value": '0 issue "letsencrypt.org"',
                "ttl": 300,
            },
        ],
        "certificates": [
            {
                "issuer": "Test CA",
                "common_name": "example.com",
                "name_value": ["example.com", "*.example.com", "www.example.com"],
                "wildcard": True,
                "not_before": "2024-01-01",
                "not_after": "2025-01-01",
                "public_key_algorithm": "RSA",
                "signature_algorithm": "sha256WithRSAEncryption",
            }
        ],
        "cloud": [
            {
                "provider": "Cloudflare",
                "confidence": 0.8,
                "evidence": ["cloudflare"],
                "category": "cdn",
            }
        ],
        "related_domains": ["www.example.com", "api.example.com"],
        "metadata": {
            "adapters": {
                "dns": {"count": 7, "dnssec": {"enabled": False}, "status": "ok"},
                "whois": {"sources": ["rdap"], "status": "ok"},
                "certificates": {"count": 1, "status": "ok"},
                "asn": {"count": 1, "status": "ok"},
                "passive_osint": {
                    "providers": {
                        "shodan": {"enabled": False, "reason": "missing_api_key"},
                        "censys": {"enabled": False, "reason": "missing_api_key"},
                        "urlscan": {
                            "enabled": False,
                            "reason": "missing_api_key_or_not_configured",
                        },
                        "threatfox": {
                            "enabled": False,
                            "reason": "missing_api_key_or_not_configured",
                        },
                        "virustotal": {
                            "enabled": False,
                            "reason": "missing_api_key_or_not_configured",
                        },
                        "securitytrails": {
                            "enabled": False,
                            "reason": "missing_api_key_or_not_configured",
                        },
                        "fofa": {
                            "enabled": False,
                            "reason": "missing_api_key_or_not_configured",
                        },
                        "binaryedge": {
                            "enabled": False,
                            "reason": "missing_api_key_or_not_configured",
                        },
                    }
                },
            }
        },
    }


def main() -> None:
    obj = assemble_asset_intelligence(
        target=TargetInput(
            value="example.com",
            kind=TargetKind.DOMAIN,
            organization_name="Example Org",
        ),
        merged=_sample_merged(),
        legacy_confidence=0.82,
        job_id=UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        started_at=datetime(2026, 7, 21, 10, 0, 0, tzinfo=timezone.utc),
        completed_at=datetime(2026, 7, 21, 10, 0, 2, 500000, tzinfo=timezone.utc),
        timings={
            "dns": 12.0,
            "whois": 40.0,
            "asn": 55.0,
            "certificates": 120.0,
            "cloud": 1.0,
            "passive_osint": 2.0,
        },
    )
    examples = ROOT / "examples"
    docs = ROOT / "docs"
    examples.mkdir(exist_ok=True)
    docs.mkdir(exist_ok=True)
    (examples / "asset_intelligence.example.json").write_text(
        json.dumps(obj.model_dump(mode="json"), indent=2) + "\n"
    )
    (docs / "asset_intelligence.schema.json").write_text(
        json.dumps(AssetIntelligenceObject.model_json_schema(), indent=2) + "\n"
    )
    print("wrote", examples / "asset_intelligence.example.json")
    print("wrote", docs / "asset_intelligence.schema.json")


if __name__ == "__main__":
    main()
