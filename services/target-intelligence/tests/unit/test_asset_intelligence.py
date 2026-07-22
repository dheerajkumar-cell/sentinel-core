"""Unit tests for Asset Intelligence enrichment assembler."""

from datetime import datetime, timezone
from uuid import uuid4

from app.application.services.enrichment.assembler import assemble_asset_intelligence
from app.domain.entities.profile import TargetInput, TargetKind
from app.domain.schemas.asset_intelligence import AssetIntelligenceObject
from app.infrastructure.adapters.cloud_adapter import CloudIntelligenceAdapter


def _sample_merged() -> dict:
    return {
        "target": {"value": "example.com", "kind": "domain", "organization_name": "Example Org"},
        "organization": {"name": "Example Org", "country": "US"},
        "whois": {
            "registrar": "Reserved",
            "name_servers": ["a.iana-servers.net", "b.iana-servers.net"],
        },
        "asn": [{"asn": 13335, "name": "CLOUDFLARENET", "owner": "Cloudflare", "country": "US"}],
        "dns": [
            {"type": "A", "name": "example.com", "value": "93.184.216.34", "ttl": 300},
            {"type": "AAAA", "name": "example.com", "value": "2606:2800:220:1:248:1893:25c8:1946", "ttl": 300},
            {"type": "MX", "name": "example.com", "value": "0 .", "ttl": 300},
            {"type": "TXT", "name": "example.com", "value": '"v=spf1 -all"', "ttl": 300},
            {"type": "TXT", "name": "_dmarc.example.com", "value": '"v=DMARC1; p=reject;"', "ttl": 300},
            {"type": "NS", "name": "example.com", "value": "a.iana-servers.net.", "ttl": 300},
        ],
        "certificates": [
            {
                "issuer": "Test CA",
                "common_name": "example.com",
                "name_value": ["example.com", "*.example.com", "www.example.com"],
                "wildcard": True,
                "not_before": "2024-01-01",
                "not_after": "2025-01-01",
            }
        ],
        "cloud": [{"provider": "Cloudflare", "confidence": 0.8, "evidence": ["cloudflare"], "category": "cdn"}],
        "related_domains": ["www.example.com", "api.example.com"],
        "metadata": {
            "adapters": {
                "dns": {"count": 6, "dnssec": {"enabled": False}},
                "whois": {"sources": ["rdap"]},
                "certificates": {"count": 1},
                "asn": {"count": 1},
                "passive_osint": {
                    "providers": {
                        "shodan": {"enabled": False, "reason": "missing_api_key"},
                        "censys": {"enabled": False, "reason": "missing_api_key"},
                    }
                },
            }
        },
    }


def test_asset_intelligence_keeps_legacy_fields():
    obj = assemble_asset_intelligence(
        target=TargetInput(value="example.com", kind=TargetKind.DOMAIN, organization_name="Example Org"),
        merged=_sample_merged(),
        legacy_confidence=0.8,
        job_id=uuid4(),
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        timings={"dns": 12.0, "whois": 40.0},
    )
    assert isinstance(obj, AssetIntelligenceObject)
    assert obj.target["value"] == "example.com"
    assert obj.whois["registrar"] == "Reserved"
    assert isinstance(obj.dns, list) and len(obj.dns) >= 1
    assert isinstance(obj.cloud, list)
    assert obj.confidence_score > 0
    # New sections present
    assert obj.scan_metadata.pipeline_stage == "target_intelligence"
    assert obj.asset.asset_type == "domain"
    assert obj.asset.root_domain == "example.com"
    assert "93.184.216.34" in obj.asset.ip_addresses
    assert obj.dns_intelligence.A
    assert obj.email_security.spf_present is True
    assert obj.email_security.dmarc_present is True
    assert obj.confidence.overall > 0
    assert obj.pipeline_recommendations.recommendations
    assert obj.quality_metrics.coverage_score >= 0
    assert obj.relationships.edges
    assert obj.subdomain_intelligence.wildcard_detection is True
    assert any(h.name == "Cloudflare" for h in obj.technology_hints.hints) or obj.cloud_intelligence.detections


def test_cloud_adapter_detects_providers():
    adapter = CloudIntelligenceAdapter()
    result = adapter.enrich(
        dns_records=[{"type": "NS", "value": "ns1.cloudflare.com."}],
        whois={"name_servers": ["ns1.cloudflare.com"]},
        asn=[],
    )
    providers = [c["provider"] for c in result["cloud"]]
    assert "Cloudflare" in providers


def test_json_schema_exports():
    schema = AssetIntelligenceObject.model_json_schema()
    assert "properties" in schema
    for key in (
        "target",
        "confidence_score",
        "scan_metadata",
        "asset",
        "confidence",
        "pipeline_recommendations",
        "quality_metrics",
    ):
        assert key in schema["properties"]
