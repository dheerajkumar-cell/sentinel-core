"""Unit tests for confidence scoring and cloud enrichment."""

from app.application.services.confidence import score_profile
from app.infrastructure.adapters.cloud_adapter import CloudIntelligenceAdapter


def test_score_profile_empty():
    assert score_profile({}) == 0.0


def test_score_profile_with_signals():
    score = score_profile(
        {
            "whois": {"registrar": "Example"},
            "dns": [{"type": "A", "value": "1.2.3.4"}] * 4,
            "certificates": [{"id": 1}],
            "asn": [{"asn": 123}],
            "cloud": [{"provider": "Cloudflare"}],
            "related_domains": ["a.example.com"],
            "organization": {"name": "Example Inc"},
        }
    )
    assert 0.5 <= score <= 1.0


def test_cloud_enrich_detects_cloudflare():
    adapter = CloudIntelligenceAdapter()
    result = adapter.enrich(
        dns_records=[{"type": "NS", "value": "ns1.cloudflare.com."}],
        whois={"name_servers": ["ns1.cloudflare.com"]},
        asn=[],
    )
    providers = [c["provider"] for c in result["cloud"]]
    assert "Cloudflare" in providers
