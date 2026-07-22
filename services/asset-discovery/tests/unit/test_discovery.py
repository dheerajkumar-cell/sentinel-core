"""Unit tests for Asset Discovery Engine."""

from datetime import datetime, timezone

from app.domain.schemas.discovery import AssetDiscoveryObject, DiscoveredAsset
from app.infrastructure.plugins.helpers import clean_hostname, root_domain
from app.infrastructure.plugins.base import DiscoveryResult, RawFinding


def test_clean_hostname():
    assert clean_hostname("HTTPS://API.Example.COM/path") == "api.example.com"
    assert clean_hostname("*.example.com") == "example.com"
    assert clean_hostname("not a host") is None


def test_root_domain():
    assert root_domain("api.www.example.com") == "example.com"


def test_asset_discovery_object_schema():
    obj = AssetDiscoveryObject(
        target={"value": "example.com", "kind": "domain"},
        subdomains=[
            DiscoveredAsset(
                hostname="www",
                root_domain="example.com",
                fqdn="www.example.com",
                discovery_source=["crt_sh", "subfinder"],
                discovery_time=datetime.now(timezone.utc),
                confidence=0.9,
                status="resolved",
                resolved_ips=["93.184.216.34"],
            )
        ],
        next_actions=["Run Asset Intelligence Pipeline"],
    )
    data = obj.model_dump(mode="json")
    assert data["object_type"] == "asset_discovery"
    assert data["subdomains"][0]["discovery_source"] == ["crt_sh", "subfinder"]
    assert "whois" not in data
    assert "risk" not in data
    schema = AssetDiscoveryObject.model_json_schema()
    assert "subdomains" in schema["properties"]
    assert "relationships" in schema["properties"]


def test_dedupe_merge_sources():
    # Simulate merge logic used by orchestrator
    by_host: dict[str, DiscoveredAsset] = {}
    findings = [
        RawFinding(hostname="api.example.com", source="crt_sh"),
        RawFinding(hostname="api.example.com", source="subfinder"),
        RawFinding(hostname="www.example.com", source="rapiddns"),
    ]
    for finding in findings:
        host = clean_hostname(finding.hostname)
        assert host
        if host not in by_host:
            by_host[host] = DiscoveredAsset(
                hostname=host.split(".")[0],
                root_domain=root_domain(host),
                fqdn=host,
                discovery_source=[finding.source],
                confidence=0.4,
            )
        elif finding.source not in by_host[host].discovery_source:
            by_host[host].discovery_source.append(finding.source)
    assert len(by_host) == 2
    assert set(by_host["api.example.com"].discovery_source) == {"crt_sh", "subfinder"}


def test_discovery_result_never_raw_tool_dump():
    result = DiscoveryResult(
        plugin="subfinder",
        findings=[RawFinding(hostname="a.example.com", source="subfinder")],
    )
    assert all(isinstance(f, RawFinding) for f in result.findings)
    assert not hasattr(result, "raw_stdout")
