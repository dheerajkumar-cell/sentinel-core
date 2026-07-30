"""Unit tests for Asset Classification Engine."""

from __future__ import annotations

from app.application.services.classifier import (
    classify_asset,
    classify_discovery_result,
    classify_exposure_for_ips,
    detect_dangling,
)


def test_rfc1918_internal_exposure():
    exposure, network, _ = classify_exposure_for_ips(["10.1.2.3"])
    assert exposure == "Internal"
    assert network == "private"

    exposure, network, _ = classify_exposure_for_ips(["192.168.1.10"])
    assert exposure == "Internal"

    exposure, network, _ = classify_exposure_for_ips(["172.16.5.5"])
    assert exposure == "Internal"


def test_public_external_exposure():
    exposure, network, _ = classify_exposure_for_ips(["1.1.1.1"])
    assert exposure == "External"
    assert network == "public"


def test_loopback_internal():
    exposure, network, _ = classify_exposure_for_ips(["127.0.0.1"])
    assert exposure == "Internal"
    assert network == "loopback"


def test_dangling_cname_without_addresses():
    status, provider, reasons = detect_dangling(
        {"CNAME": ["shop.example.herokuapp.com"]}
    )
    assert status == "Potential Dangling"
    assert provider == "heroku"
    assert reasons


def test_healthy_cname_with_addresses():
    status, _, _ = detect_dangling(
        {
            "CNAME": ["d111111abcdef8.cloudfront.net"],
            "A": ["13.32.1.1"],
        }
    )
    assert status == "Healthy"


def test_classify_asset_cloudflare_cdn():
    asset = classify_asset(
        hostname="www",
        fqdn="www.example.com",
        ips=["104.16.1.1"],
        records={"CNAME": ["www.example.com.cdn.cloudflare.net"], "A": ["104.16.1.1"]},
        status="resolved",
        dnssec=True,
    )
    assert asset.asset_state == "Live"
    assert asset.exposure == "External"
    assert asset.internet_reachable is True
    assert asset.cdn == "Cloudflare"
    assert asset.dns_health in {"Healthy", "Misconfigured"}
    assert asset.classification["asset_state"] == "Live"
    assert asset.confidence > 0.5


def test_classify_discovery_result_summary():
    discovery = {
        "target": {"value": "example.com", "kind": "domain"},
        "root_domain": {"domain": "example.com"},
        "subdomains": [
            {
                "hostname": "www",
                "fqdn": "www.example.com",
                "resolved_ips": ["93.184.216.34"],
                "records": {"A": ["93.184.216.34"]},
                "status": "resolved",
                "discovery_source": ["crt_sh"],
            },
            {
                "hostname": "old",
                "fqdn": "old.example.com",
                "resolved_ips": [],
                "records": {"CNAME": ["old.example.com.s3.amazonaws.com"]},
                "status": "unresolved",
                "discovery_source": ["rapiddns"],
            },
            {
                "hostname": "intranet",
                "fqdn": "intranet.example.com",
                "resolved_ips": ["10.0.0.5"],
                "records": {"A": ["10.0.0.5"]},
                "status": "resolved",
            },
        ],
    }
    result = classify_discovery_result(discovery)
    assert result.summary.total_assets == 3
    assert result.summary.external_assets >= 1
    assert result.summary.internal_assets >= 1
    assert result.summary.dangling_dns_candidates >= 1
    assert result.pipeline_status["next_stage"] == "asset_scan_report"
