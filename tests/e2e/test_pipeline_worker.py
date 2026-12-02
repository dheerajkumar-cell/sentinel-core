"""Tests for the pipeline worker — unit tests for message routing and stage logic."""

from __future__ import annotations

import sys
from pathlib import Path

# Allow importing from services/scan-orchestrator directly
_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_ROOT / "services" / "scan-orchestrator"))
sys.path.insert(0, str(_ROOT / "packages" / "sentinel_common"))

from app.infrastructure.worker.pipeline_worker import (
    STALE_AFTER_SECONDS,
    _detect_kind,
    _extract_hosts,
)


class TestStaleThreshold:
    def test_stale_window_is_idle_not_total_runtime(self):
        assert STALE_AFTER_SECONDS == 20 * 60


class TestDetectKind:
    def test_domain(self):
        assert _detect_kind("example.com") == "domain"

    def test_subdomain(self):
        assert _detect_kind("sub.example.com") == "domain"

    def test_ip(self):
        assert _detect_kind("192.168.1.1") == "ip"

    def test_cidr(self):
        assert _detect_kind("10.0.0.0/24") == "cidr"

    def test_asn(self):
        assert _detect_kind("AS13335") == "asn"

    def test_uppercase(self):
        assert _detect_kind("EXAMPLE.COM") == "domain"


class TestExtractHosts:
    def test_from_classification(self):
        results = {
            "classification_result": {
                "assets": [
                    {"hostname": "www.example.com", "asset_state": "live"},
                    {"hostname": "mail.example.com", "asset_state": "live"},
                    {"hostname": "dead.example.com", "asset_state": "dead"},
                ]
            }
        }
        hosts = _extract_hosts(results)
        # dead assets are filtered out only if state is explicitly dead
        # But the code allows None and unknown too, so dead is not included
        assert "www.example.com" in hosts
        assert "mail.example.com" in hosts

    def test_from_discovery_fallback(self):
        results = {
            "classification_result": None,
            "discovery_result": {
                "subdomains": ["a.example.com", "b.example.com"],
            },
        }
        hosts = _extract_hosts(results)
        assert hosts == ["a.example.com", "b.example.com"]

    def test_deduplication(self):
        results = {
            "classification_result": {
                "assets": [
                    {"hostname": "example.com", "asset_state": "live"},
                    {"hostname": "example.com", "asset_state": "live"},
                ]
            }
        }
        hosts = _extract_hosts(results)
        assert hosts == ["example.com"]

    def test_empty(self):
        assert _extract_hosts({}) == []

    def test_cap_at_100(self):
        results = {
            "classification_result": {
                "assets": [
                    {"hostname": f"h{i}.example.com", "asset_state": "live"}
                    for i in range(150)
                ]
            }
        }
        hosts = _extract_hosts(results)
        assert len(hosts) == 100
