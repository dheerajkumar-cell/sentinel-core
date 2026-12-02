"""DNS enrichment is concurrent, ordered, and strictly time-boxed."""

from __future__ import annotations

import asyncio
import time

import pytest

from app.core.config import Settings
from app.infrastructure.dns import resolver as resolver_module
from app.infrastructure.dns.resolver import DnsEnricher


class _Answer(list):
    pass


class _Rdata:
    def __init__(self, text: str) -> None:
        self._text = text

    def to_text(self) -> str:
        return self._text


def _settings(**overrides) -> Settings:
    base = {
        "dns_lookup_enabled": True,
        "dns_timeout_seconds": 3.0,
        "dns_concurrency": 64,
        "dns_max_seconds": 5.0,
    }
    base.update(overrides)
    settings = Settings()
    for key, value in base.items():
        object.__setattr__(settings, key, value)
    return settings


def _enricher(monkeypatch, *, delay: float, settings: Settings, slow_hosts=()):
    enricher = DnsEnricher(settings)
    calls: list[tuple[str, str]] = []

    async def fake_resolve(fqdn, rdtype):
        calls.append((fqdn, str(rdtype)))
        await asyncio.sleep(30.0 if fqdn in slow_hosts else delay)
        if rdtype == resolver_module.dns.rdatatype.A:
            return _Answer([_Rdata("203.0.113.7")])
        raise resolver_module.dns.exception.DNSException("no answer")

    monkeypatch.setattr(enricher._resolver, "resolve", fake_resolve)
    return enricher, calls


def _discovery(count: int) -> dict:
    return {
        "subdomains": [
            {"fqdn": f"h{i}.example.com", "status": "discovered"} for i in range(count)
        ]
    }


@pytest.mark.asyncio
async def test_lookups_run_concurrently(monkeypatch):
    enricher, calls = _enricher(monkeypatch, delay=0.05, settings=_settings())
    started = time.perf_counter()
    out = await enricher.enrich_subdomains(_discovery(40))
    elapsed = time.perf_counter() - started

    # Serial would be 40 hosts x 7 record types x 0.05s = 14s.
    assert elapsed < 2.0
    assert len(calls) == 40 * 7
    assert [s["fqdn"] for s in out["subdomains"]] == [
        f"h{i}.example.com" for i in range(40)
    ]
    assert all(s["resolved_ips"] == ["203.0.113.7"] for s in out["subdomains"])
    assert all(s["status"] == "resolved" for s in out["subdomains"])


@pytest.mark.asyncio
async def test_budget_cuts_off_slow_hosts_without_losing_the_rest(monkeypatch):
    enricher, _ = _enricher(
        monkeypatch,
        delay=0.01,
        settings=_settings(dns_max_seconds=1.0),
        slow_hosts={"h3.example.com"},
    )
    started = time.perf_counter()
    out = await enricher.enrich_subdomains(_discovery(6))
    elapsed = time.perf_counter() - started

    assert elapsed < 3.0
    by_name = {s["fqdn"]: s for s in out["subdomains"]}
    assert len(by_name) == 6
    assert "resolved_ips" not in by_name["h3.example.com"]
    assert by_name["h3.example.com"]["status"] == "discovered"
    assert by_name["h0.example.com"]["resolved_ips"] == ["203.0.113.7"]


@pytest.mark.asyncio
async def test_respects_max_lookups_and_skips_already_resolved(monkeypatch):
    enricher, calls = _enricher(monkeypatch, delay=0.0, settings=_settings())
    discovery = _discovery(5)
    discovery["subdomains"][0] = {
        "fqdn": "known.example.com",
        "records": {"A": ["198.51.100.1"]},
        "resolved_ips": ["198.51.100.1"],
    }
    out = await enricher.enrich_subdomains(discovery, max_lookups=2)

    looked_up = {fqdn for fqdn, _ in calls}
    assert looked_up == {"h1.example.com", "h2.example.com"}
    assert out["subdomains"][0]["resolved_ips"] == ["198.51.100.1"]
    assert "resolved_ips" not in out["subdomains"][4]


@pytest.mark.asyncio
async def test_disabled_lookup_leaves_discovery_untouched(monkeypatch):
    enricher, calls = _enricher(
        monkeypatch, delay=0.0, settings=_settings(dns_lookup_enabled=False)
    )
    discovery = _discovery(3)
    out = await enricher.enrich_subdomains(discovery)

    assert calls == []
    assert out["subdomains"] == discovery["subdomains"]


@pytest.mark.asyncio
async def test_concurrency_limit_is_enforced(monkeypatch):
    settings = _settings(dns_concurrency=4)
    enricher = DnsEnricher(settings)
    in_flight = 0
    peak = 0

    async def fake_resolve(fqdn, rdtype):
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        raise resolver_module.dns.exception.DNSException("no answer")

    monkeypatch.setattr(enricher._resolver, "resolve", fake_resolve)
    await enricher.enrich_subdomains(_discovery(10))

    assert peak <= 4
