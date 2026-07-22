"""Unit tests for schedule-independent ASN parsing helpers."""

from app.infrastructure.adapters.asn_adapter import AsnIntelligenceAdapter
from app.core.config import Settings
from app.infrastructure.http.client import HttpClient


def test_parse_asn():
    adapter = AsnIntelligenceAdapter(Settings(), HttpClient(Settings()))
    assert adapter._parse_asn("AS13335") == 13335
    assert adapter._parse_asn("15169") == 15169
    assert adapter._parse_asn("nope") is None
