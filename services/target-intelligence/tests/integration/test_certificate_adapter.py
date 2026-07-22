"""Integration-style tests for certificate adapter with mocked HTTP."""

import pytest
import respx
from httpx import Response

from app.core.config import Settings
from app.domain.entities.profile import TargetInput, TargetKind
from app.infrastructure.adapters.certificate_adapter import CertificateIntelligenceAdapter
from app.infrastructure.http.client import HttpClient


@pytest.mark.asyncio
@respx.mock
async def test_certificate_adapter_parses_crt_sh():
    settings = Settings()
    settings.crt_sh_base_url = "https://crt.sh"
    http = HttpClient(settings)
    adapter = CertificateIntelligenceAdapter(settings, http)

    respx.get("https://crt.sh/").mock(
        return_value=Response(
            200,
            json=[
                {
                    "id": 1,
                    "issuer_name": "Test CA",
                    "not_before": "2024-01-01",
                    "not_after": "2025-01-01",
                    "common_name": "example.com",
                    "name_value": "example.com\n*.example.com\napi.example.com",
                    "serial_number": "abc",
                }
            ],
        )
    )

    result = await adapter.gather(
        TargetInput(value="example.com", kind=TargetKind.DOMAIN)
    )
    await http.aclose()

    assert len(result["certificates"]) == 1
    assert result["certificates"][0]["wildcard"] is True
    assert "api.example.com" in result["related_domains"]
