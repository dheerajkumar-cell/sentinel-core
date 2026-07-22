"""Unit tests for target kind normalization."""

from app.domain.entities.profile import TargetInput, TargetKind
from app.domain.services.target_normalize import looks_like_domain, normalize_target_input


def test_organization_domain_coerced_to_domain():
    out = normalize_target_input(
        TargetInput(value="unosecur.com", kind=TargetKind.ORGANIZATION)
    )
    assert out.kind == TargetKind.DOMAIN
    assert out.value == "unosecur.com"


def test_organization_company_name_unchanged():
    out = normalize_target_input(
        TargetInput(value="Acme Security Inc", kind=TargetKind.ORGANIZATION)
    )
    assert out.kind == TargetKind.ORGANIZATION
    assert out.value == "Acme Security Inc"


def test_looks_like_domain():
    assert looks_like_domain("example.com")
    assert looks_like_domain("api.unosecur.com")
    assert not looks_like_domain("Acme Corp")
    assert not looks_like_domain("1.2.3.4")
