"""API discovery: OpenAPI, Katana, Kiterunner, merge/dedupe, skip isolation."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from app.application.services.orchestrator import WebEnumOrchestrator
from app.core.config import Settings
from app.domain.schemas.web_enum import ApiEndpoint, LiveUrl, PluginDiagnostic
from app.infrastructure.plugins.helpers import (
    dedupe_endpoints,
    in_scope_url,
    looks_like_api,
    looks_like_spec,
)
from app.infrastructure.plugins.katana_plugin import (
    discover_katana,
    endpoint_from_katana,
    parse_katana_line,
)
from app.infrastructure.plugins.kiterunner_plugin import (
    discover_kiterunner,
    parse_kiterunner_output,
)
from app.infrastructure.plugins.openapi_parser import (
    discover_openapi,
    parse_openapi_document,
)


def _settings(**overrides) -> Settings:
    settings = Settings()
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def _live(host: str = "example.com", scheme: str = "https") -> LiveUrl:
    return LiveUrl(url=f"{scheme}://{host}", host=host, status_code=200, source="httpx")


OPENAPI_FIXTURE = {
    "openapi": "3.0.0",
    "info": {"title": "Demo", "version": "1.0.0"},
    "paths": {
        "/users": {
            "get": {"operationId": "listUsers"},
            "post": {"operationId": "createUser"},
        },
        "/health": {"get": {}},
    },
}


def test_looks_like_api_and_spec():
    assert looks_like_api("https://example.com/api/v1/users")
    assert looks_like_api("https://example.com/graphql")
    assert looks_like_api("https://example.com/openapi.json")
    assert not looks_like_api("https://example.com/about")
    assert looks_like_spec("https://example.com/swagger.json")
    assert looks_like_spec("https://example.com/v3/api-docs")
    assert not looks_like_spec("https://example.com/api/users")


def test_in_scope_and_dedupe():
    allowed = {"example.com"}
    assert in_scope_url("https://example.com/api", allowed)
    assert not in_scope_url("https://evil.test/api", allowed)
    endpoints = dedupe_endpoints(
        [
            ApiEndpoint(
                url="https://example.com/api",
                host="example.com",
                path="/api",
                method="get",
                source="openapi",
            ),
            ApiEndpoint(
                url="https://example.com/api",
                host="example.com",
                path="/api",
                method="GET",
                source="katana",
            ),
            ApiEndpoint(
                url="https://example.com/api/users",
                host="example.com",
                path="/api/users",
                method="GET",
                source="kiterunner",
            ),
        ]
    )
    assert len(endpoints) == 2
    assert endpoints[0].source == "openapi"


def test_parse_openapi_fixture_to_endpoints():
    found = parse_openapi_document(
        OPENAPI_FIXTURE, "https://example.com/openapi.json", {"example.com"}
    )
    methods = {(e.method, e.path) for e in found}
    assert ("GET", "/users") in methods
    assert ("POST", "/users") in methods
    assert ("GET", "/health") in methods
    assert all(e.source == "openapi" for e in found)
    assert all(e.spec_url == "https://example.com/openapi.json" for e in found)
    assert all(e.host == "example.com" for e in found)


def test_parse_openapi_drops_off_host_spec():
    found = parse_openapi_document(
        OPENAPI_FIXTURE, "https://evil.test/openapi.json", {"example.com"}
    )
    assert found == []


@pytest.mark.asyncio
async def test_openapi_skips_without_live_urls():
    endpoints, diag, specs = await discover_openapi([], _settings())
    assert endpoints == []
    assert specs == []
    assert diag.status == "skipped"
    assert diag.skipped_reason == "no_live_urls"


@pytest.mark.asyncio
async def test_openapi_skips_when_disabled():
    endpoints, diag, _ = await discover_openapi(
        [_live()], _settings(openapi_enabled=False)
    )
    assert endpoints == []
    assert diag.skipped_reason == "disabled"


@pytest.mark.asyncio
async def test_openapi_parses_fetched_spec(monkeypatch):
    class _Resp:
        status_code = 200
        text = '{"openapi":"3.0.0","paths":{"/pets":{"get":{"operationId":"listPets"}}}}'
        headers = {"content-type": "application/json"}

    class _Client:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url):
            assert "openapi.json" in url or url.endswith("/openapi.json")
            return _Resp()

    monkeypatch.setattr(
        "app.infrastructure.plugins.openapi_parser.httpx.AsyncClient", _Client
    )
    endpoints, diag, specs = await discover_openapi(
        [_live()], _settings(openapi_paths="/openapi.json")
    )
    assert diag.status == "ok"
    assert any(e.path == "/pets" and e.method == "GET" for e in endpoints)
    assert specs


def test_parse_katana_jsonl_and_scope():
    row = parse_katana_line(
        '{"request":{"endpoint":"https://example.com/api/v1/users","method":"GET"},'
        '"response":{"status_code":200}}'
    )
    assert row is not None
    endpoint = endpoint_from_katana(row, {"example.com"})
    assert endpoint is not None
    assert endpoint.source == "katana"
    assert endpoint.path == "/api/v1/users"

    off = parse_katana_line(
        '{"url":"https://evil.test/api/secret","request":{"method":"GET"}}'
    )
    assert endpoint_from_katana(off or {}, {"example.com"}) is None

    page = parse_katana_line('{"url":"https://example.com/about"}')
    assert endpoint_from_katana(page or {}, {"example.com"}) is None


@pytest.mark.asyncio
async def test_katana_skips_when_binary_missing():
    with patch(
        "app.infrastructure.plugins.katana_plugin.binary_available", return_value=False
    ):
        endpoints, diag, specs = await discover_katana([_live()], _settings())
    assert endpoints == []
    assert specs == []
    assert diag.status == "skipped"
    assert diag.skipped_reason == "binary_unavailable:katana"


@pytest.mark.asyncio
async def test_katana_parses_mocked_stdout():
    async def fake_run(args, **kwargs):
        return (
            0,
            '{"request":{"endpoint":"https://example.com/api/v1","method":"GET"},'
            '"response":{"status_code":200}}\n'
            '{"url":"https://example.com/swagger.json"}\n'
            '{"url":"https://evil.test/api/leak"}\n',
            "",
        )

    with (
        patch(
            "app.infrastructure.plugins.katana_plugin.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.plugins.katana_plugin.run_command",
            side_effect=fake_run,
        ),
    ):
        endpoints, diag, specs = await discover_katana([_live()], _settings())
    assert diag.status == "ok"
    assert any(e.path == "/api/v1" for e in endpoints)
    assert "https://example.com/swagger.json" in specs
    assert all(e.host == "example.com" for e in endpoints)


def test_parse_kiterunner_json_and_text():
    json_rows = parse_kiterunner_output(
        '{"results":[{"url":"https://example.com/api/v1","method":"GET","status":200}]}'
    )
    assert json_rows[0]["url"].endswith("/api/v1")
    text_rows = parse_kiterunner_output(
        "GET     200 [    12,  1,  1] https://example.com/graphql"
    )
    assert text_rows[0]["method"] == "GET"
    assert text_rows[0]["status_code"] == 200


@pytest.mark.asyncio
async def test_kiterunner_skips_when_binary_missing():
    with patch(
        "app.infrastructure.plugins.kiterunner_plugin.binary_available",
        return_value=False,
    ):
        endpoints, diag = await discover_kiterunner([_live()], _settings())
    assert endpoints == []
    assert diag.skipped_reason == "binary_unavailable:kr"


@pytest.mark.asyncio
async def test_kiterunner_skips_when_wordlist_missing(tmp_path):
    with patch(
        "app.infrastructure.plugins.kiterunner_plugin.binary_available",
        return_value=True,
    ):
        endpoints, diag = await discover_kiterunner(
            [_live()],
            _settings(kiterunner_wordlist_path=str(tmp_path / "missing.txt")),
        )
    assert endpoints == []
    assert diag.skipped_reason == "wordlist_missing"


@pytest.mark.asyncio
async def test_kiterunner_parses_mocked_stdout(tmp_path):
    wordlist = tmp_path / "api.txt"
    wordlist.write_text("api\n")

    async def fake_run(args, **kwargs):
        return (
            0,
            "GET     200 [ 1, 1, 1] https://example.com/api\n"
            "POST    201 [ 1, 1, 1] https://evil.test/api\n",
            "",
        )

    with (
        patch(
            "app.infrastructure.plugins.kiterunner_plugin.binary_available",
            return_value=True,
        ),
        patch(
            "app.infrastructure.plugins.kiterunner_plugin.run_command",
            side_effect=fake_run,
        ),
    ):
        endpoints, diag = await discover_kiterunner(
            [_live()], _settings(kiterunner_wordlist_path=str(wordlist))
        )
    assert diag.status == "ok"
    assert len(endpoints) == 1
    assert endpoints[0].url == "https://example.com/api"
    assert endpoints[0].source == "kiterunner"


@pytest.mark.asyncio
async def test_orchestrator_merges_and_completes_when_binaries_skip():
    live = [_live()]
    openapi_hit = ApiEndpoint(
        url="https://example.com/users",
        host="example.com",
        path="/users",
        method="GET",
        source="openapi",
        spec_url="https://example.com/openapi.json",
    )
    katana_dup = ApiEndpoint(
        url="https://example.com/users",
        host="example.com",
        path="/users",
        method="GET",
        source="katana",
    )
    kite_hit = ApiEndpoint(
        url="https://example.com/graphql",
        host="example.com",
        path="/graphql",
        method="POST",
        source="kiterunner",
    )

    async def fake_httpx(hosts, settings):
        return live, PluginDiagnostic(plugin="httpx", status="ok", items_found=1)

    async def fake_ffuf(live_urls, settings):
        return [], PluginDiagnostic(
            plugin="ffuf", status="skipped", skipped_reason="binary_unavailable:ffuf"
        )

    async def fake_paths(live_urls, settings):
        return [], PluginDiagnostic(plugin="path_probe", status="ok", items_found=0)

    async def fake_openapi(live_urls, settings, extra_spec_urls=None, probe_well_known=True):
        return (
            [openapi_hit],
            PluginDiagnostic(plugin="openapi", status="ok", items_found=1),
            ["https://example.com/openapi.json"],
        )

    async def fake_katana(live_urls, settings):
        return (
            [katana_dup],
            PluginDiagnostic(plugin="katana", status="ok", items_found=1),
            [],
        )

    async def fake_kite(live_urls, settings):
        return [kite_hit], PluginDiagnostic(
            plugin="kiterunner", status="ok", items_found=1
        )

    with (
        patch(
            "app.application.services.orchestrator.probe_hosts_httpx_binary",
            side_effect=fake_httpx,
        ),
        patch(
            "app.application.services.orchestrator.discover_paths_ffuf",
            side_effect=fake_ffuf,
        ),
        patch(
            "app.application.services.orchestrator.discover_paths_python",
            side_effect=fake_paths,
        ),
        patch(
            "app.application.services.orchestrator.discover_openapi",
            side_effect=fake_openapi,
        ),
        patch(
            "app.application.services.orchestrator.discover_katana",
            side_effect=fake_katana,
        ),
        patch(
            "app.application.services.orchestrator.discover_kiterunner",
            side_effect=fake_kite,
        ),
    ):
        result = await WebEnumOrchestrator(_settings()).run(
            target="example.com", hosts=["example.com"]
        )

    assert result.schema_version == "1.1.0"
    assert result.object_type == "web_enumeration"
    assert {(e.method, e.url) for e in result.api_endpoints} == {
        ("GET", "https://example.com/users"),
        ("POST", "https://example.com/graphql"),
    }
    assert "openapi" in result.plugins_run
    assert "katana" in result.plugins_run
    assert "kiterunner" in result.plugins_run
    assert "ffuf" in result.plugins_skipped
    assert result.metadata["api_endpoints_by_source"]["openapi"] == 1
    assert result.metadata["api_endpoints_by_source"]["kiterunner"] == 1


@pytest.mark.asyncio
async def test_orchestrator_completes_when_api_binaries_skip():
    live = [_live()]

    async def fake_httpx(hosts, settings):
        return live, PluginDiagnostic(plugin="httpx", status="ok", items_found=1)

    async def fake_ffuf(live_urls, settings):
        return [], PluginDiagnostic(
            plugin="ffuf", status="skipped", skipped_reason="binary_unavailable:ffuf"
        )

    async def fake_paths(live_urls, settings):
        return [], PluginDiagnostic(plugin="path_probe", status="ok", items_found=0)

    async def fake_openapi(live_urls, settings, extra_spec_urls=None, probe_well_known=True):
        return [], PluginDiagnostic(plugin="openapi", status="ok", items_found=0), []

    async def fake_katana(live_urls, settings):
        return [], PluginDiagnostic(
            plugin="katana",
            status="skipped",
            skipped_reason="binary_unavailable:katana",
        ), []

    async def fake_kite(live_urls, settings):
        return [], PluginDiagnostic(
            plugin="kiterunner",
            status="skipped",
            skipped_reason="binary_unavailable:kr",
        )

    with (
        patch(
            "app.application.services.orchestrator.probe_hosts_httpx_binary",
            side_effect=fake_httpx,
        ),
        patch(
            "app.application.services.orchestrator.discover_paths_ffuf",
            side_effect=fake_ffuf,
        ),
        patch(
            "app.application.services.orchestrator.discover_paths_python",
            side_effect=fake_paths,
        ),
        patch(
            "app.application.services.orchestrator.discover_openapi",
            side_effect=fake_openapi,
        ),
        patch(
            "app.application.services.orchestrator.discover_katana",
            side_effect=fake_katana,
        ),
        patch(
            "app.application.services.orchestrator.discover_kiterunner",
            side_effect=fake_kite,
        ),
    ):
        result = await WebEnumOrchestrator(_settings()).run(
            target="example.com", hosts=["example.com"]
        )

    assert result.api_endpoints == []
    assert "katana" in result.plugins_skipped
    assert "kiterunner" in result.plugins_skipped
    assert result.live_urls[0].host == "example.com"
