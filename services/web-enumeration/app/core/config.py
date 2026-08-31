"""Web Enumeration service settings."""

from functools import lru_cache

from pydantic import Field
from sentinel_common.config import Settings as BaseSettings


class Settings(BaseSettings):
    service_name: str = Field(default="web-enumeration", alias="SERVICE_NAME")
    service_port: int = Field(default=8010, alias="SERVICE_PORT")

    http_timeout_seconds: float = Field(
        default=10.0, validation_alias="WE_HTTP_TIMEOUT_SECONDS"
    )
    worker_concurrency: int = Field(default=2, validation_alias="WE_WORKER_CONCURRENCY")
    probe_concurrency: int = Field(default=20, validation_alias="WE_PROBE_CONCURRENCY")
    max_hosts_per_scan: int = Field(default=100, validation_alias="WE_MAX_HOSTS_PER_SCAN")
    max_paths_per_host: int = Field(default=200, validation_alias="WE_MAX_PATHS_PER_HOST")
    wordlist_path: str = Field(
        default="data/wordlists/web-paths-small.txt",
        validation_alias="WE_WORDLIST_PATH",
    )
    binary_plugins_enabled: bool = Field(
        default=True, validation_alias="WE_BINARY_PLUGINS_ENABLED"
    )
    ffuf_rate: int = Field(default=50, validation_alias="WE_FFUF_RATE")
    follow_redirects: bool = Field(default=True, validation_alias="WE_FOLLOW_REDIRECTS")
    # Optional: fetch resolved FQDNs from a discovery job (read-only)
    discovery_service_url: str = Field(
        default="http://asset-discovery:8007",
        validation_alias="DISCOVERY_SERVICE_URL",
    )

    openapi_enabled: bool = Field(default=True, validation_alias="WE_OPENAPI_ENABLED")
    openapi_paths: str = Field(
        default=(
            "/openapi.json,/swagger.json,/swagger/v1/swagger.json,"
            "/v2/api-docs,/v3/api-docs,/api-docs"
        ),
        validation_alias="WE_OPENAPI_PATHS",
    )

    katana_depth: int = Field(default=2, validation_alias="WE_KATANA_DEPTH")
    katana_concurrency: int = Field(default=5, validation_alias="WE_KATANA_CONCURRENCY")
    katana_timeout: float = Field(default=60.0, validation_alias="WE_KATANA_TIMEOUT")
    katana_max_endpoints: int = Field(
        default=100, validation_alias="WE_KATANA_MAX_ENDPOINTS"
    )

    kiterunner_wordlist_path: str = Field(
        default="data/wordlists/api-routes-small.txt",
        validation_alias="WE_KITERUNNER_WORDLIST_PATH",
    )
    kiterunner_conns: int = Field(default=3, validation_alias="WE_KITERUNNER_CONNS")
    kiterunner_timeout: float = Field(
        default=90.0, validation_alias="WE_KITERUNNER_TIMEOUT"
    )
    kiterunner_max_endpoints: int = Field(
        default=100, validation_alias="WE_KITERUNNER_MAX_ENDPOINTS"
    )

    @property
    def openapi_path_list(self) -> list[str]:
        return [p.strip() for p in self.openapi_paths.split(",") if p.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
