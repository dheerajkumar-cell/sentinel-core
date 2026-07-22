"""Target Intelligence Service settings."""

from functools import lru_cache

from pydantic import Field
from sentinel_common.config import Settings as BaseSettings


class Settings(BaseSettings):
    service_name: str = Field(default="target-intelligence", alias="SERVICE_NAME")
    service_port: int = Field(default=8006, alias="SERVICE_PORT")

    # Provider endpoints (never hardcode callers — configure via env)
    crt_sh_base_url: str = Field(
        default="https://crt.sh", validation_alias="CRT_SH_BASE_URL"
    )
    bgpview_base_url: str = Field(
        default="https://api.bgpview.io", validation_alias="BGPVIEW_BASE_URL"
    )
    rdap_base_url: str = Field(
        default="https://rdap.org", validation_alias="RDAP_BASE_URL"
    )
    shodan_base_url: str = Field(
        default="https://api.shodan.io", validation_alias="SHODAN_BASE_URL"
    )
    censys_base_url: str = Field(
        default="https://search.censys.io/api/v2",
        validation_alias="CENSYS_BASE_URL",
    )
    shodan_api_key: str = Field(default="", validation_alias="SHODAN_API_KEY")
    censys_api_id: str = Field(default="", validation_alias="CENSYS_API_ID")
    censys_api_secret: str = Field(default="", validation_alias="CENSYS_API_SECRET")

    http_timeout_seconds: float = Field(
        default=12.0, validation_alias="TI_HTTP_TIMEOUT_SECONDS"
    )
    http_max_retries: int = Field(default=2, validation_alias="TI_HTTP_MAX_RETRIES")
    cache_ttl_seconds: int = Field(default=3600, validation_alias="TI_CACHE_TTL_SECONDS")
    rate_limit_per_minute: int = Field(
        default=30, validation_alias="TI_RATE_LIMIT_PER_MINUTE"
    )
    gather_worker_concurrency: int = Field(
        default=4, validation_alias="TI_GATHER_CONCURRENCY"
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
