"""Application settings shared across Sentinel Core services."""

from functools import lru_cache
from typing import Annotated, List

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Central configuration loaded from environment / .env files."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        populate_by_name=True,
    )

    app_env: str = Field(
        default="development",
        validation_alias=AliasChoices("APP_ENV", "ENVIRONMENT"),
    )
    log_level: str = Field(default="INFO", validation_alias="LOG_LEVEL")
    secret_key: str = Field(
        default="change-me-to-a-long-random-secret-key-at-least-32-chars",
        validation_alias=AliasChoices("SECRET_KEY", "JWT_SECRET", "JWT_SECRET_KEY"),
    )
    jwt_algorithm: str = Field(default="HS256", validation_alias="JWT_ALGORITHM")
    jwt_access_token_expire_minutes: int = Field(
        default=30, validation_alias="JWT_ACCESS_TOKEN_EXPIRE_MINUTES"
    )
    jwt_refresh_token_expire_days: int = Field(
        default=7, validation_alias="JWT_REFRESH_TOKEN_EXPIRE_DAYS"
    )

    database_url: str = Field(
        default="postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel",
        validation_alias="DATABASE_URL",
    )
    redis_url: str = Field(
        default="redis://localhost:6379/0", validation_alias="REDIS_URL"
    )
    rabbitmq_url: str = Field(
        default="amqp://guest:guest@localhost:5672/",
        validation_alias="RABBITMQ_URL",
    )

    auth_service_url: str = Field(
        default="http://localhost:8001", validation_alias="AUTH_SERVICE_URL"
    )
    scan_service_url: str = Field(
        default="http://localhost:8002",
        validation_alias=AliasChoices("SCAN_SERVICE_URL", "SCAN_ORCHESTRATOR_URL"),
    )
    dashboard_service_url: str = Field(
        default="http://localhost:8003",
        validation_alias=AliasChoices(
            "DASHBOARD_SERVICE_URL", "DASHBOARD_BACKEND_URL"
        ),
    )
    schedule_service_url: str = Field(
        default="http://localhost:8004",
        validation_alias=AliasChoices("SCHEDULE_SERVICE_URL", "SCHEDULER_URL"),
    )
    notification_service_url: str = Field(
        default="http://localhost:8005",
        validation_alias="NOTIFICATION_SERVICE_URL",
    )
    intelligence_service_url: str = Field(
        default="http://localhost:8006",
        validation_alias=AliasChoices(
            "INTELLIGENCE_SERVICE_URL", "TARGET_INTELLIGENCE_URL"
        ),
    )
    discovery_service_url: str = Field(
        default="http://localhost:8007",
        validation_alias=AliasChoices(
            "DISCOVERY_SERVICE_URL", "ASSET_DISCOVERY_URL"
        ),
    )
    classification_service_url: str = Field(
        default="http://localhost:8008",
        validation_alias=AliasChoices(
            "CLASSIFICATION_SERVICE_URL", "ASSET_CLASSIFICATION_URL"
        ),
    )
    infrastructure_service_url: str = Field(
        default="http://localhost:8009",
        validation_alias=AliasChoices(
            "INFRASTRUCTURE_SERVICE_URL", "INFRASTRUCTURE_DISCOVERY_URL"
        ),
    )
    web_enum_service_url: str = Field(
        default="http://localhost:8010",
        validation_alias=AliasChoices(
            "WEB_ENUM_SERVICE_URL", "WEB_ENUMERATION_URL"
        ),
    )
    vulnerability_service_url: str = Field(
        default="http://localhost:8011",
        validation_alias=AliasChoices(
            "VULNERABILITY_SERVICE_URL", "VULNERABILITY_INTELLIGENCE_URL"
        ),
    )
    api_gateway_url: str = Field(
        default="http://localhost:8000", validation_alias="API_GATEWAY_URL"
    )

    # NoDecode: env values are comma-separated, not JSON arrays
    cors_origins: Annotated[List[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://localhost:8000"],
        validation_alias="CORS_ORIGINS",
    )
    service_name: str = Field(
        default="sentinel-service", validation_alias="SERVICE_NAME"
    )

    @field_validator("cors_origins", mode="before")
    @classmethod
    def split_cors_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @property
    def is_development(self) -> bool:
        return self.app_env.lower() in {"development", "dev", "local"}


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()


def clear_settings_cache() -> None:
    """Clear the settings LRU cache (useful in tests)."""
    get_settings.cache_clear()
