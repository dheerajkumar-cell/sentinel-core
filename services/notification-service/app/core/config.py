"""Notification service settings."""

from functools import lru_cache

from pydantic import Field
from sentinel_common.config import Settings as BaseSettings


class Settings(BaseSettings):
    service_name: str = Field(default="notification-service", alias="SERVICE_NAME")
    service_port: int = Field(default=8005, alias="SERVICE_PORT")


@lru_cache
def get_settings() -> Settings:
    return Settings()
