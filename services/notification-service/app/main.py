"""Notification service FastAPI entrypoint."""

from __future__ import annotations

from fastapi import FastAPI

from app.core.config import get_settings
from app.presentation.api.v1.notifications import router as notifications_router
from sentinel_common.database import dispose_db, init_db
from sentinel_common.fastapi_app import create_app
from sentinel_common.logging import get_logger
from sentinel_common.redis_client import close_redis, init_redis

logger = get_logger(__name__)
settings = get_settings()


async def _on_startup(app: FastAPI) -> None:
    init_db(settings)
    init_redis(settings)
    logger.info("notification_service_started")


async def _on_shutdown(app: FastAPI) -> None:
    await close_redis()
    await dispose_db()


app = create_app(
    service_name=settings.service_name,
    title="Sentinel Notification Service",
    settings=settings,
    on_startup=[_on_startup],
    on_shutdown=[_on_shutdown],
    check_postgres=True,
    check_redis=True,
)
app.include_router(notifications_router, prefix="/api/v1")
