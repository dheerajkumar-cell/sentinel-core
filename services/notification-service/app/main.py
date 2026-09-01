"""Notification service FastAPI entrypoint."""

from __future__ import annotations

from fastapi import FastAPI

from app.core.config import get_settings
from app.infrastructure.consumers.event_consumer import NotificationEventConsumer
from app.infrastructure.consumers.sync_monitor import SyncMonitor
from app.presentation.api.v1.notifications import router as notifications_router
from sentinel_common.database import dispose_db, init_db
from sentinel_common.fastapi_app import create_app
from sentinel_common.logging import get_logger
from sentinel_common.messaging import MessageBus, check_rabbitmq
from sentinel_common.redis_client import close_redis, init_redis

logger = get_logger(__name__)
settings = get_settings()


async def _on_startup(app: FastAPI) -> None:
    init_db(settings)
    init_redis(settings)

    # Connect to RabbitMQ for event consumption
    bus = MessageBus(settings.rabbitmq_url)
    try:
        await bus.connect()
    except Exception as exc:
        logger.warning("rabbitmq_connect_failed", error=str(exc))
    app.state.message_bus = bus

    # Start event consumer — auto-creates in-app notifications from events
    consumer = NotificationEventConsumer(message_bus=bus)
    consumer.start()
    app.state.event_consumer = consumer

    # Start sync monitor — periodic pipeline health checks
    monitor = SyncMonitor(settings, message_bus=bus)
    monitor.start()
    app.state.sync_monitor = monitor

    logger.info("notification_service_started")


async def _on_shutdown(app: FastAPI) -> None:
    monitor = getattr(app.state, "sync_monitor", None)
    if monitor is not None:
        await monitor.stop()
    consumer = getattr(app.state, "event_consumer", None)
    if consumer is not None:
        await consumer.stop()
    bus = getattr(app.state, "message_bus", None)
    if bus is not None:
        await bus.disconnect()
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
    extra_health_checks={"rabbitmq": check_rabbitmq},
)
app.include_router(notifications_router, prefix="/api/v1")
