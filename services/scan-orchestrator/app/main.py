"""Scan orchestrator FastAPI entrypoint."""

from __future__ import annotations

from fastapi import FastAPI

from app.core.config import get_settings
from app.infrastructure.worker.pipeline_worker import PipelineWorker
from app.presentation.api.v1.scans import router as scans_router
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
    bus = MessageBus(settings.rabbitmq_url)
    try:
        await bus.connect()
    except Exception as exc:  # pragma: no cover - broker optional at boot
        logger.warning("rabbitmq_connect_failed", error=str(exc))
    app.state.message_bus = bus

    # Start pipeline worker — consumes scan.requested and drives stages
    worker = PipelineWorker(settings, message_bus=bus)
    worker.start()
    app.state.pipeline_worker = worker

    logger.info("scan_orchestrator_started")


async def _on_shutdown(app: FastAPI) -> None:
    worker = getattr(app.state, "pipeline_worker", None)
    if worker is not None:
        await worker.stop()
    bus = getattr(app.state, "message_bus", None)
    if bus is not None:
        await bus.disconnect()
    await close_redis()
    await dispose_db()


app = create_app(
    service_name=settings.service_name,
    title="Sentinel Scan Orchestrator",
    settings=settings,
    on_startup=[_on_startup],
    on_shutdown=[_on_shutdown],
    check_postgres=True,
    check_redis=True,
    extra_health_checks={"rabbitmq": check_rabbitmq},
)
app.include_router(scans_router, prefix="/api/v1")
