"""Infrastructure Discovery Engine entrypoint."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI

from app.core.config import get_settings
from app.infrastructure.workers.infrastructure_worker import InfrastructureWorker
from app.presentation.api.v1.infrastructure import router as infrastructure_router
from sentinel_common.database import dispose_db, init_db
from sentinel_common.fastapi_app import create_app
from sentinel_common.logging import get_logger
from sentinel_common.redis_client import close_redis, init_redis

logger = get_logger(__name__)
settings = get_settings()


async def _on_startup(app: FastAPI) -> None:
    init_db(settings)
    init_redis(settings)
    Path(settings.screenshot_dir).mkdir(parents=True, exist_ok=True)
    worker = InfrastructureWorker(settings)
    worker.start()
    app.state.infrastructure_worker = worker
    await worker.reclaim_orphans()
    logger.info("infrastructure_discovery_started")


async def _on_shutdown(app: FastAPI) -> None:
    worker: InfrastructureWorker | None = getattr(
        app.state, "infrastructure_worker", None
    )
    if worker is not None:
        await worker.stop()
    await close_redis()
    await dispose_db()


app = create_app(
    service_name=settings.service_name,
    title="Argus Infrastructure Discovery Engine",
    version="1.0.0",
    settings=settings,
    on_startup=[_on_startup],
    on_shutdown=[_on_shutdown],
    check_postgres=True,
    check_redis=True,
)
app.include_router(infrastructure_router, prefix="/api/v1")
