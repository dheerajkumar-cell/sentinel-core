"""Asset Classification Engine entrypoint."""

from __future__ import annotations

from fastapi import FastAPI

from app.core.config import get_settings
from app.infrastructure.workers.classification_worker import ClassificationWorker
from app.presentation.api.v1.classification import router as classification_router
from sentinel_common.database import dispose_db, init_db
from sentinel_common.fastapi_app import create_app
from sentinel_common.logging import get_logger
from sentinel_common.redis_client import close_redis, init_redis

logger = get_logger(__name__)
settings = get_settings()


async def _on_startup(app: FastAPI) -> None:
    init_db(settings)
    init_redis(settings)
    worker = ClassificationWorker(settings)
    worker.start()
    app.state.classification_worker = worker
    await worker.reclaim_orphans()
    logger.info("asset_classification_started")


async def _on_shutdown(app: FastAPI) -> None:
    worker: ClassificationWorker | None = getattr(
        app.state, "classification_worker", None
    )
    if worker is not None:
        await worker.stop()
    await close_redis()
    await dispose_db()


app = create_app(
    service_name=settings.service_name,
    title="Argus Asset Classification Engine",
    version="1.0.0",
    settings=settings,
    on_startup=[_on_startup],
    on_shutdown=[_on_shutdown],
    check_postgres=True,
    check_redis=True,
)
app.include_router(classification_router, prefix="/api/v1")
