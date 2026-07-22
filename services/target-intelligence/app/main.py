"""Target Intelligence Service entrypoint."""

from __future__ import annotations

from fastapi import FastAPI

from app.core.config import get_settings
from app.infrastructure.http.client import HttpClient
from app.infrastructure.workers.gather_worker import GatherWorker
from app.presentation.api.v1.intelligence import router as intelligence_router
from sentinel_common.database import dispose_db, init_db
from sentinel_common.fastapi_app import create_app
from sentinel_common.logging import get_logger
from sentinel_common.redis_client import close_redis, init_redis

logger = get_logger(__name__)
settings = get_settings()


async def _on_startup(app: FastAPI) -> None:
    init_db(settings)
    init_redis(settings)
    http = HttpClient(settings)
    worker = GatherWorker(settings, http)
    worker.start()
    app.state.http_client = http
    app.state.gather_worker = worker
    logger.info("target_intelligence_started")


async def _on_shutdown(app: FastAPI) -> None:
    worker: GatherWorker | None = getattr(app.state, "gather_worker", None)
    if worker is not None:
        await worker.stop()
    http: HttpClient | None = getattr(app.state, "http_client", None)
    if http is not None:
        await http.aclose()
    await close_redis()
    await dispose_db()


app = create_app(
    service_name=settings.service_name,
    title="Sentinel Target Intelligence",
    settings=settings,
    on_startup=[_on_startup],
    on_shutdown=[_on_shutdown],
    check_postgres=True,
    check_redis=True,
)
app.include_router(intelligence_router, prefix="/api/v1")
