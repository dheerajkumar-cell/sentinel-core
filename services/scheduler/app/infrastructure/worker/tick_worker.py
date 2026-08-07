"""Background tick worker — publishes schedule.trigger and creates scan jobs."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Optional

import httpx
from sqlalchemy import select

from app.application.schedule_timing import advance_after_run
from app.core.config import Settings
from app.infrastructure.persistence.models import ScheduleModel
from sentinel_common.auth.jwt import create_access_token
from sentinel_common.database import get_session_factory
from sentinel_common.logging import get_logger
from sentinel_common.messaging import RK_SCHEDULE_TRIGGER, MessageBus

logger = get_logger(__name__)


class ScheduleTickWorker:
    def __init__(self, settings: Settings, message_bus: Optional[MessageBus] = None) -> None:
        self._settings = settings
        self._bus = message_bus
        self._task: Optional[asyncio.Task] = None
        self._stop = asyncio.Event()

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop.clear()
            self._task = asyncio.create_task(self._loop(), name="schedule-tick-worker")
            logger.info("schedule_tick_worker_started", interval=self._settings.schedule_tick_seconds)

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            await self._task
            self._task = None
        logger.info("schedule_tick_worker_stopped")

    async def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                await self._tick()
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning("schedule_tick_failed", error=str(exc))
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self._settings.schedule_tick_seconds)
            except asyncio.TimeoutError:
                continue

    def _pipeline(self, meta: dict[str, Any] | None) -> str:
        raw = str((meta or {}).get("pipeline") or (meta or {}).get("scan_type") or "scan")
        return raw.strip().lower()

    async def _create_orchestrator_scan(self, *, name: str, target: str, schedule_id: str) -> None:
        base = (self._settings.scan_service_url or "").rstrip("/")
        if not base:
            logger.info("schedule_scan_skipped_no_orchestrator_url", schedule_id=schedule_id)
            return
        token = create_access_token(
            subject=f"scheduler:{schedule_id}",
            email="scheduler@sentinel.local",
            roles=["scheduler"],
            permissions=["scans:write", "scans:read"],
            expires_minutes=5,
        )
        payload = {
            "name": name,
            "target": target,
            "metadata": {
                "source": "scheduler",
                "schedule_id": schedule_id,
            },
        }
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                res = await client.post(
                    f"{base}/api/v1/scans",
                    json=payload,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                    },
                )
            if res.is_success:
                logger.info("schedule_scan_created", schedule_id=schedule_id, status=res.status_code)
            else:
                logger.warning(
                    "schedule_scan_create_failed",
                    schedule_id=schedule_id,
                    status=res.status_code,
                    body=res.text[:300],
                )
        except Exception as exc:
            logger.warning("schedule_scan_create_error", schedule_id=schedule_id, error=str(exc))

    async def _create_vulnerability_scan(
        self, *, target: str, schedule_id: str
    ) -> None:
        """Automate Vulnerability Intelligence (includes Nmap NSE) on a schedule."""
        base = (self._settings.vulnerability_service_url or "").rstrip("/")
        if not base:
            logger.info(
                "schedule_vuln_scan_skipped_no_url",
                schedule_id=schedule_id,
            )
            return
        token = create_access_token(
            subject=f"scheduler:{schedule_id}",
            email="scheduler@sentinel.local",
            roles=["scheduler"],
            permissions=["vulnerability:write", "vulnerability:read"],
            expires_minutes=5,
        )
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                res = await client.post(
                    f"{base}/api/v1/vulnerability/scan",
                    json={"target": target, "sync": False},
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                    },
                )
            if res.is_success:
                body = res.json() if res.content else {}
                logger.info(
                    "schedule_vuln_scan_created",
                    schedule_id=schedule_id,
                    scan_id=body.get("scan_id"),
                    status=res.status_code,
                )
            else:
                logger.warning(
                    "schedule_vuln_scan_create_failed",
                    schedule_id=schedule_id,
                    status=res.status_code,
                    body=res.text[:300],
                )
        except Exception as exc:
            logger.warning(
                "schedule_vuln_scan_create_error",
                schedule_id=schedule_id,
                error=str(exc),
            )

    async def _tick(self) -> None:
        factory = get_session_factory()
        now = datetime.now(timezone.utc)
        async with factory() as session:
            stmt = select(ScheduleModel).where(
                ScheduleModel.enabled.is_(True),
                ScheduleModel.next_run_at.is_not(None),
                ScheduleModel.next_run_at <= now,
            )
            result = await session.execute(stmt)
            due = list(result.scalars().all())
            for row in due:
                meta = dict(row.meta or {})
                payload = {
                    "schedule_id": str(row.id),
                    "name": row.name,
                    "target": row.target,
                    "cron_expression": row.cron_expression,
                    "triggered_at": now.isoformat(),
                    "pipeline": self._pipeline(meta),
                }
                if self._bus is not None and self._bus.connected:
                    try:
                        await self._bus.publish(
                            RK_SCHEDULE_TRIGGER,
                            json.dumps(payload).encode("utf-8"),
                        )
                        logger.info("schedule_trigger_published", schedule_id=str(row.id))
                    except Exception as exc:
                        logger.warning(
                            "schedule_trigger_publish_failed",
                            schedule_id=str(row.id),
                            error=str(exc),
                        )
                else:
                    logger.info("schedule_trigger_skipped_no_broker", schedule_id=str(row.id))

                pipeline = self._pipeline(meta)
                if pipeline in {"vulnerability", "vuln", "vi", "nmap"}:
                    await self._create_vulnerability_scan(
                        target=row.target,
                        schedule_id=str(row.id),
                    )
                else:
                    await self._create_orchestrator_scan(
                        name=f"[scheduled] {row.name}",
                        target=row.target,
                        schedule_id=str(row.id),
                    )

                next_run, still_enabled = advance_after_run(
                    row.cron_expression, meta, now
                )
                row.last_run_at = now
                row.next_run_at = next_run
                row.enabled = still_enabled
            await session.commit()
