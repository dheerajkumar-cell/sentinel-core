"""Pipeline worker — consumes scan.requested and drives stages end-to-end.

Lifecycle:
1. Consumes ``scan.requested`` from RabbitMQ
2. Updates scan status to ``running``
3. Runs stages: TI → AD → AC → ID → WE → VI
4. Publishes ``scan.completed`` (or marks failed)
5. Publishes ``finding.created`` for each finding from VI

Each stage is optional-resilient: if a non-critical stage fails the
pipeline continues with degraded data. Only VI failure marks the scan
as failed.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import UUID

from sqlalchemy import select

from app.application.services.pipeline_client import PipelineClient
from app.domain.entities.scan_job import ScanStage, ScanStatus
from app.infrastructure.persistence.models import ScanJobModel
from sentinel_common.database import get_session_factory
from sentinel_common.logging import get_logger
from sentinel_common.messaging import (
    MessageBus,
    RK_FINDING_CREATED,
    RK_NOTIFICATION_SEND,
    RK_SCAN_COMPLETED,
    RK_SCAN_REQUESTED,
)

logger = get_logger(__name__)

STALE_AFTER_SECONDS = 20 * 60
RECLAIM_INTERVAL_SECONDS = 60


def _detect_kind(target: str) -> str:
    """Best-effort target kind detection."""
    t = target.strip().lower()
    if "/" in t and any(c.isdigit() for c in t.split("/")[-1]):
        return "cidr"
    if t.startswith("as") and t[2:].isdigit():
        return "asn"
    parts = t.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return "ip"
    return "domain"


class PipelineWorker:
    """Background worker that drives the scan pipeline."""

    def __init__(
        self,
        settings: Any,
        message_bus: Optional[MessageBus] = None,
    ) -> None:
        self._settings = settings
        self._bus = message_bus
        self._client = PipelineClient(settings)
        self._task: Optional[asyncio.Task] = None
        self._reclaim_task: Optional[asyncio.Task] = None
        self._in_flight: set[str] = set()

    def start(self) -> None:
        """Start consuming scan.requested messages."""
        if self._reclaim_task is None or self._reclaim_task.done():
            self._reclaim_task = asyncio.create_task(
                self._reclaim_loop(), name="pipeline-reclaim"
            )
        if self._bus is None or not self._bus.connected:
            logger.warning("pipeline_worker_skipped_no_broker")
            return
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._consume(), name="pipeline-worker")
            logger.info("pipeline_worker_started")

    async def stop(self) -> None:
        if self._reclaim_task is not None:
            self._reclaim_task.cancel()
            try:
                await self._reclaim_task
            except asyncio.CancelledError:
                pass
            self._reclaim_task = None
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        logger.info("pipeline_worker_stopped")

    async def _reclaim_loop(self) -> None:
        while True:
            try:
                await self._reclaim_stale_scans()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("pipeline_reclaim_failed", error=str(exc))
            await asyncio.sleep(RECLAIM_INTERVAL_SECONDS)

    async def _reclaim_stale_scans(self) -> None:
        """Fail queued/running scans that have not been heartbeated."""
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=STALE_AFTER_SECONDS)
        reclaimed: list[ScanJobModel] = []
        factory = get_session_factory()
        async with factory() as session:
            stmt = select(ScanJobModel).where(
                ScanJobModel.status.in_(["running", "queued"]),
                ScanJobModel.updated_at < cutoff,
            )
            rows = list((await session.execute(stmt)).scalars().all())
            now = datetime.now(timezone.utc)
            for row in rows:
                if str(row.id) in self._in_flight:
                    continue
                row.status = ScanStatus.FAILED.value
                row.error_message = "stale_or_interrupted"
                row.completed_at = now
                row.updated_at = now
                reclaimed.append(row)
            if reclaimed:
                await session.commit()
        for row in reclaimed:
            logger.warning(
                "pipeline_stale_scan_reclaimed",
                scan_id=str(row.id),
                target=row.target,
            )
            await self._publish_event(
                RK_SCAN_COMPLETED,
                {
                    "scan_id": str(row.id),
                    "target": row.target,
                    "status": "failed",
                    "error_message": "stale_or_interrupted",
                },
            )

    async def _consume(self) -> None:
        """Subscribe to scan.requested and dispatch."""
        assert self._bus is not None
        try:
            await self._bus.subscribe(
                queue_name="orchestrator.pipeline",
                routing_keys=[RK_SCAN_REQUESTED],
                handler=self._handle_message,
                prefetch=2,
            )
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            logger.error("pipeline_worker_consume_error", error=str(exc))

    async def _handle_message(self, body: bytes, headers: dict[str, Any]) -> None:
        """Handle a single scan.requested message."""
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            logger.warning("pipeline_worker_bad_message", body=body[:200])
            return

        scan_id = payload.get("scan_id")
        if not scan_id:
            logger.warning("pipeline_worker_missing_scan_id")
            return

        logger.info("pipeline_run_start", scan_id=scan_id, target=payload.get("target"))
        self._in_flight.add(scan_id)
        try:
            await self._run_pipeline(scan_id, payload)
        except Exception as exc:
            logger.error("pipeline_run_crashed", scan_id=scan_id, error=str(exc))
            await self._update_scan(
                scan_id,
                status=ScanStatus.FAILED,
                error_message=str(exc)[:800],
                completed_at=datetime.now(timezone.utc),
            )
            await self._publish_event(
                RK_SCAN_COMPLETED,
                {
                    "scan_id": scan_id,
                    "target": payload.get("target", ""),
                    "status": "failed",
                    "error_message": str(exc)[:800],
                },
            )
        finally:
            self._in_flight.discard(scan_id)

    async def _update_scan(
        self,
        scan_id: str,
        *,
        status: Optional[ScanStatus] = None,
        stage: Optional[ScanStage] = None,
        error_message: Optional[str] = None,
        metadata_update: Optional[dict[str, Any]] = None,
        started_at: Optional[datetime] = None,
        completed_at: Optional[datetime] = None,
    ) -> None:
        """Update scan job in the database."""
        factory = get_session_factory()
        async with factory() as session:
            row = await session.get(ScanJobModel, UUID(scan_id))
            if row is None:
                logger.warning("pipeline_scan_not_found", scan_id=scan_id)
                return
            if status is not None:
                row.status = status.value
            if stage is not None:
                row.current_stage = stage.value
            if error_message is not None:
                row.error_message = error_message
            if started_at is not None:
                row.started_at = started_at
            if completed_at is not None:
                row.completed_at = completed_at
            if metadata_update:
                existing = dict(row.meta or {})
                existing.update(metadata_update)
                row.meta = existing
            row.updated_at = datetime.now(timezone.utc)
            await session.commit()

    async def _heartbeat(self, scan_id: str) -> None:
        """Touch updated_at so long-running stages are not treated as stale."""
        await self._update_scan(scan_id)

    async def _publish_event(self, routing_key: str, payload: dict[str, Any]) -> None:
        """Publish an event to RabbitMQ."""
        if self._bus is None or not self._bus.connected:
            return
        try:
            await self._bus.publish(
                routing_key,
                json.dumps(payload, default=str).encode("utf-8"),
            )
        except Exception as exc:
            logger.warning("pipeline_publish_failed", routing_key=routing_key, error=str(exc))

    async def _run_pipeline(self, scan_id: str, payload: dict[str, Any]) -> None:
        """Execute the full pipeline for a scan."""
        target = payload.get("target", "")
        kind = _detect_kind(target)
        org_name = (payload.get("metadata") or {}).get("organization_name")
        now = datetime.now(timezone.utc)

        # Mark running
        await self._update_scan(
            scan_id,
            status=ScanStatus.RUNNING,
            stage=ScanStage.DISCOVERY,
            started_at=now,
        )

        stage_results: dict[str, Any] = {}
        failed = False
        heartbeat = lambda: self._heartbeat(scan_id)

        # ── Stage 1: Target Intelligence ──────────────────────────────
        try:
            await self._update_scan(scan_id, stage=ScanStage.DISCOVERY)
            profile = await self._client.run_target_intelligence(
                scan_id=scan_id,
                target=target,
                kind=kind,
                organization_name=org_name,
                on_progress=heartbeat,
            )
            stage_results["intelligence_profile"] = profile
            logger.info("pipeline_ti_done", scan_id=scan_id)
        except Exception as exc:
            logger.warning("pipeline_ti_failed", scan_id=scan_id, error=str(exc))
            stage_results["intelligence_profile"] = None

        # ── Stage 2: Asset Discovery ──────────────────────────────────
        try:
            discovery_result = await self._client.run_asset_discovery(
                scan_id=scan_id,
                target=target,
                kind=kind,
                organization_name=org_name,
                on_progress=heartbeat,
            )
            stage_results["discovery_result"] = discovery_result
            logger.info("pipeline_ad_done", scan_id=scan_id)
        except Exception as exc:
            logger.warning("pipeline_ad_failed", scan_id=scan_id, error=str(exc))
            stage_results["discovery_result"] = None

        # ── Stage 3: Asset Classification ─────────────────────────────
        if stage_results.get("discovery_result"):
            try:
                await self._update_scan(scan_id, stage=ScanStage.VALIDATION)
                classification_result = await self._client.run_asset_classification(
                    scan_id=scan_id,
                    target=target,
                    kind=kind,
                    organization_name=org_name,
                    discovery_result=stage_results["discovery_result"],
                    intelligence_profile=stage_results.get("intelligence_profile"),
                    on_progress=heartbeat,
                )
                stage_results["classification_result"] = classification_result
                logger.info("pipeline_ac_done", scan_id=scan_id)
            except Exception as exc:
                logger.warning("pipeline_ac_failed", scan_id=scan_id, error=str(exc))
                stage_results["classification_result"] = None
        else:
            logger.info("pipeline_ac_skipped_no_discovery", scan_id=scan_id)
            stage_results["classification_result"] = None

        # ── Stage 4: Infrastructure Discovery ─────────────────────────
        if stage_results.get("classification_result"):
            try:
                await self._update_scan(scan_id, stage=ScanStage.ENUMERATION)
                infra_result = await self._client.run_infrastructure_discovery(
                    scan_id=scan_id,
                    target=target,
                    kind=kind,
                    organization_name=org_name,
                    classification_result=stage_results["classification_result"],
                    discovery_result=stage_results.get("discovery_result"),
                    intelligence_profile=stage_results.get("intelligence_profile"),
                    on_progress=heartbeat,
                )
                stage_results["infrastructure_result"] = infra_result
                logger.info("pipeline_id_done", scan_id=scan_id)
            except Exception as exc:
                logger.warning("pipeline_id_failed", scan_id=scan_id, error=str(exc))
                stage_results["infrastructure_result"] = None
        else:
            logger.info("pipeline_id_skipped_no_classification", scan_id=scan_id)
            stage_results["infrastructure_result"] = None

        # ── Stage 5: Web Enumeration ──────────────────────────────────
        hosts_for_we = _extract_hosts(stage_results)
        if hosts_for_we:
            try:
                we_result = await self._client.run_web_enumeration(
                    scan_id=scan_id,
                    target=target,
                    hosts=hosts_for_we,
                    on_progress=heartbeat,
                )
                stage_results["web_enum_result"] = we_result
                logger.info("pipeline_we_done", scan_id=scan_id)
            except Exception as exc:
                logger.warning("pipeline_we_failed", scan_id=scan_id, error=str(exc))
                stage_results["web_enum_result"] = None
        else:
            logger.info("pipeline_we_skipped_no_hosts", scan_id=scan_id)
            stage_results["web_enum_result"] = None

        # ── Stage 6: Vulnerability Intelligence ───────────────────────
        if stage_results.get("infrastructure_result"):
            try:
                await self._update_scan(scan_id, stage=ScanStage.VULNERABILITY)
                vi_result = await self._client.run_vulnerability_intelligence(
                    scan_id=scan_id,
                    infrastructure_result=stage_results["infrastructure_result"],
                    on_progress=heartbeat,
                )
                stage_results["vulnerability_result"] = vi_result
                logger.info("pipeline_vi_done", scan_id=scan_id)
            except Exception as exc:
                logger.error(
                    "pipeline_vi_failed",
                    scan_id=scan_id,
                    error=str(exc) or type(exc).__name__,
                )
                stage_results["vulnerability_result"] = None
                failed = True
        else:
            logger.warning("pipeline_vi_skipped_no_infra", scan_id=scan_id)
            stage_results["vulnerability_result"] = None
            failed = True

        # ── Finalize ──────────────────────────────────────────────────
        end_time = datetime.now(timezone.utc)
        stages_completed = [
            k for k, v in stage_results.items() if v is not None
        ]

        if failed:
            await self._update_scan(
                scan_id,
                status=ScanStatus.FAILED,
                completed_at=end_time,
                error_message="Pipeline failed: no vulnerability results produced",
                metadata_update={"stages_completed": stages_completed},
            )
        else:
            await self._update_scan(
                scan_id,
                status=ScanStatus.COMPLETED,
                stage=ScanStage.INTELLIGENCE,
                completed_at=end_time,
                metadata_update={"stages_completed": stages_completed},
            )

        # Publish scan.completed
        await self._publish_event(RK_SCAN_COMPLETED, {
            "scan_id": scan_id,
            "target": target,
            "status": "completed" if not failed else "failed",
            "stages_completed": stages_completed,
            "completed_at": end_time.isoformat(),
        })

        # Publish finding.created for each finding from VI
        vi_result = stage_results.get("vulnerability_result") or {}
        findings = vi_result.get("findings") or []
        for finding in findings:
            await self._publish_event(RK_FINDING_CREATED, {
                "scan_id": scan_id,
                "target": target,
                "finding_id": finding.get("finding_id"),
                "title": finding.get("title"),
                "severity": finding.get("severity"),
                "scanner": finding.get("scanner"),
                "asset": finding.get("asset"),
                "category": finding.get("category"),
                "cve": finding.get("cve"),
            })

        # Publish notification for scan completion
        finding_count = len(findings)
        severity_counts = {}
        for f in findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        await self._publish_event(RK_NOTIFICATION_SEND, {
            "type": "scan_completed",
            "scan_id": scan_id,
            "target": target,
            "status": "completed" if not failed else "failed",
            "findings_count": finding_count,
            "severity_counts": severity_counts,
            "completed_at": end_time.isoformat(),
        })

        logger.info(
            "pipeline_run_done",
            scan_id=scan_id,
            status="completed" if not failed else "failed",
            findings=finding_count,
            duration_s=(end_time - now).total_seconds(),
        )


def _extract_hosts(stage_results: dict[str, Any]) -> list[str]:
    """Extract scannable hostnames from classification or discovery results."""
    hosts: list[str] = []

    # From classification
    classification = stage_results.get("classification_result") or {}
    for asset in classification.get("assets") or []:
        hostname = asset.get("hostname") or asset.get("fqdn")
        if hostname and asset.get("asset_state") in ("live", "unknown", None):
            hosts.append(hostname)

    # Fallback to discovery
    if not hosts:
        discovery = stage_results.get("discovery_result") or {}
        for subdomain in discovery.get("subdomains") or []:
            if isinstance(subdomain, str):
                hosts.append(subdomain)
            elif isinstance(subdomain, dict):
                h = subdomain.get("hostname") or subdomain.get("fqdn")
                if h:
                    hosts.append(h)

    # Deduplicate
    return list(dict.fromkeys(hosts))[:100]  # Cap at 100
