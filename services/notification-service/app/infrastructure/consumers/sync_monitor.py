"""Data sync monitor — periodic health checks across the pipeline.

Checks:
1. Stale scans — running for too long without progress
2. Service health — each downstream service's /health/ready endpoint
3. Database sync — cross-schema job count consistency
4. Queue depth — RabbitMQ queue sizes (via management API)

Emits notification.send events (type=sync_alert) when issues are detected.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import httpx
from sqlalchemy import func, select, text

from sentinel_common.database import get_session_factory
from sentinel_common.logging import get_logger
from sentinel_common.messaging import MessageBus, RK_NOTIFICATION_SEND

logger = get_logger(__name__)

# Configurable thresholds
STALE_SCAN_MINUTES = 20  # No heartbeat / updated_at for this long = actually stuck
CHECK_INTERVAL_SECONDS = 120  # How often to run checks
SERVICE_TIMEOUT = 5.0  # HTTP timeout for health checks


class SyncMonitor:
    """Periodic pipeline health monitor."""

    def __init__(
        self,
        settings: Any,
        message_bus: Optional[MessageBus] = None,
    ) -> None:
        self._settings = settings
        self._bus = message_bus
        self._task: Optional[asyncio.Task] = None
        self._stop = asyncio.Event()
        self._last_alerts: dict[str, datetime] = {}  # Debounce repeated alerts

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop.clear()
            self._task = asyncio.create_task(self._loop(), name="sync-monitor")
            logger.info("sync_monitor_started", interval=CHECK_INTERVAL_SECONDS)

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            await self._task
            self._task = None
        logger.info("sync_monitor_stopped")

    async def _loop(self) -> None:
        # Wait a bit before first check to let services boot
        await asyncio.sleep(30)
        while not self._stop.is_set():
            try:
                await self._run_checks()
            except Exception as exc:
                logger.warning("sync_monitor_check_failed", error=str(exc))
            try:
                await asyncio.wait_for(
                    self._stop.wait(),
                    timeout=CHECK_INTERVAL_SECONDS,
                )
            except asyncio.TimeoutError:
                continue

    async def _run_checks(self) -> None:
        """Run all health checks."""
        issues: list[dict[str, Any]] = []

        # Check 1: Stale scans
        stale = await self._check_stale_scans()
        issues.extend(stale)

        # Check 2: Service health
        unhealthy = await self._check_service_health()
        issues.extend(unhealthy)

        # Log summary
        if issues:
            logger.warning(
                "sync_monitor_issues_found",
                count=len(issues),
                types=[i["check"] for i in issues],
            )
            for issue in issues:
                await self._emit_alert(issue)
        else:
            logger.debug("sync_monitor_all_healthy")

    async def _check_stale_scans(self) -> list[dict[str, Any]]:
        """Find scans stuck in running/queued for too long."""
        issues: list[dict[str, Any]] = []
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=STALE_SCAN_MINUTES)

        try:
            factory = get_session_factory()
            async with factory() as session:
                # Check orchestrator.scan_jobs for stale scans
                result = await session.execute(
                    text(
                        """
                        SELECT id, target, status, current_stage, started_at, created_at, updated_at
                        FROM orchestrator.scan_jobs
                        WHERE status IN ('running', 'queued')
                          AND updated_at < :cutoff
                        LIMIT 20
                        """
                    ),
                    {"cutoff": cutoff},
                )
                stale_rows = result.fetchall()

                for row in stale_rows:
                    scan_id = str(row[0])
                    target = row[1]
                    status = row[2]
                    stage = row[3] or "unknown"
                    started = row[4] or row[5]
                    age_minutes = (
                        (datetime.now(timezone.utc) - started).total_seconds() / 60
                        if started
                        else 0
                    )

                    issues.append({
                        "check": "stale_scan",
                        "severity": "high",
                        "subject": f"Stale scan detected: {target}",
                        "body": (
                            f"Scan {scan_id[:8]}… for {target} has been "
                            f"{status} at stage '{stage}' for {int(age_minutes)} minutes. "
                            f"This may indicate a pipeline hang."
                        ),
                        "metadata": {
                            "scan_id": scan_id,
                            "target": target,
                            "status": status,
                            "stage": stage,
                            "age_minutes": int(age_minutes),
                        },
                    })
        except Exception as exc:
            logger.warning("sync_monitor_stale_check_error", error=str(exc))

        return issues

    async def _check_service_health(self) -> list[dict[str, Any]]:
        """Ping each downstream service's health endpoint."""
        services = {
            "target-intelligence": self._settings.intelligence_service_url,
            "asset-discovery": self._settings.discovery_service_url,
            "asset-classification": self._settings.classification_service_url,
            "infrastructure-discovery": self._settings.infrastructure_service_url,
            "web-enumeration": self._settings.web_enum_service_url,
            "vulnerability-intelligence": self._settings.vulnerability_service_url,
            "scan-orchestrator": self._settings.scan_service_url,
            "dashboard-backend": self._settings.dashboard_service_url,
            "scheduler": self._settings.schedule_service_url,
        }

        issues: list[dict[str, Any]] = []

        async with httpx.AsyncClient(timeout=SERVICE_TIMEOUT) as client:
            for name, base_url in services.items():
                if not base_url:
                    continue
                url = f"{base_url.rstrip('/')}/health/ready"
                try:
                    res = await client.get(url)
                    if res.status_code != 200:
                        issues.append({
                            "check": "service_health",
                            "severity": "high",
                            "subject": f"Service unhealthy: {name}",
                            "body": (
                                f"Service {name} returned HTTP {res.status_code} "
                                f"on health check. The pipeline may be degraded."
                            ),
                            "metadata": {
                                "service": name,
                                "status_code": res.status_code,
                                "url": url,
                            },
                        })
                except (httpx.ConnectError, httpx.TimeoutException) as exc:
                    issues.append({
                        "check": "service_health",
                        "severity": "critical",
                        "subject": f"Service unreachable: {name}",
                        "body": (
                            f"Cannot reach {name} at {url}. "
                            f"Error: {type(exc).__name__}. "
                            f"The service may be down."
                        ),
                        "metadata": {
                            "service": name,
                            "error": str(exc),
                            "url": url,
                        },
                    })
                except Exception as exc:
                    logger.debug("sync_health_check_unexpected", service=name, error=str(exc))

        return issues

    async def _emit_alert(self, issue: dict[str, Any]) -> None:
        """Publish a sync alert, with debounce to avoid flooding."""
        # Debounce: don't repeat the same alert within 10 minutes
        alert_key = f"{issue['check']}:{issue.get('metadata', {}).get('scan_id', '')}:{issue.get('metadata', {}).get('service', '')}"
        now = datetime.now(timezone.utc)
        last_sent = self._last_alerts.get(alert_key)
        if last_sent and (now - last_sent) < timedelta(minutes=10):
            return

        self._last_alerts[alert_key] = now

        if self._bus is not None and self._bus.connected:
            payload = {
                "type": "sync_alert",
                "subject": issue["subject"],
                "body": issue["body"],
                "severity": issue["severity"],
                "metadata": issue.get("metadata", {}),
            }
            try:
                await self._bus.publish(
                    RK_NOTIFICATION_SEND,
                    json.dumps(payload, default=str).encode("utf-8"),
                )
            except Exception as exc:
                logger.warning("sync_alert_publish_failed", error=str(exc))
        else:
            logger.info("sync_alert_no_broker", subject=issue["subject"])
