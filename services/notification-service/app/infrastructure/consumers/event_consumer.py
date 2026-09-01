"""Event consumer — listens to RabbitMQ and creates in-app notifications.

Consumes:
- notification.send — explicit notification requests from any service
- scan.completed — auto-generate scan completion notifications
- finding.created — auto-generate critical/high finding alerts
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import uuid4

from app.domain.entities.notification import (
    NotificationChannel,
    NotificationSeverity,
    NotificationStatus,
)
from app.infrastructure.persistence.models import NotificationModel
from sentinel_common.database import get_session_factory
from sentinel_common.logging import get_logger
from sentinel_common.messaging import (
    MessageBus,
    RK_FINDING_CREATED,
    RK_NOTIFICATION_SEND,
    RK_SCAN_COMPLETED,
)

logger = get_logger(__name__)


def _severity_from_finding(sev: str) -> NotificationSeverity:
    mapping = {
        "critical": NotificationSeverity.CRITICAL,
        "high": NotificationSeverity.HIGH,
        "medium": NotificationSeverity.MEDIUM,
        "low": NotificationSeverity.LOW,
    }
    return mapping.get(sev, NotificationSeverity.INFO)


class NotificationEventConsumer:
    """Consumes events from RabbitMQ and writes in-app notifications."""

    def __init__(self, message_bus: Optional[MessageBus] = None) -> None:
        self._bus = message_bus
        self._task: Optional[asyncio.Task] = None

    def start(self) -> None:
        if self._bus is None or not self._bus.connected:
            logger.warning("notification_consumer_skipped_no_broker")
            return
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._consume(), name="notification-consumer")
            logger.info("notification_consumer_started")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        logger.info("notification_consumer_stopped")

    async def _consume(self) -> None:
        assert self._bus is not None
        try:
            await self._bus.subscribe(
                queue_name="notifications.events",
                routing_keys=[
                    RK_NOTIFICATION_SEND,
                    RK_SCAN_COMPLETED,
                    RK_FINDING_CREATED,
                ],
                handler=self._handle_message,
                prefetch=20,
            )
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            logger.error("notification_consumer_error", error=str(exc))

    async def _handle_message(self, body: bytes, headers: dict[str, Any]) -> None:
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            logger.warning("notification_consumer_bad_message")
            return

        # Route based on message type
        msg_type = payload.get("type", "")
        routing_key = headers.get("x-routing-key", "")

        try:
            if msg_type == "scan_completed" or "scan_id" in payload and "findings_count" in payload:
                await self._handle_scan_completed(payload)
            elif "finding_id" in payload and "severity" in payload:
                await self._handle_finding_created(payload)
            elif msg_type == "sync_alert":
                await self._handle_sync_alert(payload)
            else:
                await self._handle_generic(payload)
        except Exception as exc:
            logger.error("notification_consumer_handler_error", error=str(exc), type=msg_type)

    async def _create_notification(
        self,
        *,
        subject: str,
        body: str,
        severity: NotificationSeverity = NotificationSeverity.INFO,
        category: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        """Write an in-app notification to the database."""
        factory = get_session_factory()
        now = datetime.now(timezone.utc)
        async with factory() as session:
            row = NotificationModel(
                id=uuid4(),
                channel=NotificationChannel.IN_APP.value,
                recipient="all",  # In-app: visible to all authenticated users
                subject=subject,
                body=body,
                status=NotificationStatus.SENT.value,
                severity=severity.value,
                category=category,
                created_by="system",
                meta=metadata or {},
                sent_at=now,
            )
            session.add(row)
            await session.commit()
        logger.info(
            "in_app_notification_created",
            subject=subject,
            severity=severity.value,
            category=category,
        )

    async def _handle_scan_completed(self, payload: dict[str, Any]) -> None:
        scan_id = payload.get("scan_id", "unknown")
        target = payload.get("target", "unknown")
        status = payload.get("status", "unknown")
        findings_count = payload.get("findings_count", 0)
        severity_counts = payload.get("severity_counts", {})

        critical = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)

        # Determine notification severity based on findings
        if critical > 0:
            sev = NotificationSeverity.CRITICAL
        elif high > 0:
            sev = NotificationSeverity.HIGH
        elif findings_count > 0:
            sev = NotificationSeverity.MEDIUM
        else:
            sev = NotificationSeverity.INFO

        if status == "completed":
            subject = f"Scan completed: {target}"
            body = (
                f"Scan of {target} completed with {findings_count} finding(s). "
                f"Critical: {critical}, High: {high}, "
                f"Medium: {severity_counts.get('medium', 0)}, "
                f"Low: {severity_counts.get('low', 0)}"
            )
        else:
            sev = NotificationSeverity.HIGH
            subject = f"Scan failed: {target}"
            body = f"Scan of {target} failed. Check the scan details for more information."

        await self._create_notification(
            subject=subject,
            body=body,
            severity=sev,
            category="scan_completed",
            metadata={
                "scan_id": scan_id,
                "target": target,
                "status": status,
                "findings_count": findings_count,
                "severity_counts": severity_counts,
            },
        )

    async def _handle_finding_created(self, payload: dict[str, Any]) -> None:
        severity = payload.get("severity", "info")
        # Only create individual notifications for critical/high findings
        if severity not in ("critical", "high"):
            return

        title = payload.get("title", "Unknown finding")
        asset = payload.get("asset", "unknown")
        scanner = payload.get("scanner", "unknown")
        cve = payload.get("cve")

        subject = f"[{severity.upper()}] {title}"
        body = f"Found on {asset} by {scanner}."
        if cve:
            body += f" CVE: {cve}"

        await self._create_notification(
            subject=subject,
            body=body,
            severity=_severity_from_finding(severity),
            category="finding_created",
            metadata={
                "finding_id": payload.get("finding_id"),
                "scan_id": payload.get("scan_id"),
                "severity": severity,
                "cve": cve,
            },
        )

    async def _handle_sync_alert(self, payload: dict[str, Any]) -> None:
        subject = payload.get("subject", "Data sync alert")
        body = payload.get("body", "A data sync issue was detected.")
        sev_str = payload.get("severity", "high")
        sev = NotificationSeverity(sev_str) if sev_str in NotificationSeverity.__members__.values() else NotificationSeverity.HIGH

        await self._create_notification(
            subject=subject,
            body=body,
            severity=sev,
            category="sync_alert",
            metadata=payload.get("metadata", {}),
        )

    async def _handle_generic(self, payload: dict[str, Any]) -> None:
        subject = payload.get("subject", "Notification")
        body = payload.get("body", "")
        if not body:
            return

        await self._create_notification(
            subject=subject,
            body=body,
            severity=NotificationSeverity.INFO,
            category=payload.get("category", "general"),
            metadata=payload,
        )
