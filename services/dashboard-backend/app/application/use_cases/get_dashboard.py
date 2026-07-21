"""GetDashboard use case — overview stubs with optional orchestrator reads."""

from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_common.logging import get_logger

logger = get_logger(__name__)


class GetDashboard:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def overview(self) -> dict[str, Any]:
        totals = {
            "total_scans": 0,
            "queued": 0,
            "running": 0,
            "completed": 0,
            "failed": 0,
            "cancelled": 0,
            "open_findings": 0,
            "risk_score": 0.0,
        }
        try:
            result = await self._session.execute(
                text(
                    """
                    SELECT status, COUNT(*) AS cnt
                    FROM orchestrator.scan_jobs
                    GROUP BY status
                    """
                )
            )
            for row in result.mappings():
                status = row["status"]
                count = int(row["cnt"])
                totals["total_scans"] += count
                if status in totals:
                    totals[status] = count
        except Exception as exc:
            logger.info("orchestrator_scan_jobs_unavailable", error=str(exc))
            await self._session.rollback()

        try:
            result = await self._session.execute(
                text("SELECT COUNT(*) AS cnt FROM dashboard.findings WHERE status = 'open'")
            )
            totals["open_findings"] = int(result.scalar() or 0)
            result = await self._session.execute(
                text(
                    """
                    SELECT score FROM dashboard.risk_scores
                    WHERE scope = 'global'
                    ORDER BY computed_at DESC
                    LIMIT 1
                    """
                )
            )
            score = result.scalar()
            if score is not None:
                totals["risk_score"] = float(score)
        except Exception as exc:
            logger.info("dashboard_tables_unavailable", error=str(exc))
            await self._session.rollback()

        return totals

    async def findings_breakdown(self) -> dict[str, Any]:
        """Stub breakdown — zeros until findings are populated by scanners."""
        breakdown = {
            "by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
            },
            "by_status": {
                "open": 0,
                "acknowledged": 0,
                "resolved": 0,
            },
        }
        try:
            result = await self._session.execute(
                text(
                    """
                    SELECT severity, COUNT(*) AS cnt
                    FROM dashboard.findings
                    GROUP BY severity
                    """
                )
            )
            for row in result.mappings():
                sev = row["severity"]
                if sev in breakdown["by_severity"]:
                    breakdown["by_severity"][sev] = int(row["cnt"])

            result = await self._session.execute(
                text(
                    """
                    SELECT status, COUNT(*) AS cnt
                    FROM dashboard.findings
                    GROUP BY status
                    """
                )
            )
            for row in result.mappings():
                st = row["status"]
                if st in breakdown["by_status"]:
                    breakdown["by_status"][st] = int(row["cnt"])
        except Exception as exc:
            logger.info("findings_breakdown_stub", error=str(exc))
            await self._session.rollback()
        return breakdown

    async def activity(self, *, limit: int = 20) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        try:
            result = await self._session.execute(
                text(
                    """
                    SELECT id, name, target, status, created_at, updated_at
                    FROM orchestrator.scan_jobs
                    ORDER BY created_at DESC
                    LIMIT :limit
                    """
                ),
                {"limit": limit},
            )
            for row in result.mappings():
                items.append(
                    {
                        "type": "scan_job",
                        "id": str(row["id"]),
                        "name": row["name"],
                        "target": row["target"],
                        "status": row["status"],
                        "created_at": row["created_at"].isoformat() if row["created_at"] else None,
                        "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
                    }
                )
        except Exception as exc:
            logger.info("activity_feed_unavailable", error=str(exc))
            await self._session.rollback()
        return items
