"""HTTP client for calling downstream pipeline services.

Each stage method:
1. POSTs to the downstream service (async, sync=false)
2. Polls the job until terminal
3. Fetches and returns the result payload

All service URLs come from sentinel_common.config.Settings.
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable, Optional
from uuid import UUID

import httpx

from sentinel_common.auth.jwt import create_access_token
from sentinel_common.logging import get_logger

logger = get_logger(__name__)

TERMINAL_STATUSES = {"completed", "failed", "partial", "cancelled"}
POLL_INTERVAL = 3  # seconds
MAX_POLL_ATTEMPTS = 600  # ~30 minutes for discovery / infra stages
VI_POLL_ATTEMPTS = 1200  # ~60 minutes — bulk vuln jobs run longer
# A downstream service busy starting scanners can drop an idle keep-alive
# connection; one failed status read must not fail the whole pipeline.
POLL_TRANSIENT_RETRIES = 5

ProgressCallback = Callable[[], Awaitable[None] | None]


def _service_token(scan_id: str) -> str:
    """Mint a short-lived JWT for service-to-service calls."""
    return create_access_token(
        subject=f"orchestrator:{scan_id}",
        email="orchestrator@sentinel.local",
        roles=["orchestrator"],
        permissions=[
            "intelligence:write", "intelligence:read",
            "discovery:write", "discovery:read",
            "classification:write", "classification:read",
            "infrastructure:write", "infrastructure:read",
            "webenum:write", "webenum:read",
            "vulnerability:write", "vulnerability:read",
        ],
        expires_minutes=30,
    )


def _headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }


async def _get_status(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str],
    stage_name: str,
) -> httpx.Response:
    """GET a job status, retrying transport errors before giving up."""
    for retry in range(POLL_TRANSIENT_RETRIES + 1):
        try:
            res = await client.get(url, headers=headers)
        except httpx.TransportError as exc:
            if retry == POLL_TRANSIENT_RETRIES:
                raise
            logger.warning(
                "pipeline_poll_transient_error",
                stage=stage_name,
                error=str(exc) or type(exc).__name__,
                retry=retry + 1,
            )
            await asyncio.sleep(POLL_INTERVAL)
            continue
        res.raise_for_status()
        return res
    raise RuntimeError("unreachable")


async def _poll_job(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str],
    stage_name: str,
    *,
    max_attempts: int = MAX_POLL_ATTEMPTS,
    on_progress: Optional[ProgressCallback] = None,
) -> dict[str, Any]:
    """Poll a job endpoint until it reaches a terminal status."""
    for attempt in range(max_attempts):
        res = await _get_status(client, url, headers, stage_name)
        job = res.json()
        status = job.get("status", "unknown")
        progress = job.get("progress", 0)
        logger.info(
            "pipeline_poll",
            stage=stage_name,
            status=status,
            progress=progress,
            attempt=attempt,
        )
        if on_progress is not None:
            maybe = on_progress()
            if hasattr(maybe, "__await__"):
                await maybe  # type: ignore[misc]
        if status in TERMINAL_STATUSES:
            return job
        await asyncio.sleep(POLL_INTERVAL)
    raise TimeoutError(f"{stage_name} did not complete within poll limit")


class PipelineClient:
    """Drives the full scan pipeline via HTTP calls to downstream services."""

    def __init__(self, settings: Any) -> None:
        self._settings = settings
        self._timeout = httpx.Timeout(30.0, connect=10.0)

    async def run_target_intelligence(
        self,
        *,
        scan_id: str,
        target: str,
        kind: str = "domain",
        organization_name: Optional[str] = None,
        on_progress: Optional[ProgressCallback] = None,
    ) -> dict[str, Any]:
        """Stage 1: Target Intelligence → returns intelligence profile."""
        base = self._settings.intelligence_service_url.rstrip("/")
        token = _service_token(scan_id)
        hdrs = _headers(token)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            payload: dict[str, Any] = {
                "value": target,
                "kind": kind,
                "sync": False,
                "use_cache": True,
            }
            if organization_name:
                payload["organization_name"] = organization_name

            res = await client.post(
                f"{base}/api/v1/intelligence/gather",
                json=payload,
                headers=hdrs,
            )
            res.raise_for_status()
            job = res.json()
            job_id = job["id"]
            logger.info("pipeline_ti_started", scan_id=scan_id, job_id=job_id)

            # Poll until done
            job = await _poll_job(
                client,
                f"{base}/api/v1/intelligence/jobs/{job_id}",
                hdrs,
                "target_intelligence",
                on_progress=on_progress,
            )

            if job.get("status") == "failed":
                raise RuntimeError(
                    f"Target intelligence failed: {job.get('error_message', 'unknown')}"
                )

            # Fetch the profile
            profile_res = await client.get(
                f"{base}/api/v1/intelligence/jobs/{job_id}/profile",
                headers=hdrs,
            )
            profile_res.raise_for_status()
            return profile_res.json()

    async def run_asset_discovery(
        self,
        *,
        scan_id: str,
        target: str,
        kind: str = "domain",
        organization_name: Optional[str] = None,
        on_progress: Optional[ProgressCallback] = None,
    ) -> dict[str, Any]:
        """Stage 2: Asset Discovery → returns discovery result."""
        base = self._settings.discovery_service_url.rstrip("/")
        token = _service_token(scan_id)
        hdrs = _headers(token)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            payload: dict[str, Any] = {
                "value": target,
                "kind": kind,
                "sync": False,
                "use_cache": True,
            }
            if organization_name:
                payload["organization_name"] = organization_name

            res = await client.post(
                f"{base}/api/v1/discovery/scan",
                json=payload,
                headers=hdrs,
            )
            res.raise_for_status()
            job = res.json()
            job_id = job["id"]
            logger.info("pipeline_ad_started", scan_id=scan_id, job_id=job_id)

            job = await _poll_job(
                client,
                f"{base}/api/v1/discovery/jobs/{job_id}",
                hdrs,
                "asset_discovery",
                on_progress=on_progress,
            )

            if job.get("status") == "failed":
                raise RuntimeError(
                    f"Asset discovery failed: {job.get('error_message', 'unknown')}"
                )

            result_res = await client.get(
                f"{base}/api/v1/discovery/jobs/{job_id}/result",
                headers=hdrs,
            )
            result_res.raise_for_status()
            return result_res.json()

    async def run_asset_classification(
        self,
        *,
        scan_id: str,
        target: str,
        kind: str = "domain",
        organization_name: Optional[str] = None,
        discovery_result: dict[str, Any],
        intelligence_profile: Optional[dict[str, Any]] = None,
        on_progress: Optional[ProgressCallback] = None,
    ) -> dict[str, Any]:
        """Stage 3: Asset Classification → returns classification result."""
        base = self._settings.classification_service_url.rstrip("/")
        token = _service_token(scan_id)
        hdrs = _headers(token)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            payload: dict[str, Any] = {
                "value": target,
                "kind": kind,
                "discovery_result": discovery_result,
                "sync": False,
                "use_cache": False,
            }
            if organization_name:
                payload["organization_name"] = organization_name
            if intelligence_profile:
                payload["intelligence_profile"] = intelligence_profile

            res = await client.post(
                f"{base}/api/v1/classification/classify",
                json=payload,
                headers=hdrs,
            )
            res.raise_for_status()
            job = res.json()
            job_id = job["id"]
            logger.info("pipeline_ac_started", scan_id=scan_id, job_id=job_id)

            job = await _poll_job(
                client,
                f"{base}/api/v1/classification/jobs/{job_id}",
                hdrs,
                "asset_classification",
                on_progress=on_progress,
            )

            if job.get("status") == "failed":
                raise RuntimeError(
                    f"Asset classification failed: {job.get('error_message', 'unknown')}"
                )

            result_res = await client.get(
                f"{base}/api/v1/classification/jobs/{job_id}/result",
                headers=hdrs,
            )
            result_res.raise_for_status()
            return result_res.json()

    async def run_infrastructure_discovery(
        self,
        *,
        scan_id: str,
        target: str,
        kind: str = "domain",
        organization_name: Optional[str] = None,
        classification_result: dict[str, Any],
        discovery_result: Optional[dict[str, Any]] = None,
        intelligence_profile: Optional[dict[str, Any]] = None,
        on_progress: Optional[ProgressCallback] = None,
    ) -> dict[str, Any]:
        """Stage 4: Infrastructure Discovery → returns infra report."""
        base = self._settings.infrastructure_service_url.rstrip("/")
        token = _service_token(scan_id)
        hdrs = _headers(token)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            payload: dict[str, Any] = {
                "value": target,
                "kind": kind,
                "classification_result": classification_result,
                "sync": False,
                "use_cache": False,
            }
            if organization_name:
                payload["organization_name"] = organization_name
            if discovery_result:
                payload["discovery_result"] = discovery_result
            if intelligence_profile:
                payload["intelligence_profile"] = intelligence_profile

            res = await client.post(
                f"{base}/api/v1/infrastructure/scan",
                json=payload,
                headers=hdrs,
            )
            res.raise_for_status()
            job = res.json()
            job_id = job["id"]
            logger.info("pipeline_id_started", scan_id=scan_id, job_id=job_id)

            job = await _poll_job(
                client,
                f"{base}/api/v1/infrastructure/jobs/{job_id}",
                hdrs,
                "infrastructure_discovery",
                on_progress=on_progress,
            )

            if job.get("status") == "failed":
                raise RuntimeError(
                    f"Infrastructure discovery failed: {job.get('error_message', 'unknown')}"
                )

            result_res = await client.get(
                f"{base}/api/v1/infrastructure/jobs/{job_id}/report",
                headers=hdrs,
            )
            result_res.raise_for_status()
            return result_res.json()

    async def run_web_enumeration(
        self,
        *,
        scan_id: str,
        target: str,
        hosts: Optional[list[str]] = None,
        on_progress: Optional[ProgressCallback] = None,
    ) -> dict[str, Any]:
        """Stage 5: Web Enumeration → returns web enum result."""
        base = self._settings.web_enum_service_url.rstrip("/")
        token = _service_token(scan_id)
        hdrs = _headers(token)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            payload: dict[str, Any] = {
                "value": target,
                "sync": False,
            }
            if hosts:
                payload["hosts"] = hosts

            res = await client.post(
                f"{base}/api/v1/web-enum/scan",
                json=payload,
                headers=hdrs,
            )
            res.raise_for_status()
            job = res.json()
            job_id = job["id"]
            logger.info("pipeline_we_started", scan_id=scan_id, job_id=job_id)

            job = await _poll_job(
                client,
                f"{base}/api/v1/web-enum/jobs/{job_id}",
                hdrs,
                "web_enumeration",
                on_progress=on_progress,
            )

            if job.get("status") == "failed":
                raise RuntimeError(
                    f"Web enumeration failed: {job.get('error_message', 'unknown')}"
                )

            result_res = await client.get(
                f"{base}/api/v1/web-enum/jobs/{job_id}/result",
                headers=hdrs,
            )
            result_res.raise_for_status()
            return result_res.json()

    async def run_vulnerability_intelligence(
        self,
        *,
        scan_id: str,
        infrastructure_result: dict[str, Any],
        on_progress: Optional[ProgressCallback] = None,
    ) -> dict[str, Any]:
        """Stage 6: Vulnerability Intelligence → returns VI result."""
        base = self._settings.vulnerability_service_url.rstrip("/")
        token = _service_token(scan_id)
        hdrs = _headers(token)

        async with httpx.AsyncClient(timeout=self._timeout) as client:
            res = await client.post(
                f"{base}/api/v1/vulnerability/scan",
                json={
                    "infrastructure_result": infrastructure_result,
                    "sync": False,
                },
                headers=hdrs,
            )
            res.raise_for_status()
            accepted = res.json()
            vi_scan_id = accepted.get("scan_id")
            logger.info(
                "pipeline_vi_started",
                scan_id=scan_id,
                vi_scan_id=vi_scan_id,
            )

            # Poll the VI scan
            for attempt in range(VI_POLL_ATTEMPTS):
                status_res = await _get_status(
                    client,
                    f"{base}/api/v1/vulnerability/scan/{vi_scan_id}",
                    hdrs,
                    "vulnerability_intelligence",
                )
                status_data = status_res.json()
                vi_status = status_data.get("status", "unknown")
                logger.info(
                    "pipeline_poll",
                    stage="vulnerability_intelligence",
                    status=vi_status,
                    attempt=attempt,
                )
                if on_progress is not None:
                    maybe = on_progress()
                    if hasattr(maybe, "__await__"):
                        await maybe  # type: ignore[misc]
                if vi_status in TERMINAL_STATUSES:
                    break
                await asyncio.sleep(POLL_INTERVAL)
            else:
                raise TimeoutError("Vulnerability intelligence did not complete")

            if vi_status == "failed":
                raise RuntimeError(
                    f"Vulnerability intelligence failed: "
                    f"{status_data.get('error_message', 'unknown')}"
                )

            # Fetch results
            results_res = await client.get(
                f"{base}/api/v1/vulnerability/scan/{vi_scan_id}/results",
                headers=hdrs,
            )
            results_res.raise_for_status()
            return results_res.json()
