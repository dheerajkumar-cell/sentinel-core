"""SQLAlchemy repository for intelligence jobs and related records."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional, Sequence
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.domain.entities.profile import (
    IntelligenceJob,
    IntelligenceProfile,
    JobStatus,
    TargetKind,
)
from app.domain.repositories.intelligence_repository import IntelligenceRepository
from app.infrastructure.persistence.models import (
    AsnRecordModel,
    CertificateRecordModel,
    DnsRecordModel,
    IntelligenceJobModel,
    MetadataRecordModel,
    OrganizationModel,
    RelatedDomainModel,
    TargetModel,
)


def _profile_from_job(row: IntelligenceJobModel) -> Optional[IntelligenceProfile]:
    data = row.profile or {}
    if not data:
        return None
    return IntelligenceProfile.from_storage_dict(data)


def _to_entity(row: IntelligenceJobModel) -> IntelligenceJob:
    target = row.target
    job = IntelligenceJob(
        id=row.id,
        target_value=target.value if target else "",
        target_kind=TargetKind(target.kind) if target else TargetKind.DOMAIN,
        status=JobStatus(row.status),
        profile=_profile_from_job(row),
        error_message=row.error_message,
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
        completed_at=row.completed_at,
    )
    # attach org name for use-case convenience
    setattr(job, "organization_name", target.organization_name if target else None)
    return job


class SqlAlchemyIntelligenceRepository(IntelligenceRepository):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_job(
        self,
        *,
        target_value: str,
        target_kind: TargetKind,
        organization_name: Optional[str],
        created_by: Optional[str],
    ) -> IntelligenceJob:
        org = None
        if organization_name:
            org = OrganizationModel(id=uuid4(), name=organization_name)
            self._session.add(org)
            await self._session.flush()

        target = TargetModel(
            id=uuid4(),
            value=target_value.strip(),
            kind=target_kind.value,
            organization_id=org.id if org else None,
            organization_name=organization_name,
        )
        self._session.add(target)
        await self._session.flush()

        job = IntelligenceJobModel(
            id=uuid4(),
            target_id=target.id,
            status=JobStatus.QUEUED.value,
            profile={},
            created_by=created_by,
        )
        self._session.add(job)
        await self._session.flush()
        await self._session.refresh(job, attribute_names=["created_at", "updated_at"])
        # load relationship
        result = await self._session.execute(
            select(IntelligenceJobModel)
            .options(selectinload(IntelligenceJobModel.target))
            .where(IntelligenceJobModel.id == job.id)
        )
        row = result.scalar_one()
        return _to_entity(row)

    async def get_job(self, job_id: UUID) -> Optional[IntelligenceJob]:
        result = await self._session.execute(
            select(IntelligenceJobModel)
            .options(selectinload(IntelligenceJobModel.target))
            .where(IntelligenceJobModel.id == job_id)
        )
        row = result.scalar_one_or_none()
        return _to_entity(row) if row else None

    async def list_jobs(self, *, limit: int = 50, offset: int = 0) -> Sequence[IntelligenceJob]:
        result = await self._session.execute(
            select(IntelligenceJobModel)
            .options(selectinload(IntelligenceJobModel.target))
            .order_by(IntelligenceJobModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return [_to_entity(r) for r in result.scalars().all()]

    async def mark_running(self, job_id: UUID) -> None:
        row = await self._session.get(IntelligenceJobModel, job_id)
        if row is None:
            return
        row.status = JobStatus.RUNNING.value
        await self._session.flush()

    async def save_profile(
        self,
        job_id: UUID,
        profile: IntelligenceProfile,
        *,
        status: str,
        error_message: Optional[str] = None,
    ) -> IntelligenceJob:
        row = await self._session.get(IntelligenceJobModel, job_id)
        if row is None:
            raise ValueError("job not found")

        payload = profile.to_storage_dict()
        row.profile = payload
        row.status = status
        row.confidence_score = float(payload.get("confidence_score") or profile.confidence_score)
        row.error_message = error_message
        row.completed_at = datetime.now(timezone.utc)

        # Normalize child tables
        for a in payload.get("asn") or profile.asn:
            self._session.add(AsnRecordModel(id=uuid4(), job_id=job_id, asn=a.get("asn"), payload=a))
        for c in (payload.get("certificates") or profile.certificates)[:100]:
            self._session.add(CertificateRecordModel(id=uuid4(), job_id=job_id, payload=c))
        for d in (payload.get("dns") or profile.dns)[:200]:
            self._session.add(DnsRecordModel(id=uuid4(), job_id=job_id, payload=d))
        for domain in (payload.get("related_domains") or profile.related_domains)[:200]:
            self._session.add(RelatedDomainModel(id=uuid4(), job_id=job_id, domain=domain))
        self._session.add(
            MetadataRecordModel(
                id=uuid4(),
                job_id=job_id,
                payload=payload.get("metadata") or profile.metadata or {},
            )
        )

        # Upsert organization snapshot
        organization = payload.get("organization") or profile.organization or {}
        if organization.get("name"):
            org = OrganizationModel(
                id=uuid4(),
                name=organization.get("name"),
                country=organization.get("country"),
                brand_names=organization.get("brand_names") or [],
                known_domains=organization.get("known_domains") or [],
                known_asns=organization.get("known_asns") or [],
                known_ip_ranges=organization.get("known_ip_ranges") or [],
                company_metadata=organization.get("company_metadata") or {},
            )
            self._session.add(org)

        await self._session.flush()
        result = await self._session.execute(
            select(IntelligenceJobModel)
            .options(selectinload(IntelligenceJobModel.target))
            .where(IntelligenceJobModel.id == job_id)
        )
        return _to_entity(result.scalar_one())
