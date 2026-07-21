"""SQLAlchemy implementation of UserRepository."""

from __future__ import annotations

from typing import Optional, Sequence
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.domain.entities.user import Role, User
from app.domain.repositories.user_repository import UserRepository
from app.infrastructure.models.user import RoleModel, UserModel


def _role_to_entity(model: RoleModel) -> Role:
    return Role(
        id=model.id,
        name=model.name,
        description=model.description,
        permissions=list(model.permissions or []),
    )


def _user_to_entity(model: UserModel) -> User:
    return User(
        id=model.id,
        email=model.email,
        hashed_password=model.hashed_password,
        full_name=model.full_name,
        is_active=model.is_active,
        is_superuser=model.is_superuser,
        roles=[_role_to_entity(r) for r in (model.roles or [])],
        created_at=model.created_at,
        updated_at=model.updated_at,
    )


class SqlAlchemyUserRepository(UserRepository):
    def __init__(self, session: AsyncSession):
        self._session = session

    async def get_by_id(self, user_id: UUID) -> Optional[User]:
        result = await self._session.execute(
            select(UserModel)
            .options(selectinload(UserModel.roles))
            .where(UserModel.id == user_id)
        )
        model = result.scalar_one_or_none()
        return _user_to_entity(model) if model else None

    async def get_by_email(self, email: str) -> Optional[User]:
        result = await self._session.execute(
            select(UserModel)
            .options(selectinload(UserModel.roles))
            .where(UserModel.email == email.lower())
        )
        model = result.scalar_one_or_none()
        return _user_to_entity(model) if model else None

    async def list_users(self, *, offset: int = 0, limit: int = 50) -> Sequence[User]:
        result = await self._session.execute(
            select(UserModel)
            .options(selectinload(UserModel.roles))
            .order_by(UserModel.created_at.desc())
            .offset(offset)
            .limit(limit)
        )
        return [_user_to_entity(m) for m in result.scalars().all()]

    async def create_user(
        self,
        *,
        email: str,
        hashed_password: str,
        full_name: Optional[str] = None,
        role_names: Optional[Sequence[str]] = None,
        is_active: bool = True,
    ) -> User:
        roles: list[RoleModel] = []
        for name in role_names or []:
            role_result = await self._session.execute(
                select(RoleModel).where(RoleModel.name == name)
            )
            role = role_result.scalar_one_or_none()
            if role is None:
                raise ValueError(f"Role not found: {name}")
            roles.append(role)

        model = UserModel(
            email=email.lower(),
            hashed_password=hashed_password,
            full_name=full_name,
            is_active=is_active,
            roles=roles,
        )
        self._session.add(model)
        await self._session.flush()
        await self._session.refresh(model, attribute_names=["roles"])
        return _user_to_entity(model)

    async def get_role_by_name(self, name: str) -> Optional[Role]:
        result = await self._session.execute(
            select(RoleModel).where(RoleModel.name == name)
        )
        model = result.scalar_one_or_none()
        return _role_to_entity(model) if model else None

    async def list_roles(self) -> Sequence[Role]:
        result = await self._session.execute(select(RoleModel).order_by(RoleModel.name))
        return [_role_to_entity(m) for m in result.scalars().all()]

    async def ensure_role(
        self,
        name: str,
        *,
        description: Optional[str] = None,
        permissions: Optional[Sequence[str]] = None,
    ) -> Role:
        existing = await self.get_role_by_name(name)
        if existing is not None:
            result = await self._session.execute(
                select(RoleModel).where(RoleModel.name == name)
            )
            model = result.scalar_one()
            if permissions is not None:
                model.permissions = list(permissions)
            if description is not None:
                model.description = description
            await self._session.flush()
            return _role_to_entity(model)

        model = RoleModel(
            name=name,
            description=description,
            permissions=list(permissions or []),
        )
        self._session.add(model)
        await self._session.flush()
        return _role_to_entity(model)
