"""User repository port (interface)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional, Sequence
from uuid import UUID

from app.domain.entities.user import Role, User


class UserRepository(ABC):
    """Persistence port for users and roles."""

    @abstractmethod
    async def get_by_id(self, user_id: UUID) -> Optional[User]:
        raise NotImplementedError

    @abstractmethod
    async def get_by_email(self, email: str) -> Optional[User]:
        raise NotImplementedError

    @abstractmethod
    async def list_users(self, *, offset: int = 0, limit: int = 50) -> Sequence[User]:
        raise NotImplementedError

    @abstractmethod
    async def create_user(
        self,
        *,
        email: str,
        hashed_password: str,
        full_name: Optional[str] = None,
        role_names: Optional[Sequence[str]] = None,
        is_active: bool = True,
    ) -> User:
        raise NotImplementedError

    @abstractmethod
    async def get_role_by_name(self, name: str) -> Optional[Role]:
        raise NotImplementedError

    @abstractmethod
    async def list_roles(self) -> Sequence[Role]:
        raise NotImplementedError

    @abstractmethod
    async def ensure_role(
        self,
        name: str,
        *,
        description: Optional[str] = None,
        permissions: Optional[Sequence[str]] = None,
    ) -> Role:
        raise NotImplementedError
