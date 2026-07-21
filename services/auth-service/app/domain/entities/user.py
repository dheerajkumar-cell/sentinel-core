"""User and Role domain entities."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from uuid import UUID


@dataclass
class Role:
    """Authorization role entity."""

    id: UUID
    name: str
    description: Optional[str] = None
    permissions: list[str] = field(default_factory=list)


@dataclass
class User:
    """Authenticated user entity."""

    id: UUID
    email: str
    hashed_password: str
    full_name: Optional[str] = None
    is_active: bool = True
    is_superuser: bool = False
    roles: list[Role] = field(default_factory=list)
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    @property
    def role_names(self) -> list[str]:
        return [role.name for role in self.roles]

    @property
    def permission_set(self) -> set[str]:
        perms: set[str] = set()
        for role in self.roles:
            perms.update(role.permissions)
        return perms
