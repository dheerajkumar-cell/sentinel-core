"""Register a new user account."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

from sentinel_common.auth.jwt import hash_password

from app.domain.entities.user import User
from app.domain.repositories.user_repository import UserRepository


class RegistrationError(Exception):
    """Raised when registration cannot complete."""


@dataclass
class RegisterUserCommand:
    email: str
    password: str
    full_name: Optional[str] = None
    roles: Optional[Sequence[str]] = None


class RegisterUser:
    """Use case: create a new user with hashed password and roles."""

    def __init__(self, users: UserRepository):
        self._users = users

    async def execute(self, command: RegisterUserCommand) -> User:
        email = command.email.lower().strip()
        if not email or "@" not in email:
            raise RegistrationError("Invalid email address")
        if not command.password or len(command.password) < 8:
            raise RegistrationError("Password must be at least 8 characters")

        existing = await self._users.get_by_email(email)
        if existing is not None:
            raise RegistrationError("A user with this email already exists")

        role_names = list(command.roles) if command.roles else ["viewer"]
        for name in role_names:
            role = await self._users.get_role_by_name(name)
            if role is None:
                raise RegistrationError(f"Unknown role: {name}")

        return await self._users.create_user(
            email=email,
            hashed_password=hash_password(command.password),
            full_name=command.full_name,
            role_names=role_names,
            is_active=True,
        )
