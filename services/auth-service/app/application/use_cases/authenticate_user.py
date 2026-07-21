"""Authenticate a user and issue JWT tokens."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from sentinel_common.auth.jwt import (
    create_access_token,
    create_refresh_token,
    verify_password,
)
from sentinel_common.auth.rbac import permissions_for_roles

from app.domain.entities.user import User
from app.domain.repositories.user_repository import UserRepository


class AuthenticationError(Exception):
    """Raised when credentials are invalid or the user is inactive."""


@dataclass
class TokenPair:
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: Optional[User] = None


class AuthenticateUser:
    """Use case: validate credentials and return access + refresh tokens."""

    def __init__(self, users: UserRepository):
        self._users = users

    async def execute(self, email: str, password: str) -> TokenPair:
        user = await self._users.get_by_email(email.lower().strip())
        if user is None or not verify_password(password, user.hashed_password):
            raise AuthenticationError("Invalid email or password")
        if not user.is_active:
            raise AuthenticationError("User account is inactive")

        roles = user.role_names
        permissions = sorted(user.permission_set or permissions_for_roles(roles))
        subject = str(user.id)

        return TokenPair(
            access_token=create_access_token(
                subject,
                email=user.email,
                roles=roles,
                permissions=permissions,
            ),
            refresh_token=create_refresh_token(
                subject,
                email=user.email,
                roles=roles,
            ),
            user=user,
        )
