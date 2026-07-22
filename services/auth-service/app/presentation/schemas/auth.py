"""Pydantic schemas for auth endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Optional
from uuid import UUID

from email_validator import EmailNotValidError, validate_email
from pydantic import AfterValidator, BaseModel, Field


def _normalize_email(value: str) -> str:
    """Validate email; allow .local names used by the local seed admin."""
    email = value.strip().lower()
    try:
        return validate_email(email, check_deliverability=False).normalized
    except EmailNotValidError:
        if "@" in email and email.rsplit("@", 1)[-1].endswith(".local"):
            return email
        raise


EmailAddress = Annotated[str, AfterValidator(_normalize_email)]


class LoginRequest(BaseModel):
    email: EmailAddress
    password: str = Field(min_length=1)


class VerifyPasswordRequest(BaseModel):
    password: str = Field(min_length=1, description="Current account password")


class VerifyPasswordResponse(BaseModel):
    verified: bool = True
    message: str = "Password confirmed"


class RefreshRequest(BaseModel):
    refresh_token: str


class RegisterRequest(BaseModel):
    email: EmailAddress
    password: str = Field(min_length=8)
    full_name: Optional[str] = None
    roles: list[str] = Field(default_factory=lambda: ["viewer"])


class RoleOut(BaseModel):
    id: UUID
    name: str
    description: Optional[str] = None
    permissions: list[str] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class UserOut(BaseModel):
    id: UUID
    email: EmailAddress
    full_name: Optional[str] = None
    is_active: bool
    roles: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: Optional[UserOut] = None


class UserListResponse(BaseModel):
    items: list[UserOut]
    total: int
