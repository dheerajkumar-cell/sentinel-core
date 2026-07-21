"""Seed RBAC roles and the default admin user.

Usage (from services/auth-service):
    python -m scripts.seed

Creates:
  - All roles: super_admin, admin, analyst, viewer, auditor
  - User admin@sentinel.local / ChangeMe123! with role super_admin
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

# Ensure service root is on sys.path when run as a module
SERVICE_ROOT = Path(__file__).resolve().parents[1]
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))

from sentinel_common.auth.jwt import hash_password
from sentinel_common.auth.rbac import ROLE_PERMISSIONS, Role
from sentinel_common.config import get_settings
from sentinel_common.database import dispose_db, init_db
from sentinel_common.logging import configure_logging, get_logger

from app.infrastructure.repositories.sqlalchemy_user_repository import (
    SqlAlchemyUserRepository,
)

logger = get_logger(__name__)

ADMIN_EMAIL = "admin@sentinel.local"
ADMIN_PASSWORD = "ChangeMe123!"
ADMIN_FULL_NAME = "Sentinel Admin"

ROLE_DESCRIPTIONS = {
    Role.SUPER_ADMIN: "Full platform control",
    Role.ADMIN: "User and asset administration",
    Role.ANALYST: "Run scans and manage findings",
    Role.VIEWER: "Read-only access",
    Role.AUDITOR: "Audit read access with report export",
}


async def seed() -> None:
    settings = get_settings()
    configure_logging(level=settings.log_level, service_name="auth-seed")
    factory = init_db(settings)

    async with factory() as session:
        repo = SqlAlchemyUserRepository(session)

        for role in Role:
            perms = sorted(ROLE_PERMISSIONS[role])
            await repo.ensure_role(
                role.value,
                description=ROLE_DESCRIPTIONS.get(role),
                permissions=perms,
            )
            logger.info("role_seeded", role=role.value, permissions=len(perms))

        existing = await repo.get_by_email(ADMIN_EMAIL)
        if existing is None:
            admin = await repo.create_user(
                email=ADMIN_EMAIL,
                hashed_password=hash_password(ADMIN_PASSWORD),
                full_name=ADMIN_FULL_NAME,
                role_names=[Role.SUPER_ADMIN.value],
                is_active=True,
            )
            logger.info("admin_created", email=admin.email, id=str(admin.id))
        else:
            logger.info("admin_exists", email=ADMIN_EMAIL)

        await session.commit()

    await dispose_db()
    print(f"Seed complete. Admin: {ADMIN_EMAIL} / {ADMIN_PASSWORD}")


def main() -> None:
    asyncio.run(seed())


if __name__ == "__main__":
    main()
