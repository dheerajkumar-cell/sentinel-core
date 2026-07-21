# Auth Service

JWT authentication and user management for Sentinel Core.

- **Port:** 8001
- **Schema:** `auth` (`auth_users`, `auth_roles`, `user_roles`)
- **Architecture:** Clean Architecture (domain / application / infrastructure / presentation)

## Endpoints

| Method | Path | Auth | Permission |
|--------|------|------|------------|
| POST | `/api/v1/auth/login` | — | — |
| POST | `/api/v1/auth/refresh` | refresh token | — |
| GET | `/api/v1/auth/me` | Bearer | — |
| POST | `/api/v1/auth/register` | Bearer | `users:write` |
| GET | `/api/v1/auth/users` | Bearer | `users:read` |

Also: `/health`, `/health/live`, `/metrics`

## Local run

```bash
# from repo root
make common-install auth-install
make migrate
make seed
cd services/auth-service && uvicorn app.main:app --reload --port 8001
```

## Seed credentials

- Email: `admin@sentinel.local`
- Password: `ChangeMe123!`

## Docker

```bash
docker build -f services/auth-service/Dockerfile -t sentinel-auth .
docker run --env-file .env -p 8001:8001 sentinel-auth
```
