# sentinel-common

Shared foundation library for Sentinel Core microservices.

## Features

- Settings via `pydantic-settings` (`Settings` / `get_settings`)
- Structured logging with `structlog`
- Async SQLAlchemy engine / session helpers
- Redis client factory
- RabbitMQ messaging constants and publisher/consumer stubs
- JWT helpers and RBAC (roles + fine-grained permissions)
- FastAPI app factory with health, metrics, and request context middleware
- Prometheus metrics helpers

## Install

```bash
pip install -e packages/sentinel_common
```

## RBAC roles

| Role         | Typical use                          |
|--------------|--------------------------------------|
| `super_admin`| Full platform control                |
| `admin`      | User and asset administration        |
| `analyst`    | Scans, findings, schedules           |
| `viewer`     | Read-only dashboards and findings    |
| `auditor`    | Audit-oriented read + export         |

## Messaging

Exchange: `sentinel.events`

Routing keys: `RK_SCAN_REQUESTED`, `RK_SCAN_COMPLETED`, `RK_FINDING_CREATED`, `RK_NOTIFICATION_SEND`, `RK_SCHEDULE_TRIGGER`
