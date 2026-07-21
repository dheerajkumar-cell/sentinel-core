# Scan Orchestrator

Job lifecycle service for Sentinel Core scan requests (no scanner execution).

- **Port:** 8002
- **Schema:** `orchestrator` (`scan_jobs`, `assets`)
- **API:** `/api/v1/scans`
- **RBAC:** `scans:read`, `scans:write`, `scans:cancel`
- **Events:** publishes `scan.requested` when the message broker is available

## Run locally

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8002 --reload
```

## Migrate

```bash
alembic upgrade head
```
