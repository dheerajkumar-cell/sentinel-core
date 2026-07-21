# Dashboard Backend

Read-model / overview stubs for Sentinel Core.

- **Port:** 8003
- **Schema:** `dashboard` (`findings`, `risk_scores` placeholders)
- **API:** `/api/v1/dashboard/overview`, `/findings/breakdown`, `/activity`
- **RBAC:** `dashboard:read`, `findings:read`

Overview aggregates scan_jobs from the `orchestrator` schema when present; otherwise returns zeros.
