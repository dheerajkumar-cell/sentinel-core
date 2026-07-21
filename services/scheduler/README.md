# Scheduler

Cron-like schedule CRUD and a background tick worker that publishes `schedule.trigger`.

- **Port:** 8004
- **Schema:** `scheduler` (`schedules`)
- **API:** `/api/v1/schedules`
- **RBAC:** `schedules:read`, `schedules:write`
- **Worker:** ticks every N seconds; does **not** invoke scanners
