# Notification Service

Multi-channel notification stubs (no real provider delivery).

- **Port:** 8005
- **Schema:** `notifications` (`notifications`, `channel_configs`)
- **Channels:** email, slack, teams, google_chat, webhook, siem
- **API:** `/api/v1/notifications`
- **RBAC:** `notifications:read`, `notifications:write`
- **Send:** records status `SENT` with `metadata.delivery=stub`
