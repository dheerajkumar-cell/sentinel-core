# Sentinel Core Database Schema

Postgres database `sentinel` with one schema per bounded context. Schemas are created by `scripts/init-db.sql`; tables are owned by each service's Alembic migrations.

## Schemas

| Schema | Service | Purpose |
|--------|---------|---------|
| `auth` | auth-service | Users, roles, memberships |
| `orchestrator` | scan-orchestrator | Scan jobs, assets |
| `dashboard` | dashboard-backend | Findings & risk score placeholders |
| `scheduler` | scheduler | Recurring schedules |
| `notifications` | notification-service | Notifications & channel configs |

---

## auth

### auth.auth_users

| Column | Type | Notes |
|--------|------|-------|
| id | UUID PK | |
| email | VARCHAR UNIQUE NOT NULL | |
| hashed_password | VARCHAR NOT NULL | |
| full_name | VARCHAR | nullable |
| is_active | BOOLEAN | default true |
| created_at | TIMESTAMPTZ | |
| updated_at | TIMESTAMPTZ | |

### auth.auth_roles

| Column | Type | Notes |
|--------|------|-------|
| id | UUID PK | |
| name | VARCHAR UNIQUE NOT NULL | e.g. admin, analyst |
| description | TEXT | |
| permissions | JSONB / TEXT[] | role permission set |
| created_at | TIMESTAMPTZ | |

### auth.user_roles

| Column | Type | Notes |
|--------|------|-------|
| user_id | UUID FK → auth_users | |
| role_id | UUID FK → auth_roles | |
| PK | (user_id, role_id) | |

---

## orchestrator

### orchestrator.assets

| Column | Type | Notes |
|--------|------|-------|
| id | UUID PK | |
| name | VARCHAR | |
| target | VARCHAR NOT NULL | host, URL, CIDR |
| asset_type | VARCHAR | host, web, network, … |
| metadata | JSONB | |
| created_at | TIMESTAMPTZ | |
| updated_at | TIMESTAMPTZ | |

### orchestrator.scan_jobs

| Column | Type | Notes |
|--------|------|-------|
| id | UUID PK | |
| asset_id | UUID FK → assets | nullable |
| status | VARCHAR NOT NULL | pending/queued/running/completed/failed/cancelled |
| stage | VARCHAR | discovery/validation/enumeration/vulnerability/intelligence |
| requested_by | UUID | auth user id |
| config | JSONB | scan parameters |
| error_message | TEXT | |
| started_at | TIMESTAMPTZ | |
| completed_at | TIMESTAMPTZ | |
| created_at | TIMESTAMPTZ | |
| updated_at | TIMESTAMPTZ | |

---

## dashboard

### dashboard.findings

| Column | Type | Notes |
|--------|------|-------|
| id | UUID PK | |
| scan_job_id | UUID | reference (soft) |
| title | VARCHAR NOT NULL | |
| severity | VARCHAR | critical/high/medium/low/info |
| status | VARCHAR | open/closed/… |
| metadata | JSONB | |
| created_at | TIMESTAMPTZ | |

### dashboard.risk_scores

| Column | Type | Notes |
|--------|------|-------|
| id | UUID PK | |
| subject_type | VARCHAR | asset/org/… |
| subject_id | UUID | |
| score | NUMERIC | placeholder |
| breakdown | JSONB | |
| computed_at | TIMESTAMPTZ | |

---

## scheduler

### scheduler.schedules

| Column | Type | Notes |
|--------|------|-------|
| id | UUID PK | |
| name | VARCHAR NOT NULL | |
| cron_expression | VARCHAR NOT NULL | |
| target_config | JSONB | scan payload template |
| is_active | BOOLEAN | |
| next_run_at | TIMESTAMPTZ | placeholder (+24h on create) |
| last_run_at | TIMESTAMPTZ | |
| created_by | UUID | |
| created_at | TIMESTAMPTZ | |
| updated_at | TIMESTAMPTZ | |

---

## notifications

### notifications.notifications

| Column | Type | Notes |
|--------|------|-------|
| id | UUID PK | |
| channel | VARCHAR NOT NULL | email/slack/teams/google_chat/webhook/siem/in_app |
| recipient | VARCHAR NOT NULL | |
| subject | VARCHAR | |
| body | TEXT | |
| status | VARCHAR | PENDING/SENT/FAILED |
| severity | VARCHAR NOT NULL | critical/high/medium/low/info (default info) |
| category | VARCHAR | scan_completed, finding_created, sync_alert, general |
| metadata | JSONB | includes `delivery=stub` |
| created_at | TIMESTAMPTZ | |
| sent_at | TIMESTAMPTZ | |
| read_at | TIMESTAMPTZ | set when an in-app notification is marked read |

### notifications.channel_configs

| Column | Type | Notes |
|--------|------|-------|
| id | UUID PK | |
| channel | VARCHAR UNIQUE NOT NULL | |
| config | JSONB | provider settings (unused for stub) |
| is_enabled | BOOLEAN | |
| created_at | TIMESTAMPTZ | |
| updated_at | TIMESTAMPTZ | |

---

## vulnerability

The Vulnerability Intelligence service owns normalized findings, scanner
evidence, scan execution records, and additive AI intelligence. AI rows never
overwrite `vulnerability.findings`.

### vulnerability.ai_analyses

One append-only finding analysis version. Includes `finding_id`, optional
`scan_id`, classification/confidence, reason and evidence references,
`finding_analysis` JSONB, provider/model metadata, prompt/schema/context
versions, SHA-256 context fingerprint, status, sanitized failure reason, and
timestamp. Matching valid fingerprints are reused instead of re-running the
model.

### vulnerability.ai_scan_analyses

One versioned scan/environment intelligence result. Stores the existing
`scan_job_id`, separate executive and technical summaries in `scan_summary`
JSONB, provider/model metadata, prompt/schema/context versions, fingerprint,
status, sanitized failure reason, and timestamp.

### vulnerability.ai_security_insights

Normalized insights linked to an AI scan analysis and scan job. Stores category,
importance, summary, evidence references, confidence, recommended action,
human-validation requirement, and timestamp.

### vulnerability.analyst_feedback

Append-only finding-analysis feedback linked to both the original finding and
the exact AI analysis version.

### vulnerability.ai_insight_feedback

Append-only insight feedback linked to the exact insight and scan. Decisions are
`helpful`, `not_helpful`, `incorrect`, or `requires_investigation`.

### vulnerability.ai_copilot_conversations

Minimal Copilot session metadata: user identity, optional scan scope, title,
status, and timestamps. Conversations do not contain or modify scan data.

### vulnerability.ai_copilot_turns

Append-only grounded question/answer turns. Each row stores the validated closed
query plan (never SQL), retrieval fingerprint, structured answer, evidence
references, provider/model and prompt/schema/context versions, status, safe
failure reason, cache-reuse flag, and timestamp.

---

## Notes

- Vulnerability Intelligence `scan_jobs.input_payload` may include an optional analyst `name` used by AI Intelligence and Security Copilot scan pickers. Older jobs without a name fall back to target and timestamp.
- Cross-schema FKs are avoided where services stay loosely coupled; soft UUID references are preferred.
- Alembic migrations per service should `CREATE SCHEMA IF NOT EXISTS` before creating tables.
- Default local credentials: user/db `sentinel` / password `sentinel_dev_password` (Compose only).
