#!/usr/bin/env bash
# Bootstrap local Sentinel Core stack: compose up, wait for auth, migrate, seed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

AUTH_URL="${AUTH_URL:-http://localhost:8001/health/live}"
MAX_WAIT="${MAX_WAIT:-180}"

echo "==> Starting infrastructure + services"
docker compose up -d --build

echo "==> Waiting for auth-service health ($AUTH_URL)"
elapsed=0
until curl -fsS "$AUTH_URL" >/dev/null 2>&1; do
  if (( elapsed >= MAX_WAIT )); then
    echo "ERROR: auth-service did not become healthy within ${MAX_WAIT}s" >&2
    docker compose ps
    exit 1
  fi
  sleep 3
  elapsed=$((elapsed + 3))
  echo "  … waiting (${elapsed}s)"
done
echo "auth-service is healthy"

echo "==> Running migrations"
bash "$ROOT/scripts/migrate-all.sh"

echo "==> Seeding admin user"
if docker compose ps --status running --services 2>/dev/null | grep -qx auth-service; then
  if docker compose exec -T auth-service python -m scripts.seed 2>/dev/null \
    || docker compose exec -T auth-service python scripts/seed.py 2>/dev/null; then
    echo "Seed completed via auth-service container"
  else
    echo "WARN: Could not run seed in container. Try:"
    echo "  docker compose exec auth-service python scripts/seed.py"
  fi
else
  echo "WARN: auth-service not running; skip seed"
fi

echo ""
echo "Sentinel Core is ready."
echo "  Frontend:  http://localhost:3000"
echo "  API:       http://localhost:8000"
echo "  RabbitMQ:  http://localhost:15672  (sentinel / sentinel_mq_password)"
echo "  Admin:     admin@sentinel.local / ChangeMe123!"
