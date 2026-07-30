#!/usr/bin/env bash
# Run Alembic migrations for all Sentinel Core services that own a schema.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SERVICES=(
  auth-service
  scan-orchestrator
  dashboard-backend
  scheduler
  notification-service
  target-intelligence
  asset-discovery
<<<<<<< HEAD
  web-enumeration
=======
  asset-classification
  infrastructure-discovery
>>>>>>> origin/main
)

echo "==> Migrating Sentinel Core services"

for svc in "${SERVICES[@]}"; do
  dir="$ROOT/services/$svc"
  if [[ ! -d "$dir" ]]; then
    echo "SKIP  $svc (directory missing)"
    continue
  fi
  if [[ ! -f "$dir/alembic.ini" ]]; then
    echo "SKIP  $svc (no alembic.ini)"
    continue
  fi

  echo "---- $svc ----"
  if command -v docker >/dev/null 2>&1 && docker compose ps --status running --services 2>/dev/null | grep -qx "$svc"; then
    docker compose exec -T "$svc" alembic upgrade head
  elif [[ -d "$dir/.venv" ]]; then
    (
      cd "$dir"
      # shellcheck disable=SC1091
      source .venv/bin/activate
      export PYTHONPATH="${PYTHONPATH:-}:$ROOT/packages/sentinel_common"
      alembic upgrade head
    )
  else
    (
      cd "$dir"
      export PYTHONPATH="${PYTHONPATH:-}:$ROOT/packages/sentinel_common"
      if command -v alembic >/dev/null 2>&1; then
        alembic upgrade head
      else
        python -m alembic upgrade head
      fi
    )
  fi
done

echo "==> Migrations complete"
