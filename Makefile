.PHONY: help install migrate seed test test-common test-frontend lint \
	up down logs ps build bootstrap frontend graph

PYTHON ?= python3
PIP ?= pip3

help:
	@echo "Sentinel Core targets:"
	@echo "  bootstrap        Full local bring-up (compose up, migrate, seed)"
	@echo "  up / down        Docker compose up --build / down"
	@echo "  logs / ps        Follow compose logs / list containers"
	@echo "  build            Build all compose images"
	@echo "  migrate          Run Alembic migrations for every service"
	@echo "  seed             Seed roles and default admin user"
	@echo "  install          Install root Python deps + sentinel_common (editable)"
	@echo "  test             sentinel_common tests + frontend typecheck and tests"
	@echo "  lint             Syntax-check sentinel_common and all services"
	@echo "  frontend         Local Next.js dev server"
	@echo "  graph            Refresh the graphify code graph and its dashboard"

install:
	$(PIP) install -r requirements.txt
	$(PIP) install -e packages/sentinel_common

migrate:
	bash ./scripts/migrate-all.sh

seed:
	@if docker compose ps --status running --services 2>/dev/null | grep -qx auth-service; then \
	  docker compose exec -T auth-service python -m scripts.seed; \
	else \
	  cd services/auth-service && $(PYTHON) -m scripts.seed; \
	fi

test: test-common test-frontend

test-common:
	$(PYTHON) -m pytest packages/sentinel_common/tests -q

test-frontend:
	cd frontend && npm run typecheck && npm test

lint:
	$(PYTHON) -m compileall -q packages/sentinel_common/sentinel_common services/*/app

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f --tail=200

ps:
	docker compose ps

build:
	docker compose build

bootstrap:
	bash ./scripts/bootstrap.sh

frontend:
	cd frontend && npm install && npm run dev

graph:
	graphify update .
	$(PYTHON) scripts/graphify/build_graph_dashboard.py
