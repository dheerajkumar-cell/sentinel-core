.PHONY: help install common-install auth-install gateway-install migrate seed test lint \
	up down logs ps build bootstrap frontend

PYTHON ?= python3
PIP ?= pip3

help:
	@echo "Sentinel Core targets:"
	@echo "  install          Install common + auth + gateway deps"
	@echo "  common-install   Install sentinel_common (editable)"
	@echo "  auth-install     Install auth-service requirements"
	@echo "  gateway-install  Install api-gateway requirements"
	@echo "  migrate          Run auth-service Alembic migrations"
	@echo "  seed             Seed roles and default admin user"
	@echo "  test             Run sentinel_common unit tests"
	@echo "  lint             Syntax-check Python packages"
	@echo "  up / down / logs Docker compose helpers"

install: common-install auth-install gateway-install

common-install:
	$(PIP) install -e packages/sentinel_common

auth-install:
	$(PIP) install -r services/auth-service/requirements.txt
	$(PIP) install -e packages/sentinel_common

gateway-install:
	$(PIP) install -r services/api-gateway/requirements.txt
	$(PIP) install -e packages/sentinel_common

migrate:
	bash ./scripts/migrate-all.sh

seed:
	@if docker compose ps --status running --services 2>/dev/null | grep -qx auth-service; then \
	  docker compose exec -T auth-service python -m scripts.seed; \
	else \
	  cd services/auth-service && $(PYTHON) -m scripts.seed; \
	fi

test:
	$(PYTHON) -m pytest packages/sentinel_common/tests -v

lint:
	$(PYTHON) -m compileall packages/sentinel_common/sentinel_common services/auth-service/app services/api-gateway/app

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
	@if [ -f ./scripts/bootstrap.sh ]; then bash ./scripts/bootstrap.sh; else echo "scripts/bootstrap.sh not found"; fi

frontend:
	@if [ -d frontend ]; then cd frontend && npm install && npm run dev; else echo "frontend/ not present"; fi
