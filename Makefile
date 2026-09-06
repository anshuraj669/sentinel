# Sentinel — developer commands.
#
#   make dev backend     (or: make dev-backend)   FastAPI scanning engine
#   make dev frontend    (or: make dev-frontend)  Laravel web app
#   make dev                                      both, side by side
#
# Run `make help` for the full list.

BACKEND_DIR  := backend
FRONTEND_DIR := frontend-laravel

BACKEND_PORT  ?= 8000
FRONTEND_PORT ?= 8090
HOST          ?= 127.0.0.1

VENV   := $(BACKEND_DIR)/.venv
PY     := $(VENV)/bin/python
PIP    := $(VENV)/bin/pip
PYTHON ?= python3

# Touched once the venv is fully installed, so `make dev backend` re-installs
# only when the dependency files actually change.
STAMP  := $(VENV)/.install-stamp

.DEFAULT_GOAL := help

.PHONY: help dev backend frontend dev-backend dev-frontend \
        setup setup-backend setup-frontend test test-backend test-frontend \
        clean clean-backend

## ---------------------------------------------------------------- help

help:
	@echo "Sentinel — make targets"
	@echo
	@echo "  make dev backend     start the FastAPI scanning engine on :$(BACKEND_PORT) (reload)"
	@echo "  make dev frontend    start the Laravel web app on :$(FRONTEND_PORT)"
	@echo "  make dev             start both, side by side"
	@echo
	@echo "  make setup           install backend + frontend dependencies"
	@echo "  make test            run the whole test suite"
	@echo "  make clean           remove the backend virtualenv"
	@echo
	@echo "Override ports:  make dev backend BACKEND_PORT=9000"

## ---------------------------------------------------------------- dev

# `make dev backend` / `make dev frontend` run `dev` as a no-op modifier and
# then the named service. Plain `make dev` starts both.
ifeq ($(filter backend frontend,$(MAKECMDGOALS)),)
dev:
	@echo "Starting backend on http://$(HOST):$(BACKEND_PORT) and frontend on http://$(HOST):$(FRONTEND_PORT)"
	@echo "Press Ctrl-C to stop both."
	@trap 'kill 0' INT TERM EXIT; \
	$(MAKE) --no-print-directory backend & \
	$(MAKE) --no-print-directory frontend & \
	wait
else
dev: ;	@:
endif

backend dev-backend: $(STAMP)
	@echo "==> Sentinel scanning engine  http://$(HOST):$(BACKEND_PORT)/docs"
	cd $(BACKEND_DIR) && ../$(VENV)/bin/uvicorn sentinel.api.main:app \
		--reload --host $(HOST) --port $(BACKEND_PORT)

frontend dev-frontend: $(FRONTEND_DIR)/vendor $(FRONTEND_DIR)/.env
	@echo "==> Sentinel web app  http://$(HOST):$(FRONTEND_PORT)"
	cd $(FRONTEND_DIR) && php artisan serve --host $(HOST) --port $(FRONTEND_PORT)

## ---------------------------------------------------------------- setup

setup: setup-backend setup-frontend

setup-backend: $(STAMP)

# The venv is built on demand, so `make dev backend` works on a fresh clone.
# A virtualenv hardcodes its own absolute path and cannot be moved, so if the
# project directory was relocated we throw the stale one away and rebuild.
$(STAMP): $(BACKEND_DIR)/pyproject.toml $(BACKEND_DIR)/requirements.txt
	@if [ -d $(VENV) ] && ! grep -qF '$(abspath $(VENV))' $(VENV)/pyvenv.cfg 2>/dev/null; then \
		echo "==> $(VENV) belongs to a different path (project moved) — rebuilding"; \
		rm -rf $(VENV); \
	fi
	@test -d $(VENV) || { echo "==> Creating $(VENV)"; $(PYTHON) -m venv $(VENV); }
	$(PIP) install --upgrade pip
	$(PIP) install -r $(BACKEND_DIR)/requirements.txt
	cd $(BACKEND_DIR) && ../$(VENV)/bin/pip install -e ".[dev]"
	@touch $@

setup-frontend: $(FRONTEND_DIR)/vendor $(FRONTEND_DIR)/.env

$(FRONTEND_DIR)/vendor: $(FRONTEND_DIR)/composer.json
	cd $(FRONTEND_DIR) && composer install
	@touch $(FRONTEND_DIR)/vendor

$(FRONTEND_DIR)/.env:
	cd $(FRONTEND_DIR) && cp .env.example .env && php artisan key:generate
	@echo "==> Created $(FRONTEND_DIR)/.env — set your DB_* values, then run: make migrate"

.PHONY: migrate
migrate: $(FRONTEND_DIR)/vendor $(FRONTEND_DIR)/.env
	cd $(FRONTEND_DIR) && php artisan migrate --seed

## ---------------------------------------------------------------- test

test: test-backend test-frontend

test-backend: $(STAMP)
	cd $(BACKEND_DIR) && ../$(VENV)/bin/python -m pytest

test-frontend: $(FRONTEND_DIR)/vendor
	cd $(FRONTEND_DIR) && php artisan test

## ---------------------------------------------------------------- clean

clean: clean-backend

clean-backend:
	rm -rf $(VENV) $(BACKEND_DIR)/.pytest_cache
