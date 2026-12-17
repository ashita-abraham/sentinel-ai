# Developer shortcuts. Each target is a thin wrapper so the underlying
# commands stay visible and can be run by hand.
.PHONY: install dev-backend dev-frontend lint format test check scan verify

install:  ## Install backend and frontend dependencies
	cd backend && uv sync
	cd frontend && pnpm install --frozen-lockfile

dev-backend:  ## API on http://127.0.0.1:8000 (loopback only)
	cd backend && uv run uvicorn sentinel_api.main:app --reload --host 127.0.0.1 --port 8000

dev-frontend:  ## UI on http://127.0.0.1:5173, proxies /api to the backend
	cd frontend && pnpm dev

lint:  ## Linters, formatters (check mode) and type checkers
	cd backend && uv run ruff check . && uv run ruff format --check . && uv run mypy
	cd frontend && pnpm lint && pnpm format:check && pnpm typecheck

format:  ## Apply formatters
	cd backend && uv run ruff format . && uv run ruff check --fix .
	cd frontend && pnpm format

test:  ## Unit and API tests
	cd backend && uv run pytest
	cd frontend && pnpm test

check: lint test  ## Everything CI runs except the audit and secret scan
	cd frontend && pnpm build

scan:  ## Scan a sample from the command line, e.g. make scan SAMPLE=notes-app-secure
	cd backend && uv run python -m sentinel_api.scanning $(or $(SAMPLE),notes-app-vulnerable)

verify:  ## Verify a bundled candidate patch, e.g. make verify CASE=sqli-001 CANDIDATE=sqli-001-parameterized
	cd backend && uv run python -m sentinel_api.verification $(or $(CASE),sqli-001) $(or $(CANDIDATE),sqli-001-parameterized)
