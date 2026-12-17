# Architecture

This document describes what exists **today**. Planned components are listed
separately and marked as such. Decisions and their trade-offs live in
[`docs/adr/`](adr/README.md).

## What exists (Milestone 1: foundation)

```
Browser ──▶ Vite dev server 127.0.0.1:5173 ──/api/*──▶ FastAPI 127.0.0.1:8000
             (React + TS + Tailwind)        proxy         GET /api/health
```

### Backend (`backend/src/sentinel_api/`)

| Module | Responsibility |
| --- | --- |
| `main.py` | `create_app(settings)` factory: builds the FastAPI app, adds the trusted-host check, mounts routers under `/api`, toggles docs |
| `config.py` | `Settings` from `SENTINEL_*` environment variables, validated by Pydantic; safe defaults, no secrets |
| `api/health.py` | `GET /api/health`: liveness check with a typed response model; does no I/O |

Interactive API docs are at `http://127.0.0.1:8000/api/docs` (disable with
`SENTINEL_ENABLE_DOCS=false`).

### Frontend (`frontend/src/`)

| Path | Responsibility |
| --- | --- |
| `api/types.ts` | `ApiClient` interface and response types: the only seam between UI and data |
| `api/httpClient.ts` | `HttpApiClient`: `fetch` with timeout, error mapping and runtime response validation |
| `hooks/useHealth.ts` | Loading / ok / error state for the health check, with cancellation |
| `components/StatusPanel.tsx` | Shows backend status and a Recheck button |
| `App.tsx` | Page shell; receives an `ApiClient` so tests can inject a fake |

## Planned (not built yet)

In roadmap order: sample apps in `samples/`; scanner adapters (Semgrep CE,
Bandit) producing a common `Finding` model; SQLite + SQLAlchemy + Alembic with a
persisted job table; fix providers (`mock`, `replay`, `ollama`) returning
structured region edits; the verifier running checks C1 to C6; the review UI;
the benchmark; a GitHub Pages demo using a `RecordedApiClient`.

## Security posture today

- Both servers listen on loopback only; nothing is reachable from the network.
- No CORS policy is needed or configured (same-origin via proxy).
- The API only accepts `Host: 127.0.0.1` or `localhost` (FastAPI's
  `TrustedHostMiddleware`). This blocks DNS rebinding, where a malicious web
  page points its own domain at 127.0.0.1 to reach a loopback-only service from
  the user's browser. Vite applies the same kind of host check to the UI.
- No authentication: acceptable for a single-user local tool with no data yet.
  Revisit before anything listens beyond loopback.
- No secrets exist. `.env` files are git-ignored; only `.env.example` is
  committed. gitleaks runs in pre-commit and CI.
- No user-supplied or repository code is executed anywhere.
