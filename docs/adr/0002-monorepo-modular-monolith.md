# ADR 0002: One repository, one backend process

- Status: Accepted
- Date: 2026-12-17

## Context

Sentinel has a React frontend, a Python API, a job pipeline (scan, propose fix,
verify), sample apps and a benchmark. It has one user, runs on one laptop and is
built by one developer at 12 to 15 hours a week.

## Options considered

1. **Separate repositories and services** (frontend, API, worker, queue).
   Realistic for a large team, but adds deployment, versioning and network
   failure modes that a single-user local tool does not have.
2. **Monorepo with a modular monolith.** One repository; one FastAPI process
   whose internal modules (API, scanner adapters, fix providers, verifier) have
   clear interfaces; a separate static frontend.

## Decision

Option 2. Layout:

```
backend/    FastAPI app (src/sentinel_api), tests
frontend/   React + TypeScript + Vite + Tailwind
samples/    Deliberately vulnerable sample apps (ADR 0001)
docs/       Architecture notes and ADRs
```

The backend uses an application factory (`create_app(settings)`) so tests build
an app with their own settings instead of patching globals. Background work will
run in an in-process job runner with job state persisted in SQLite, added when
the scan pipeline needs it.

## Consequences

- One `git clone`, one CI workflow, atomic changes across frontend and backend.
- Module boundaries are enforced by convention and review, not by the network.
  If a module ever needs to scale separately, its interface is the place to cut.
- No message broker or Redis: if the process dies mid-job, the persisted job
  table lets it resume or mark the job failed. Acceptable for one user.
