# Architecture

This document describes what exists **today** (Milestone 2). Planned
components are listed separately and marked as such. Decisions and their
trade-offs live in [`docs/adr/`](adr/README.md).

## What exists

```
Browser ──▶ Vite dev server 127.0.0.1:5173 ──/api/*──▶ FastAPI 127.0.0.1:8000
             (React + TS + Tailwind)        proxy       │
                                                        ├─ GET  /api/health
                                                        ├─ GET  /api/samples   (the allowlist)
                                                        └─ POST /api/scans     {"sample_id": "..."}
                                                              │
                                    ScanService ──────────────┘
                                      1. look up id in allowlist (samples.py)
                                      2. resolve + check directory (inside samples/, no symlinks)
                                      3. BanditScanner: python -I -m bandit … (subprocess, timeout)
                                      4. validate JSON report, reject paths outside the sample
                                      5. add evidence lines + curated guidance → ScanResult
```

### Scan pipeline

| Step | Module | Notes |
| --- | --- | --- |
| Allowlist | `samples.py` | Hard-coded `SAMPLES`. The API never accepts a path |
| Directory checks | `samples.resolve_sample_dir` | Must resolve inside `samples/`; no symlinks; at most 500 files / 5 MB |
| Scanner | `scanning/bandit.py` | Bandit CLI as a subprocess: argv list, no shell, isolated Python, minimal env, own `--ini`, `--ignore-nosec`, `--tests B608`, timeout, report size cap |
| Report parsing | `scanning/bandit.parse_report` | Pydantic validation of Bandit's JSON; any unexpected shape or out-of-tree path fails the scan |
| Enrichment | `scanning/service.py` | Reads ±2 lines of context as evidence, adds `guidance.py` text, computes a stable finding fingerprint |
| Guidance | `scanning/guidance.py` | Curated explanation and remediation per rule id. Static text, not model output |
| HTTP | `api/scans.py`, `api/samples.py` | Pydantic request/response models; structured error bodies with stable codes |

Provenance of each field in a finding:

| Field | Source |
| --- | --- |
| `rule`, `severity`, `confidence`, `location`, `scanner_message`, `category.cwe_id` | Bandit |
| `evidence` | The scanned source file, read by Sentinel |
| `category.name`, `explanation`, `remediation` | Sentinel's curated guidance for that rule |
| `exploitability` | Always `not_assessed` in this milestone |

A scan of a sample with the same command-line path is available for scripts
and debugging: `uv run python -m sentinel_api.scanning notes-app-vulnerable`.

### API errors

Failed scans return `{"error": {"scan_id", "status": "failed", "code", "message"}}`:

| HTTP | `code` | When |
| --- | --- | --- |
| 404 | `unknown_sample` | Id matches the pattern but is not allowlisted |
| 422 | (FastAPI validation body) | Id is not a slug, extra fields, wrong types |
| 429 | `scanner_busy` | Another scan is running |
| 500 | `sample_unavailable` | Sample directory missing or failed safety checks |
| 502 | `scanner_failed` / `scanner_output_invalid` | Bandit crashed, or its report failed validation |
| 504 | `scanner_timeout` | Bandit exceeded `SENTINEL_SCAN_TIMEOUT_SECONDS` |

### Backend (`backend/src/sentinel_api/`)

| Module | Responsibility |
| --- | --- |
| `main.py` | `create_app(settings)` factory: trusted-host check, routers under `/api`, builds the `ScanService` |
| `config.py` | `Settings` from `SENTINEL_*` env vars: samples dir, scan timeout, report size cap |
| `api/health.py` | `GET /api/health` liveness |
| `api/samples.py` | `GET /api/samples` |
| `api/scans.py` | `POST /api/scans` and error mapping |
| `samples.py` | Sample allowlist and safe directory resolution |
| `scanning/` | Scanner adapter, guidance, orchestration, models, CLI |

### Frontend (`frontend/src/`)

| Path | Responsibility |
| --- | --- |
| `api/types.ts` | `ApiClient` interface (`getHealth`, `listSamples`, `runScan`) and types |
| `api/httpClient.ts` | `HttpApiClient`: fetch with timeouts and error mapping |
| `api/parse.ts` | Runtime validation of every response; only `http(s)` links accepted |
| `hooks/useSamples.ts`, `hooks/useScan.ts` | Loading / result / error state with cancellation |
| `components/ScanWorkspace.tsx` | Sample selector, Scan button, loading, error and retry |
| `components/ScanResults.tsx` | Summary, "detected, not verified" notice, warnings, empty state |
| `components/FindingCard.tsx` | One finding: severity, CWE, file:line, rule, evidence, guidance |
| `test/fixtures/*.json` | Responses recorded from real local scans, used by tests |

### Samples (`samples/`)

`notes-app` has a `vulnerable/` and a `secure/` variant of the same data layer
and a `tests/` folder whose exploit tests prove the two seeded bugs are real.
Only `vulnerable/` and `secure/` are scanned; tests are not.

## Planned (not built yet)

In roadmap order: more sample apps and rules (path traversal with Semgrep CE
custom rules, then command injection and unsafe deserialization); SQLite +
SQLAlchemy + Alembic with persisted scans and jobs; fix providers (`mock`,
`replay`, `ollama`) returning structured region edits; the verifier running
checks C1 to C6 (exploits, regression tests, rescans); the review UI; the
benchmark; a GitHub Pages demo using a `RecordedApiClient`.

## How this prepares for AI-assisted remediation

A future fix request needs exactly what a finding now carries: a stable id,
rule, file, line range, the flagged code and its context. The verifier will
reuse the same scanner adapter to rescan a patched copy (check C1/C2) and the
sample's exploit tests to check the fix actually blocks the attack.

## Security posture today

- Both servers listen on loopback only. The API only accepts `Host:
  127.0.0.1` or `localhost`, which blocks DNS rebinding.
- No CORS policy is needed (same-origin via the Vite proxy).
- Scans: see [ADR 0006](adr/0006-scan-trust-boundary.md). The scanner only
  parses code; **no sample code is executed** by the API. The sample tests in
  `samples/notes-app/tests` do import the sample's data layer and run it
  against an in-memory SQLite database during `pytest`; that is our own code
  and opens no port.
- API responses never include absolute host paths; finding paths are relative
  to the sample.
- No authentication: single-user local tool. Revisit before anything listens
  beyond loopback.
- No secrets exist. gitleaks runs in pre-commit and CI.
