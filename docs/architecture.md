# Architecture

This document describes what exists **today** (Milestone 3). Planned
components are listed separately and marked as such. Decisions and their
trade-offs live in [`docs/adr/`](adr/README.md).

## What exists

```
Browser ──▶ Vite dev server 127.0.0.1:5173 ──/api/*──▶ FastAPI 127.0.0.1:8000
             (React + TS + Tailwind)        proxy       │
                                                        ├─ GET  /api/health
                                                        ├─ GET  /api/samples   (the allowlist)
                                                        ├─ POST /api/scans     {"sample_id": "..."}
                                                        ├─ GET  /api/security-cases?sample_id=...
                                                        └─ POST /api/verifications
                                                               {"sample_id", "case_id", "candidate_id"}
                                                              │
                                    ScanService ──────────────┘
                                      1. look up id in allowlist (samples.py)
                                      2. resolve + check directory (inside samples/, no symlinks)
                                      3. BanditScanner: python -I -m bandit … (subprocess, timeout)
                                      4. validate JSON report, reject paths outside the sample
                                      5. add evidence lines + curated guidance → ScanResult
                                      6. link each finding to its security case, if one exists

                                    VerificationService (docs/verification.md)
                                      1. look up case + candidate in the catalog
                                      2. static analysis: Bandit on original + candidate, compare
                                      3. checks on ORIGINAL in a child process (exploits must reproduce)
                                      4. checks on CANDIDATE in a child process (exploits must be blocked,
                                         legitimate use must still work)
                                      5. evidence → ordered verdict rules → VerificationReport
```

### Verification pipeline

| Step | Module | Notes |
| --- | --- | --- |
| Catalog | `verification/catalog.py` | Hard-coded cases (`sqli-001`, `sqli-002`), six bundled candidates, check ids per app. Ids only, never paths |
| Static comparison | `verification/static.py` | Reuses the Bandit adapter; matches findings by fingerprint and enclosing function |
| Execution | `verification/runner.py` (parent), `verification/harness.py` (child) | Copied code in a temporary workspace, `python -I -B`, minimal env, rlimits, per-check and per-run timeouts, audit-hook policy, size-capped JSON report. Not a sandbox (ADR 0008) |
| Evidence | `verification/evidence.py` | Missing results become `not_run`; unexpected or duplicate results are malformed |
| Verdict | `verification/verdict.py` | Pure, ordered rules (ADR 0007) |
| HTTP | `api/verifications.py`, `verification/models.py` | Every completed verification is HTTP 200 with a report; 404/422/429 for requests that cannot start |
| Checks | `samples/notes-app/verification/checks.py` | One definition of exploit and legitimate-use checks, shared with the sample's pytest suite |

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
| `exploitability` | Always `not_assessed`: scans never execute code |
| `verification_case_id` | Sentinel's case catalog, matched by file and enclosing function |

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
| `config.py` | `Settings` from `SENTINEL_*` env vars: samples dir, scan and verification timeouts, report size caps |
| `api/health.py` | `GET /api/health` liveness |
| `api/samples.py` | `GET /api/samples` |
| `api/scans.py` | `POST /api/scans` and error mapping |
| `api/verifications.py` | `GET /api/security-cases`, `POST /api/verifications` and error mapping |
| `samples.py` | Sample allowlist and safe directory resolution |
| `scanning/` | Scanner adapter, guidance, orchestration, models, CLI |
| `verification/` | Catalog, static comparison, runner and harness, evidence, verdict rules, service, models, CLI |

### Frontend (`frontend/src/`)

| Path | Responsibility |
| --- | --- |
| `api/types.ts` | `ApiClient` interface (`getHealth`, `listSamples`, `runScan`, `listSecurityCases`, `runVerification`) and types |
| `api/httpClient.ts` | `HttpApiClient`: fetch with timeouts and error mapping |
| `api/parse.ts` | Runtime validation of every response; only `http(s)` links accepted; a VERIFIED report without passing evidence is refused |
| `hooks/useSamples.ts`, `hooks/useScan.ts`, `hooks/useSecurityCases.ts`, `hooks/useVerification.ts` | Loading / result / error state with cancellation |
| `components/ScanWorkspace.tsx` | Sample selector, Scan button, loading, error and retry |
| `components/ScanResults.tsx` | Summary, "detected, not verified" notice, warnings, empty state |
| `components/FindingCard.tsx` | One finding: severity, CWE, file:line, rule, evidence, guidance, "Verify a fix" |
| `components/VerificationWorkspace.tsx` | Finding evidence, candidate selection, diff, run, loading and error states |
| `components/VerificationReportView.tsx` | Verdict, stage summary, per-check evidence, static comparison, limitations, run details |
| `test/fixtures/*.json` | Responses recorded from real local scans, used by tests |

### Samples (`samples/`)

`notes-app` has a `vulnerable/` and a `secure/` variant of the same data layer,
a `tests/` folder whose exploit tests prove the two seeded bugs are real, the
shared `verification/checks.py`, and six `candidates/`. Only `vulnerable/` and
`secure/` are scanned through `POST /api/scans`.

## Planned (not built yet)

Fix providers (`mock`, `replay`, `ollama`) returning structured region edits,
with a static allowlist before any generated patch executes and stronger
isolation for that execution; more sample apps and rules (path traversal with
Semgrep CE custom rules, then command injection and unsafe deserialization);
persisted scans and verifications (SQLite) when history is needed; the
benchmark; a GitHub Pages demo using a `RecordedApiClient`.

## How this prepares for AI-assisted remediation

A model-generated patch will enter the same pipeline as a bundled candidate:
a source tree that differs from the original in one function. The verifier
already rescans it, reproduces the exploit on the original, re-runs it on the
patch and runs the regression checks. What changes is trust: generated code is
untrusted, so it needs a static allowlist and stronger isolation before it
runs (ADR 0008).

## Security posture today

- Both servers listen on loopback only. The API only accepts `Host:
  127.0.0.1` or `localhost`, which blocks DNS rebinding.
- No CORS policy is needed (same-origin via the Vite proxy).
- Scans: see [ADR 0006](adr/0006-scan-trust-boundary.md). The scanner only
  parses code; scans never execute sample code.
- Verification: see [ADR 0008](adr/0008-verification-execution-boundary.md).
  The API **does execute** sample code here: the original sample and bundled
  candidate patches, in a separate Python process with copied files, temporary
  SQLite databases, resource limits, timeouts, a minimal environment and an
  audit-hook policy. It is not a sandbox and is only used for trusted code in
  this repository. Callers send ids, never code, payloads or paths.
- API responses never include absolute host paths; finding paths are relative
  to the sample.
- No authentication: single-user local tool. Revisit before anything listens
  beyond loopback.
- No secrets exist. gitleaks runs in pre-commit and CI.
