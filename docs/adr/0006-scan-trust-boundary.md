# ADR 0006: Scan only allowlisted samples, synchronously, with no stored history

- Status: Accepted
- Date: 2026-12-17

## Context

`POST /api/scans` makes the backend start a scanner process over files on the
developer's laptop. A careless design turns that into "read any file" or "run
any command". The milestone also needs a scan id and status without adding a
job queue or database before they are needed.

## Decision

1. **The API takes a sample id, never a path or URL.** Ids are checked
   against a regex (`^[a-z0-9][a-z0-9-]{0,63}$`) and then looked up in a
   hard-coded allowlist (`sentinel_api/samples.py`). The directory comes from
   the allowlist, so path traversal is impossible by construction, not
   filtered. Before scanning, the resolved directory must sit inside
   `samples/`, contain no symlinks and stay under size limits.
2. **The scanner subprocess is constrained:** argv list with no shell, Python
   isolated mode, an environment with only `PATH` and locale, our own empty
   Bandit config (a `.bandit` file in the scanned tree is ignored),
   `--ignore-nosec` (scanned code cannot hide findings), a timeout that kills
   the process (60 s by default), and a size cap on the report file. Every
   path in the report must resolve inside the scanned directory or the whole
   report is rejected.
3. **Scans run synchronously** in FastAPI's worker thread pool, one at a time.
   A second concurrent request gets HTTP 429. A Bandit run over a sample takes
   about 0.2 s, so a queue would add complexity with no visible benefit.
4. **Results are not persisted yet.** Each scan returns a fresh UUID. History,
   and the SQLite job table described in ADR 0002, arrive with the verifier,
   which needs long-running jobs.
5. **Errors never expose host paths.** Responses carry a stable error code
   (`unknown_sample`, `scanner_timeout`, ...) and a curated message; scanner
   stderr goes to the server log only.

## Consequences

- Sentinel cannot scan a user's own repository. That is intended for v1
  (ADR 0001).
- No resource limits beyond the timeout: Bandit only parses our own small
  samples. `setrlimit`-style memory limits are not reliable on macOS and are
  left for the verifier, which will execute code.
- If scans ever become slow, the synchronous endpoint is the part to replace,
  with a job id returned immediately and the result polled.
