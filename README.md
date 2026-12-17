# sentinel-ai
Evidence-based AI security remediation platform that detects vulnerabilities, proposes fixes, and validates them through reproducible security testing.

> **Status: Milestone 2, static vulnerability detection.** Sentinel scans its
> bundled sample apps with [Bandit](https://bandit.readthedocs.io/) and shows
> each finding with evidence and remediation guidance. AI-proposed fixes and
> exploit-based verification are **not implemented yet**. See the
> [roadmap](#roadmap).

## What works today

- **Real scans, not canned results.** `POST /api/scans` runs Bandit over an
  allowlisted sample app and returns every finding with scanner, rule, CWE,
  severity, confidence, file, line, the flagged code with context, and
  remediation guidance.
- **A deliberately vulnerable sample with ground truth.**
  [`samples/notes-app`](samples/notes-app/README.md) has two seeded SQL
  injection bugs and a fixed counterpart. Tests prove the injection payloads
  work against the vulnerable code and fail against the fixed code, and that
  Bandit flags exactly the two seeded lines and nothing in the fixed variant.
- **A dashboard** to pick a sample, run a scan, and read the findings, with
  loading, error and empty states. Findings are labelled "detected, not
  verified": static analysis matches a pattern, it does not prove an exploit.

## What Sentinel will do

Next, Sentinel will ask a **local** model (via Ollama) for a fix to a finding
and then grade that fix: does it stop held-out exploits, keep regression tests
passing and avoid breaking legitimate use? A clean scanner result is never
presented as proof that code is secure.

v1 analyzes only the sample apps in `samples/`, never arbitrary repositories.
[ADR 0001](docs/adr/0001-controlled-sample-apps.md) explains why.

## Repository layout

```
backend/    FastAPI service (Python 3.13, uv)
frontend/   React + TypeScript + Vite + Tailwind (pnpm)
samples/    Deliberately vulnerable sample apps (never deployed or served)
docs/       Architecture notes and Architecture Decision Records
.github/    CI workflow
```

## Prerequisites (macOS)

| Tool | Version | Install |
| --- | --- | --- |
| uv | 0.11+ | `brew install uv` |
| Node.js | 22+ | `brew install node@22` |
| pnpm | 10 | `corepack enable` (uses the version pinned in `frontend/package.json`) |
| make | any | Ships with the Xcode Command Line Tools |

uv installs Python 3.13 automatically if it is missing. Everything here is free
and runs locally; no accounts, API keys or cloud services are needed.

## Getting started

```bash
git clone https://github.com/ashita-abraham/sentinel-ai.git
cd sentinel-ai
make install
```

Then, in two terminals:

```bash
make dev-backend    # API on http://127.0.0.1:8000
make dev-frontend   # UI on  http://127.0.0.1:5173
```

Open http://127.0.0.1:5173. The **System status** panel should read
**Backend connected**. API docs are at http://127.0.0.1:8000/api/docs.

Bandit is installed by `make install` as a normal Python dependency; nothing
else is needed.

## Running a security scan

**In the browser:** choose *Notes app (vulnerable)* and press **Scan**. You
should see two medium-severity SQL injection findings in
`notes_app/store.py`. Choose *Notes app (secure)* and scan again: no findings.

**From the command line** (same code path as the API):

```bash
make scan SAMPLE=notes-app-vulnerable
make scan SAMPLE=notes-app-secure
```

**Through the API:**

```bash
curl -s http://127.0.0.1:8000/api/samples
curl -s -X POST http://127.0.0.1:8000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"sample_id": "notes-app-vulnerable"}'
```

### How the scanner works

1. The API receives a sample **id** and looks it up in a hard-coded allowlist.
   It never accepts a path or URL, so `../../etc/passwd` or a GitHub URL is
   rejected before anything runs.
2. The sample's directory is checked: inside `samples/`, no symlinks, size
   limits.
3. Bandit runs as a subprocess with an argv list (no shell), isolated Python
   mode, a minimal environment, our own config, `# nosec` comments ignored,
   only rule **B608** (SQL built with string formatting) enabled, and a 60 s
   timeout. Bandit parses the code; the sample is never executed.
4. Bandit's JSON report is validated. Any unexpected shape, or a file path
   outside the sample, fails the scan instead of showing partial results.
5. Each finding gets the flagged lines with context from the source file and
   Sentinel's curated explanation and remediation for that rule.

Why Bandit and not Semgrep (yet), with measurements:
[ADR 0005](docs/adr/0005-bandit-as-first-scanner.md). Security boundaries:
[ADR 0006](docs/adr/0006-scan-trust-boundary.md).

Configuration is optional: copy `.env.example` to `backend/.env` to change
defaults. Never commit a real `.env` file.

## Checks

```bash
make lint    # ruff, mypy --strict, eslint, prettier, tsc
make test    # pytest (backend + sample exploit tests) and vitest
make check   # lint + test + production frontend build
```

CI runs the same checks on every pull request, plus `pip-audit`,
`pnpm audit` and a gitleaks secret scan of the full git history.

Optional but recommended, to block secrets before they are committed:

```bash
uv tool install pre-commit
pre-commit install
```

## Architecture

- [Architecture overview](docs/architecture.md): what exists today
- [Architecture Decision Records](docs/adr/README.md): why it is built this way

## Roadmap

| Milestone | Outcome | Status |
| --- | --- | --- |
| 1. Foundation | Backend, frontend, tests, CI | Done |
| 2. Vulnerability detection | `notes-app` SQL injection sample with exploit tests; Bandit scan pipeline, API and dashboard | In review |
| 3. More cases | Path traversal sample with Semgrep CE custom rules; persisted scan history (SQLite) | Planned |
| 4. Verifier | Fixes graded against exploits, tests and rescans (mock fixes) | Planned |
| 5. Local model fixes | Ollama-generated fixes, diff review, patch export | Planned |
| 6. Benchmark and demo | Measured results, GitHub Pages demo with recorded runs | Planned |

## Known limitations

- **One vulnerability class.** Only SQL injection (Bandit B608) is enabled.
  Bandit has no path-traversal rule; that needs Semgrep custom rules (planned).
- **Pattern matching, not data flow.** B608 flags SQL built with string
  formatting even when the inserted value is a safe constant, and misses SQL
  injection that does not involve string formatting in Python (for example a
  query string passed in from elsewhere). Results are "detected", never
  "verified exploitable".
- **Severity and confidence are Bandit's own ratings**, reported unchanged.
  Bandit rates both seeded bugs as medium severity, low confidence.
- **No AI and no fix verification yet.** Sentinel does not propose or apply
  fixes in this milestone.
- **Scans are not stored.** Each scan returns a fresh id; there is no history.
- **Only bundled samples can be scanned**, by design (ADR 0001, ADR 0006).
- No authentication: the app is a single-user local tool and listens on
  `127.0.0.1` only.
- No end-to-end browser test in CI yet (planned). The UI was checked manually
  in a real browser against the real backend.
- No licence has been chosen yet, so default copyright applies.
