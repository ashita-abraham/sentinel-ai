# sentinel-ai
Evidence-based AI security remediation platform that detects vulnerabilities, proposes fixes, and validates them through reproducible security testing.

> **Status: early development (Milestone 1, project foundation).** What runs
> today is the application skeleton: a FastAPI backend, a React frontend that
> talks to it, tests, linting and CI. Scanning, AI fixes and verification are
> **not implemented yet**. See the [roadmap](#roadmap).

## What Sentinel will do

Sentinel scans small, deliberately vulnerable Python web apps, shows each
finding with its evidence, asks a **local** model (via Ollama) for a fix, and
then grades that fix: does it stop held-out exploits, keep regression tests
passing and avoid breaking legitimate use? A clean scanner result is never
presented as proof that code is secure.

v1 analyzes only the sample apps in `samples/`, never arbitrary repositories.
[ADR 0001](docs/adr/0001-controlled-sample-apps.md) explains why.

## Repository layout

```
backend/    FastAPI service (Python 3.13, uv)
frontend/   React + TypeScript + Vite + Tailwind (pnpm)
samples/    Deliberately vulnerable sample apps (empty for now)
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
**Backend connected**. Stop the backend and press **Recheck** to see the error
state. API docs are at http://127.0.0.1:8000/api/docs.

Configuration is optional: copy `.env.example` to `backend/.env` to change
defaults. Never commit a real `.env` file.

## Checks

```bash
make lint    # ruff, mypy --strict, eslint, prettier, tsc
make test    # pytest and vitest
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
| 1. Foundation | Backend, frontend, tests, CI | In progress |
| 2. First sample app | `notes-flask` with a SQL injection case and a proven exploit | Planned |
| 3. Scan to findings | Semgrep + Bandit findings with code evidence in the UI | Planned |
| 4. Verifier | Fixes graded against exploits, tests and probes (mock fixes) | Planned |
| 5. Local model fixes | Ollama-generated fixes, diff review, patch export | Planned |
| 6. Benchmark and demo | Measured results, GitHub Pages demo with recorded runs | Planned |

## Known limitations

- No scanning, AI or verification features yet.
- No authentication: the app is a single-user local tool and listens on
  `127.0.0.1` only.
- No end-to-end browser test in CI yet (planned).
- No licence has been chosen yet, so default copyright applies.
