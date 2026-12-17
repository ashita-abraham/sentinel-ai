# ADR 0004: Tooling, dependency management and supply-chain controls

- Status: Accepted
- Date: 2026-12-17

## Decision

| Concern | Choice | Why |
| --- | --- | --- |
| Python packages | `uv` with a committed `uv.lock` | Fast, reproducible installs; one tool for venv, Python version and lockfile |
| Node packages | `pnpm` with a committed `pnpm-lock.yaml` | Strict dependency tree; does not run dependency install scripts unless allowed |
| Python lint/format | `ruff` (incl. its `S` bandit-style security rules) | One fast tool replaces flake8, isort, black |
| Python types | `mypy --strict` | Catches contract drift between modules |
| TS lint/format | ESLint (`typescript-eslint` strict, type-checked) + Prettier | Standard, well understood |
| Tests | pytest + FastAPI `TestClient`; Vitest + React Testing Library | Fast, no browser or running server needed |
| Secrets | gitleaks in pre-commit and in CI over full git history | The repo is public from day one |
| Vulnerable deps | `pip-audit` and `pnpm audit --prod` in CI | Free, uses public advisory databases |
| CI | GitHub Actions, `contents: read` only, actions pinned to commit SHAs | Free for public repos; least privilege; tags can be moved, SHAs cannot |

## Deliberately not added yet

- **Playwright end-to-end test in CI.** Planned (one smoke test). For now the
  frontend-to-backend path was verified manually in a real browser; unit and
  component tests cover both sides.
- **Bandit and Semgrep.** They arrive with the scanner work, where they are
  product features rather than lint.
- **Docker / Docker Compose.** Two local processes and no database server do
  not need containers yet.
- **TypeScript 7.** Released, but `typescript-eslint` does not support it yet,
  so the frontend pins TypeScript 6.0.
