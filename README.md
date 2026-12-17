# sentinel-ai
Evidence-based AI security remediation platform that detects vulnerabilities, proposes fixes, and validates them through reproducible security testing.

> **Status: Milestone 3, evidence-based security fix verification.** Sentinel
> scans its bundled sample apps with [Bandit](https://bandit.readthedocs.io/),
> then verifies candidate fixes for a finding by reproducing the exploit on the
> original code, re-running it against the patch, running regression checks and
> rescanning. Candidate patches are hand-written reference fixtures;
> **model-generated fixes are not implemented yet**. See the [roadmap](#roadmap).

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
- **Security fix verification.** Pick a finding, choose a candidate patch,
  review its diff and run verification. Sentinel returns one of five verdicts
  (VERIFIED, REJECTED, REGRESSION, INCONCLUSIVE, ERROR) with the evidence
  behind it: which exploits reproduced on the original, which were blocked by
  the patch, which legitimate-use checks passed, and what the rescan found.
  A clean scan alone never produces VERIFIED: one bundled candidate silences
  Bandit while the injection still works, and Sentinel rejects it.
  [How verification works](docs/verification.md).

## What Sentinel will do

Next, Sentinel will ask a **local** model (via Ollama) for a fix to a finding
and grade it with the verifier that exists today. Generated code is untrusted,
so it will need a static allowlist and stronger isolation before it runs
([ADR 0008](docs/adr/0008-verification-execution-boundary.md)). A clean scanner
result is never presented as proof that code is secure.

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

## Verifying a fix

**In the browser:** scan *Notes app (vulnerable)*, then press **Verify a fix**
on a finding. Choose a candidate patch, read its diff and press **Run
verification**. A run takes under a second. Expected results:

| Case | Candidate | Verdict |
| --- | --- | --- |
| sqli-001 | Bound parameters with escaped LIKE pattern | VERIFIED |
| sqli-001 | Constant query template filled with str.replace | REJECTED (Bandit reports nothing; the exploit still works) |
| sqli-001 | Bound parameters with an equality match | REGRESSION |
| sqli-002 | Integer validation with bound parameters | VERIFIED |
| sqli-002 | Quote the id inside the SQL text | REJECTED |
| sqli-002 | Bound parameters without int validation | REGRESSION |

**From the command line** (same code path as the API, prints the JSON report):

```bash
make verify CASE=sqli-001 CANDIDATE=sqli-001-template-replace
make verify CASE=sqli-002 CANDIDATE=sqli-002-int-parameterized
```

### How verification works

1. The request names a sample, a case and a candidate by **id**. Payloads,
   code and paths are never accepted.
2. Bandit scans the original and the candidate; findings are compared by
   fingerprint and enclosing function.
3. The case's exploit checks and the app's legitimate-use checks run against
   the **original** code: the exploits must reproduce, or the result is
   INCONCLUSIVE.
4. The same checks run against the **candidate**: the exploits must be
   blocked and legitimate use must still work.
5. Ordered rules turn that evidence into a verdict
   ([ADR 0007](docs/adr/0007-evidence-based-verification-verdicts.md)).

Checks run in a separate Python process with copied code, temporary SQLite
databases, resource limits, timeouts, a minimal environment and an audit-hook
policy. That is **not a sandbox**; it is only used for trusted code bundled in
this repository ([ADR 0008](docs/adr/0008-verification-execution-boundary.md)).

Configuration is optional: copy `.env.example` to `backend/.env` to change
defaults. Never commit a real `.env` file.

## Checks

```bash
make lint    # ruff, mypy --strict, eslint, prettier, tsc
make test    # pytest (backend, sample exploit and verification tests) and vitest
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
| 2. Vulnerability detection | `notes-app` SQL injection sample with exploit tests; Bandit scan pipeline, API and dashboard | Done |
| 3. Fix verification | Candidate patches graded against reproduced exploits, regression checks and rescans (reference patches) | In review |
| 4. Local model fixes | Ollama-generated fixes, diff review, patch export | Planned |
| 5. More cases | Path traversal sample with Semgrep CE custom rules; persisted history (SQLite) | Planned |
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
- **No AI yet.** Candidate patches are six hand-written fixtures. Sentinel
  does not generate or apply fixes to any repository.
- **Verification is evidence, not proof.** Two exploit payloads per case and
  nine legitimate-use checks. Blocking them does not prove that no other input
  could exploit the code.
- **Verification executes code without a sandbox.** Only trusted, bundled
  fixtures are run, in a guarded child process (ADR 0008). The audit-hook
  policy catches mistakes; it is not a security boundary.
- **Scans and verifications are not stored.** Each returns a fresh id; there
  is no history.
- **Only bundled samples can be scanned**, by design (ADR 0001, ADR 0006).
- No authentication: the app is a single-user local tool and listens on
  `127.0.0.1` only.
- No end-to-end browser test in CI yet (planned). The UI was checked manually
  in a real browser against the real backend.
- No licence has been chosen yet, so default copyright applies.
