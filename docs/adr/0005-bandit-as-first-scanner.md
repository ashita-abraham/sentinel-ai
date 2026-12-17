# ADR 0005: Bandit as the first scanner, run as a guarded subprocess

- Status: Accepted
- Date: 2026-12-17

## Context

Milestone 2 needs real, reproducible vulnerability detection for Python sample
apps, starting with SQL injection (CWE-89). It must cost nothing, run offline on
an Apple Silicon Mac and in GitHub Actions, and never execute the scanned code.
The approved plan named two candidates: Bandit and Semgrep Community Edition.

## What we measured

Both were installed and run against `samples/notes-app` in a clean Python 3.13
environment on 2026-12-17.

| | Bandit 1.9.4 | Semgrep CE 1.189.0 |
| --- | --- | --- |
| Install | `pip`/`uv`, pure Python, about 6 MB with dependencies | `pip`/`uv`, bundles a native engine, about 350 MB |
| Rules available offline | Built-in checks, including B608 (SQL built with string formatting) | None. Registry rule packs download from semgrep.dev; offline use means writing our own rules |
| Network | None | Tried to reach semgrep.dev for a version check even for `--version`; needs `--metrics off --disable-version-check` |
| Result on vulnerable sample | Both seeded SQL injections found (B608, CWE-89) | Depends entirely on rule quality. A first hand-written taint rule flagged every `execute()` call in **both** variants |
| Result on secure sample | No findings | Same false positives as above |
| Severity / confidence | Both, per finding | Severity per rule; confidence only as optional rule metadata |
| Path traversal (CWE-22) | **No rule** | Possible with custom rules |

## Decision

Use Bandit alone for Milestone 2, enabling only rule **B608**.

- It detects the seeded bugs with no rule authoring, reports severity,
  confidence and CWE per finding, and is small enough that `pip-audit` in CI
  covers it like any other dependency.
- Only B608 is enabled because every enabled rule must have a sample case that
  proves it fires and a secure counterpart that proves it stays quiet. More
  rules come with more samples.
- Bandit runs as a **subprocess** (`python -I -m bandit`), not imported. Its
  CLI and JSON report are its stable interface; its internals are not. A
  subprocess also gives a hard timeout and isolates scanner crashes.

Semgrep is deferred, not rejected: the path-traversal sample (`files-fastapi`)
needs it, because Bandit has no CWE-22 rule. When it arrives it will plug into
the same `Scanner` protocol and use our own rules with metrics and version
checks off. Rules from the Semgrep Registry carry their own licence terms and
need a network fetch, so we will write our own.

## Consequences

- Bandit's B608 is a pattern check, not data-flow analysis. It flags SQL built
  with formatting even when the inserted value is a safe constant (for example
  an allowlisted `ORDER BY` column). We observed this: a column name checked
  against an allowlist is still reported. The UI therefore labels findings
  "detected, not verified".
- B608 reports `confidence: LOW` when the query is built in a variable and
  passed to `execute()` later, and `MEDIUM` when the f-string is written
  inside the `execute()` call. We report Bandit's values unchanged.
- Remediation text is not something Bandit provides. Sentinel adds curated,
  static guidance per rule (`scanning/guidance.py`), clearly separated from
  scanner output in the API.
