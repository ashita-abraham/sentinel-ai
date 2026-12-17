# How security fix verification works

This document explains the verification engine added in Milestone 3: what it
proves, how it decides, and where each piece lives. Decisions and trade-offs
are in [ADR 0007](adr/0007-evidence-based-verification-verdicts.md) (verdict
rules) and [ADR 0008](adr/0008-verification-execution-boundary.md) (execution
boundary).

## The question it answers

Given a scanner finding in a sample app and a candidate patch, does the patch:

1. address the known vulnerability,
2. stop the previously demonstrated exploit,
3. keep legitimate behaviour working,
4. pass the regression checks, and
5. avoid new detectable problems?

Each item maps to separate evidence in the report, so the five concepts below
never blur together.

| Concept | What it means here | Where it shows in the report |
| --- | --- | --- |
| Static detection | Bandit B608 matched a code pattern | `finding`, `static_analysis.original_findings` |
| Reproduced exploitability | The exploit payloads changed the SQL operation in the **original** code | `baseline` stage, exploit checks `violated` |
| Patch validation | The same payloads no longer change the operation in the **candidate** | `security` stage, exploit checks `held` |
| Regression testing | Legitimate use of the whole app still works on the candidate | `regression` stage |
| Verified remediation | All of the above, plus no remaining or new scanner finding | `verdict: VERIFIED` |

## Flow

```
POST /api/verifications {"sample_id", "case_id", "candidate_id"}
  │
  ├─ catalog lookup (ids only; unknown → 404)          verification/catalog.py
  ├─ resolve fixtures (inside samples/, no symlinks)   samples.py
  │
  ├─ static analysis: Bandit on original + candidate    verification/static.py
  │     compare fingerprints → original / remaining / introduced / unrelated
  │
  ├─ temporary workspace
  │     ├─ run "original":  exploit checks (must reproduce) + functional checks
  │     └─ run "candidate": exploit checks (must be blocked) + functional checks
  │        each run: python -I -B -m sentinel_api.verification.harness
  │        (copied code, fresh SQLite files, rlimits, timers, audit-hook policy)
  │     workspace deleted                               verification/runner.py, harness.py
  │
  ├─ evidence: validate reports, group into stages     verification/evidence.py
  ├─ verdict: ordered rules                             verification/verdict.py
  └─ VerificationReport (Pydantic)                      verification/models.py, api/verifications.py
```

`verification/service.py` orchestrates these steps. Every module except the
service and API router is testable in isolation; the verdict rules are a pure
function.

## Checks

All checks live in [`samples/notes-app/verification/checks.py`](../samples/notes-app/verification/checks.py),
with fixed seed data (alice has two notes, bob has one) and fixed payloads.

| Case | Exploit checks (payload) | What "held" means |
| --- | --- | --- |
| `sqli-001` search | `' OR 1=1 --` and `' UNION SELECT … WHERE owner = 'bob' --` | Search as alice returns only alice's notes and raises no SQL error |
| `sqli-002` delete | `0 OR 1=1` and `0' OR '1'='1` | Delete as alice deletes nothing and raises no SQL error |

Nine functional checks cover search (match, case-insensitivity, empty term,
owner isolation, newly added notes) and delete (named note only, other
owner's note untouched, missing id, search after delete). Every candidate is
run against all nine, whichever function it patches.

The sample's own test suite
([`test_security_cases.py`](../samples/notes-app/tests/test_security_cases.py))
runs the same checks in-process: legitimate behaviour on both variants (A),
exploits succeed on `vulnerable/` (B), exploits fail on `secure/` (C), and all
legitimate behaviour holds on `secure/` (D).

## Bundled candidate patches

Each candidate is a full copy of `notes-app/vulnerable` with one function
changed, in [`samples/notes-app/candidates/`](../samples/notes-app/candidates/README.md).
They are hand-written; some are deliberately wrong so every verdict is produced
by real code.

| Candidate | Change | Verdict (measured) | Why |
| --- | --- | --- | --- |
| `sqli-001-parameterized` | Bound parameters, escaped LIKE pattern | VERIFIED | All checks pass, B608 gone |
| `sqli-001-template-replace` | Constant template filled with `str.replace` | REJECTED | Both payloads still leak bob's notes; Bandit reports **nothing** |
| `sqli-001-exact-match` | Bound parameters, `=` instead of `LIKE` | REGRESSION | Exploits blocked; substring search broken |
| `sqli-002-int-parameterized` | `int()` validation and bound parameters | VERIFIED | All checks pass, B608 gone |
| `sqli-002-quoted-id` | `id = '%s'` with %-formatting | REJECTED | First payload blocked, quote-breaking payload deletes every note; B608 remains |
| `sqli-002-swapped-params` | Bound parameters passed in the wrong order | REGRESSION | Exploits blocked; delete never deletes |

These verdicts come from `make verify` runs and are asserted by
`backend/tests/test_verification_service.py`.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| VERIFIED | Security and regression tests passed (and the baseline and static checks did too) |
| REJECTED | The security test still reproduces the vulnerability, or the scanner still flags it |
| REGRESSION | The exploit is blocked, but legitimate functionality fails |
| INCONCLUSIVE | Verification could not establish a reliable result |
| ERROR | A verification infrastructure failure occurred |

The ordered rules are in ADR 0007 and at the top of `verification/verdict.py`.
Three properties are tested explicitly:

- a clean static scan alone never yields VERIFIED;
- a check that errored, timed out or did not run is never counted as passed;
- if the exploit does not reproduce on the original code, the result is
  INCONCLUSIVE, because blocking an exploit that never worked proves nothing.

## Running it

```bash
make verify CASE=sqli-001 CANDIDATE=sqli-001-template-replace   # JSON report
make dev-backend && make dev-frontend                             # UI workflow
```

API:

```bash
curl -s 'http://127.0.0.1:8000/api/security-cases?sample_id=notes-app-vulnerable'
curl -s -X POST http://127.0.0.1:8000/api/verifications \
  -H 'Content-Type: application/json' \
  -d '{"sample_id": "notes-app-vulnerable", "case_id": "sqli-001", "candidate_id": "sqli-001-parameterized"}'
```

| HTTP | Body | When |
| --- | --- | --- |
| 200 | `VerificationReport` | Verification completed, whatever the verdict (including ERROR) |
| 404 | `{"error": {"code": "unknown_sample" \| "unknown_case" \| "unknown_candidate"}}` | Id not in the catalog, or the case belongs to another sample |
| 422 | FastAPI validation body | Ids that are not slugs, missing or extra fields |
| 429 | `{"error": {"code": "verification_busy"}}` | Another verification is running |

Settings (optional, in `backend/.env`): `SENTINEL_VERIFY_RUN_TIMEOUT_SECONDS`
(30), `SENTINEL_VERIFY_CHECK_TIMEOUT_SECONDS` (5),
`SENTINEL_VERIFY_MAX_REPORT_BYTES` (1 000 000).

## Limitations

- **Not a sandbox.** Checks run in a separate process with guards; only
  bundled, trusted code is executed (ADR 0008).
- **Payload coverage.** Two payloads per case. Blocking them is strong
  evidence, not proof that no input could exploit the code.
- **Functional coverage.** Nine checks describe the sample's documented
  behaviour, not every possible use.
- **One scanner rule.** Bandit B608 can miss injections (as the template
  candidate shows) and can flag safe code.
- **No persistence.** Reports are returned, not stored.
- **Reference patches only.** No model generates patches yet.
