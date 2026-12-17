# ADR 0007: Evidence-based verification with explicit verdict rules

- Status: Accepted
- Date: 2026-12-17

## Context

Milestone 3 has to answer "does this patch fix the vulnerability?" for the
two seeded SQL injection cases (`sqli-001`, `sqli-002`). The easy answer,
"the scanner no longer reports it", is wrong in both directions: Bandit B608
matches a code *pattern*, so a patch can silence it while the injection still
works, and a patch can block the injection while breaking the feature. The
milestone also has to keep five ideas apart: static detection, reproduced
exploitability, patch validation, regression testing and verified remediation.

No language model is involved yet. Candidate patches are hand-written
fixtures, so the verifier can be built and tested against known-good and
known-bad patches before model output exists.

## Decision

1. **One definition of "fixed", written as checks.**
   `samples/notes-app/verification/checks.py` defines every check once. Each
   check states a property and returns `Outcome(held, observation)`:
   - *exploit* checks feed a fixed payload (tautology, UNION, quote-breaking)
     and state "the input did not change the SQL operation". A `sqlite3.Error`
     caused by the payload counts as a violation, because the input still
     reached the SQL text.
   - *functional* checks exercise legitimate use (search, case-insensitivity,
     ownership, delete, search after delete).
   The same module is used by the sample's own pytest suite (in-process,
   against `vulnerable/` and `secure/`) and by the verifier (in a child
   process, against original and candidate). The tests and the product cannot
   drift apart.

2. **A baseline is required.** Every verification first runs the case's
   exploit checks and all functional checks against the *original* vulnerable
   code. The exploits must be violated (the vulnerability reproduces) and the
   functional checks must hold (the checks themselves are sound). Without
   this, "the exploit is blocked on the candidate" would prove nothing.

3. **Regression covers the whole app.** A candidate for `sqli-001` is also run
   against the `sqli-002` functional checks, because a fix must not break
   legitimate behaviour anywhere in the module.

4. **Static analysis compares, it does not decide.** Original and candidate
   are both scanned. Findings are matched by fingerprint (rule, file, flagged
   code) and by enclosing function, so the report separates: the original
   finding, findings remaining in the target function, findings introduced
   elsewhere, and unrelated pre-existing findings (the other seeded bug).

5. **Ordered verdict rules, implemented as a pure function**
   (`verification/verdict.py`) and unit-tested rule by rule. First match wins:

   | # | Verdict | When |
   | --- | --- | --- |
   | 1 | ERROR | Infrastructure failed: runner crashed or could not start, malformed report, scanner failure, missing or unsafe fixture |
   | 2 | INCONCLUSIVE | Baseline not established (exploit did not reproduce on the original, functional check failed on the original, baseline run incomplete), static scan incomplete, or original finding not found |
   | 3 | REJECTED | An exploit check still succeeds against the candidate |
   | 4 | REJECTED | The finding remains in the target function, or a new finding appears |
   | 5 | INCONCLUSIVE | A candidate check errored, timed out or did not run, or the run tripped the execution policy |
   | 6 | REGRESSION | Exploits blocked, but a functional check fails |
   | 7 | VERIFIED | Every exploit blocked, every functional check holds, static analysis passed, each stage ran at least one check |
   | 8 | INCONCLUSIVE | Fallback, so a gap in the rules can never yield VERIFIED |

   Precedence choices: a working exploit (3) beats an incomplete check (5),
   because proven exploitability is stronger evidence than missing evidence. An
   incomplete security stage (5) beats a regression (6), because "the exploit
   is blocked, but…" is only true once the exploit is known to be blocked.

6. **Missing is never passing.** Evidence collection marks a requested check
   with no result as `not_run`. A report with unrequested, duplicate or
   wrongly-typed results is malformed and becomes ERROR. A timeout or resource
   limit is missing evidence (INCONCLUSIVE), not an infrastructure failure.

7. **Six bundled candidates, chosen to exercise each verdict with real code**:
   one correct patch, one patch that fools the scanner or fixes only one
   payload, and one patch that breaks legitimate behaviour, per case. The
   catalog describes what each patch changes, never the verdict it should get.

8. **The API returns HTTP 200 with a report for every completed verification,
   including ERROR and INCONCLUSIVE.** Non-2xx is reserved for requests that
   could not start (unknown ids, busy). Requests carry ids only; payloads,
   code and paths are never accepted from the caller.

## Consequences

- `sqli-001-template-replace` is the headline example: Bandit reports
  nothing, the verdict is REJECTED, and the report says the scanner alone
  would have accepted it. This is tested in `test_verification_service.py`.
- Verification is only as strong as the payloads in the checks module.
  Blocking two or three payloads per case is evidence, not proof that no
  other input works. Reports list this limitation.
- Adding a case means adding checks, candidates and a catalog entry together,
  and `test_verification_catalog.py` fails if the catalog and checks module
  disagree.
- Reports are not persisted. Each verification returns a fresh UUID.
  Persistence can come with the benchmark, when history is needed.

## Alternatives considered

- **Rescan only.** Rejected: it cannot detect `sqli-001-template-replace`.
- **Run the sample's existing pytest file and parse its output.** Rejected:
  pass/fail per test function loses the per-payload observations a report
  needs, and parsing pytest output couples the verifier to a test runner.
- **A numeric confidence score instead of verdicts.** Rejected: a score hides
  which condition failed, and nothing in the evidence supports a calibrated
  number.
