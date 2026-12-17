# ADR 0008: Run verification checks in a guarded child process, for trusted code only

- Status: Accepted
- Date: 2026-12-17

## Context

Unlike scanning, verification **executes** code: the original sample and the
candidate patch are imported and called with malicious inputs. Sentinel runs
on the developer's MacBook, so the question is what isolation that execution
gets and what we may honestly claim about it.

Options that give real isolation for hostile code (a VM via Lima, gVisor,
Firecracker, a locked-down container runtime) add setup, cost Ash time on
macOS and are not needed while every executed file is written by us. Plain
Docker is not treated as sufficient for hostile code either (project rule).

## Decision

1. **Scope: only trusted, bundled fixtures are executed.** The API accepts
   catalog ids, never code, paths, URLs or payloads. Every executed file lives
   in `samples/` and is reviewed like the rest of the repository.

2. **Process separation with guards** (`verification/runner.py` and
   `harness.py`), applied to every run:
   - a separate interpreter: `python -I -B -m sentinel_api.verification.harness`
     (isolated mode, no bytecode writes), argv list, no shell, own session;
   - the code under test and the checks module are **copied** into a fresh
     temporary workspace; SQLite databases are new files there, one per check;
     the workspace is deleted afterwards and the report records whether that
     succeeded;
   - a minimal environment (`PATH`, locale, `HOME`/`TMPDIR` in the workspace),
     so no secrets or `PYTHON*` variables reach the child;
   - resource limits the child sets on itself before loading target code: CPU
     time, address space, file size, open files, no core dumps. The report
     lists which limits applied and which the OS refused (macOS does not
     enforce `RLIMIT_AS`, for example);
   - a per-check timer (`SIGALRM`) raising a `BaseException`, so a broad
     `except Exception` in checked code cannot swallow it, plus a wall-clock
     timeout that kills the whole run;
   - a Python **audit hook** that refuses sockets, subprocesses, `os.system`,
     `exec*`/`spawn`/`fork`, `ctypes`, SQLite files outside the workspace,
     writes outside the workspace and reads outside the workspace and the
     Python installation. Violations are recorded and make the verdict
     INCONCLUSIVE;
   - the report travels over stdout as JSON, size-capped and validated with
     Pydantic in the parent. Output printed by checked code is redirected to
     stderr.

3. **Naming.** The UI, API and docs call this a "separate process" or "child
   process" with guards. They never call it a sandbox. The API field is
   `isolation: "child_process"`, and the frontend refuses any other value.

## Consequences

- Python's documentation states that audit hooks are not a security
  boundary: code that wants to escape can (for example by tampering with
  interpreter internals). The hook is a tripwire that catches mistakes in our
  own fixtures and makes the intended policy testable
  (`test_check_runner.py` exercises each blocked action). It does not make it
  safe to run untrusted code.
- There is no network namespace or filesystem namespace. A malicious fixture
  could bypass the hook and read or write any file the user can. This is
  acceptable only because fixtures are ours.
- Before Sentinel ever executes code it did not write, including
  model-generated patches, this boundary has to be replaced or wrapped by
  OS-level isolation, or patches have to pass a strict static allowlist first
  (as planned: rejected patches never execute). That is a decision for the
  milestone that introduces model output, recorded here so it is not missed.
- Two child processes per verification cost about 0.1 s of startup; a full
  verification takes about 0.6 s locally, most of it two Bandit runs.
