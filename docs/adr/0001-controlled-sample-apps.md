# ADR 0001: Analyze controlled sample apps, not arbitrary repositories

- Status: Accepted
- Date: 2026-12-17

## Context

Sentinel's core claim is that it can tell whether an AI-proposed security fix
actually works. Proving that needs ground truth: a known vulnerability, exploits
that should stop working after the fix, and tests that should keep passing.

Arbitrary GitHub repositories have no such ground truth, and validating fixes in
them means running untrusted code. Doing that safely needs a real isolation
boundary (a VM such as Lima with gVisor, or a hosted sandbox), which is a large
project of its own and, for hosted options, not free.

## Decision

v1 analyzes only a suite of small, deliberately vulnerable Python web apps that
we write and keep in `samples/`. Each seeded vulnerability ships with held-out
exploits, regression tests and benign probes that the model never sees.

## Consequences

- Every fix can be graded against real exploits, so results are measurable
  rather than "the scanner stopped complaining".
- The code that runs during validation is ours plus model edits that first pass
  a static AST allowlist. That is a much smaller risk than hostile code, so a
  guarded child process is acceptable for v1. It is **not** a sandbox for
  hostile code, and the docs will say so.
- Sentinel cannot yet be pointed at a user's own repository. That is
  documented future work, together with the VM isolation design it requires.
- Results on our samples will not automatically generalize to real codebases;
  the benchmark write-up must state this limit.
