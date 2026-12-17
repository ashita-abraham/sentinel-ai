# Architecture Decision Records

Each ADR records one significant decision: the context, the options we
considered, what we chose and what it costs us. ADRs are not edited after they
are accepted; a later ADR supersedes an earlier one instead.

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-controlled-sample-apps.md) | Analyze controlled sample apps, not arbitrary repositories | Accepted |
| [0002](0002-monorepo-modular-monolith.md) | One repository, one backend process | Accepted |
| [0003](0003-same-origin-api-and-client-seam.md) | Same-origin API access and an `ApiClient` seam in the frontend | Accepted |
| [0004](0004-tooling-and-supply-chain.md) | Tooling, dependency management and supply-chain controls | Accepted |
| [0005](0005-bandit-as-first-scanner.md) | Bandit as the first scanner, run as a guarded subprocess | Accepted |
| [0006](0006-scan-trust-boundary.md) | Scan only allowlisted samples, synchronously, with no stored history | Accepted |
| [0007](0007-evidence-based-verification-verdicts.md) | Evidence-based verification with explicit verdict rules | Accepted |
| [0008](0008-verification-execution-boundary.md) | Run verification checks in a guarded child process, for trusted code only | Accepted |
