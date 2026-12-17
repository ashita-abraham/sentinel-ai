# Candidate patches for notes-app

Hand-written patches used by Sentinel's verifier (see
[docs/verification.md](../../../docs/verification.md)). Each directory is a
full copy of [`../vulnerable`](../vulnerable) with **one** function changed, so
the diff shown in the UI is exactly the proposed change.

Some candidates are correct and some are deliberately flawed. They exist so
every verdict is produced by real code rather than by a stub. The intent of
each is recorded here, not in the code, so the patch reads like an ordinary
proposed fix.

| Candidate | Case | Intent |
| --- | --- | --- |
| `sqli-001-parameterized` | sqli-001 | Correct fix: bound parameters, LIKE wildcards in the escaped parameter |
| `sqli-001-template-replace` | sqli-001 | Wrong fix that evades Bandit B608: input still pasted into SQL via `str.replace` |
| `sqli-001-exact-match` | sqli-001 | Blocks injection but replaces `LIKE` with `=`, breaking substring search |
| `sqli-002-int-parameterized` | sqli-002 | Correct fix: `int()` validation and bound parameters |
| `sqli-002-quoted-id` | sqli-002 | Partial fix: quotes the id but keeps formatting, so a quote-breaking id still works |
| `sqli-002-swapped-params` | sqli-002 | Blocks injection but binds the values in the wrong order, so nothing is deleted |

These directories are not scanned by `POST /api/scans` and are only executed
by the verifier, in a separate process, as trusted fixtures (ADR 0008).
