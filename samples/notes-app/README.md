# notes-app

A tiny multi-user notes store on SQLite (data layer only, no web server). Two
variants share the same interface and legitimate behaviour:

| Path | Purpose | Allowlisted sample id |
| --- | --- | --- |
| `vulnerable/notes_app/store.py` | Contains the seeded bugs below | `notes-app-vulnerable` |
| `secure/notes_app/store.py` | Same code with both bugs fixed | `notes-app-secure` |
| `tests/test_notes_store.py` | Ground truth: behaviour and exploit tests | not scanned |
| `tests/test_security_cases.py` | Cases A–D, using the verifier's own checks | not scanned |
| `verification/checks.py` | Exploit and legitimate-use checks shared by the tests and the verifier | not scanned |
| `candidates/` | Six hand-written candidate patches ([README](candidates/README.md)) | not scanned |

## Seeded cases

| Id | Function | Bug | Exploit used in tests | Fix in `secure/` |
| --- | --- | --- | --- | --- |
| `sqli-001` | `search_notes` | f-string inserts `owner` and `term` into a `SELECT` | `term = "' OR 1=1 --"` returns other users' notes | Bound parameters; LIKE wildcards added to the parameter and escaped |
| `sqli-002` | `delete_note` | `%`-formatting inserts `note_id` unquoted into a `DELETE` | `note_id = "0 OR 1=1"` deletes every user's notes | Parse the id with `int()`, then bind it |

## What the tests establish

Run with the backend suite (`make test`, or `cd backend && uv run pytest ../samples`):

- both variants return the same results for legitimate input;
- each payload **succeeds** against `vulnerable/`, so the bugs are real and
  exploitable, not just patterns a scanner dislikes;
- each payload **fails** against `secure/`.

`test_security_cases.py` repeats this with the shared checks the verifier
runs, per case: (A) legitimate behaviour on both variants, (B) every exploit
check violated by `vulnerable/`, (C) every exploit check held by `secure/`,
(D) every legitimate-use check held by `secure/`.

Scanner expectations live in `backend/tests/test_bandit_scanner.py` and
`test_scans_api.py`: Bandit must report B608 on exactly the two seeded lines in
`vulnerable/` and nothing in `secure/`.
