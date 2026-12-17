# Sample applications

Small, deliberately vulnerable Python apps written for this project. Sentinel
only analyzes these apps in v1 (see
[ADR 0001](../docs/adr/0001-controlled-sample-apps.md)), and the API can only
scan the ones listed in `backend/src/sentinel_api/samples.py`.

| App | Variants | Seeded cases | Scanner rule |
| --- | --- | --- | --- |
| [`notes-app`](notes-app/README.md) | `vulnerable`, `secure` | `sqli-001`, `sqli-002` (CWE-89) | Bandit B608 |

**Warning:** code in this folder is intentionally insecure. Never deploy it or
expose it on a network. None of these apps start a server.
