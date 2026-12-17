# ADR 0003: Same-origin API access and an `ApiClient` seam in the frontend

- Status: Accepted
- Date: 2026-12-17

## Context

The frontend (Vite dev server, port 5173) and the API (uvicorn, port 8000) run
as two processes. Browsers treat different ports as different origins, so a
direct call from the UI to the API would need CORS. Separately, the public demo
on GitHub Pages must show the same UI with no backend at all.

## Decision

1. **Vite proxies `/api` to the backend.** The browser only ever talks to
   `127.0.0.1:5173`, so every request is same-origin and the backend has **no
   CORS middleware**. All API routes live under `/api`.
2. **Both servers bind to `127.0.0.1`, not `0.0.0.0`.** Other machines on the
   network (for example café Wi-Fi) cannot reach them. The API also rejects
   any `Host` header other than `127.0.0.1` or `localhost`, because binding to
   loopback alone does not stop DNS-rebinding attacks from a browser tab.
3. **The UI depends on an `ApiClient` interface, never on `fetch` directly.**
   `HttpApiClient` calls the real API. A later `RecordedApiClient` will serve
   JSON recorded from real local runs for the Pages demo.
4. **Responses are validated at runtime** before the UI uses them. A TypeScript
   type on a `fetch` result is an assumption, not a check.

## Alternatives considered

- *Enable CORS for `http://localhost:5173`.* Works, but it is one more security
  policy to get right, and a permissive `*` is a common mistake. The proxy makes
  it unnecessary.
- *Mock service worker for the demo.* Adds a dependency and a fake backend;
  the `ApiClient` seam gives the same result with plain TypeScript.
- *A schema library such as zod for validation.* Worth it once there are many
  response types. For one endpoint, a small hand-written guard is enough.

## Consequences

- A production-style deployment would need a reverse proxy doing the same job
  as the Vite proxy. That is out of scope (the real app runs locally).
- Components are easy to test: tests pass a fake `ApiClient` instead of mocking
  global `fetch`.
