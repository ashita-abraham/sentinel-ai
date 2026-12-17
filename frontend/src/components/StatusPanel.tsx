import type { ApiClient } from '../api/types';
import { useHealth } from '../hooks/useHealth';

const DOT = {
  loading: 'bg-warn',
  ok: 'bg-ok',
  error: 'bg-danger',
} as const;

const LABEL = {
  loading: 'Checking backend…',
  ok: 'Backend connected',
  error: 'Backend unavailable',
} as const;

export function StatusPanel({ client }: { client: ApiClient }) {
  const { state, refresh } = useHealth(client);

  return (
    <section
      aria-labelledby="status-heading"
      className="rounded-lg border border-panel-border bg-panel p-6"
    >
      <div className="flex items-center justify-between gap-4">
        <h2 id="status-heading" className="text-sm font-semibold tracking-wide text-ink-muted">
          SYSTEM STATUS
        </h2>
        <button
          type="button"
          onClick={refresh}
          disabled={state.kind === 'loading'}
          className="rounded-md border border-panel-border px-3 py-1.5 text-sm text-ink transition-colors hover:border-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent disabled:cursor-not-allowed disabled:opacity-50"
        >
          Recheck
        </button>
      </div>

      <p role="status" aria-live="polite" className="mt-4 flex items-center gap-3 text-lg">
        <span aria-hidden="true" className={`h-2.5 w-2.5 rounded-full ${DOT[state.kind]}`} />
        {LABEL[state.kind]}
      </p>

      {state.kind === 'ok' && (
        <dl className="mt-4 grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1 font-mono text-sm">
          <dt className="text-ink-muted">service</dt>
          <dd>{state.health.service}</dd>
          <dt className="text-ink-muted">version</dt>
          <dd>{state.health.version}</dd>
          <dt className="text-ink-muted">environment</dt>
          <dd>{state.health.environment}</dd>
          <dt className="text-ink-muted">checked</dt>
          <dd>{state.checkedAt.toLocaleTimeString()}</dd>
        </dl>
      )}

      {state.kind === 'error' && <p className="mt-3 text-sm text-danger">{state.message}</p>}
    </section>
  );
}
