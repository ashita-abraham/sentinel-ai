import type { ApiClient } from './api/types';
import { StatusPanel } from './components/StatusPanel';

const MILESTONES = [
  { name: 'Project foundation', state: 'In progress' },
  { name: 'Scan sample apps to findings', state: 'Planned' },
  { name: 'Verifier with mock fixes', state: 'Planned' },
  { name: 'Local model fixes and review UI', state: 'Planned' },
  { name: 'Benchmark', state: 'Planned' },
] as const;

export function App({ client }: { client: ApiClient }) {
  return (
    <div className="min-h-screen">
      <header className="border-b border-panel-border">
        <div className="mx-auto flex max-w-5xl items-center gap-3 px-6 py-4">
          <img src="/favicon.svg" alt="" className="h-7 w-7" />
          <span className="text-lg font-semibold">Sentinel AI</span>
          <span className="ml-auto rounded border border-panel-border px-2 py-0.5 font-mono text-xs text-ink-muted">
            v0.1 · local
          </span>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-6 py-10">
        <h1 className="text-2xl font-semibold">Evidence-based security fix verification</h1>
        <p className="mt-2 max-w-2xl text-ink-muted">
          Sentinel scans small, deliberately vulnerable sample apps, asks a local model for a fix,
          and grades that fix against held-out exploits and tests. Scanning is not built yet; this
          screen only confirms the frontend can reach the API.
        </p>

        <div className="mt-8 grid gap-6 md:grid-cols-2">
          <StatusPanel client={client} />

          <section
            aria-labelledby="roadmap-heading"
            className="rounded-lg border border-panel-border bg-panel p-6"
          >
            <h2 id="roadmap-heading" className="text-sm font-semibold tracking-wide text-ink-muted">
              ROADMAP
            </h2>
            <ul className="mt-4 space-y-2">
              {MILESTONES.map((m) => (
                <li key={m.name} className="flex justify-between gap-4 text-sm">
                  <span>{m.name}</span>
                  <span className={m.state === 'Planned' ? 'text-ink-muted' : 'text-accent'}>
                    {m.state}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </main>
    </div>
  );
}
